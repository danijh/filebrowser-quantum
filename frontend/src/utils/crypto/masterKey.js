// Master key management for FBQENC client-side encryption.
// See ENCRYPTION_FORMAT.md §4. The master KEK is derived from a user
// passphrase; per-file keys are wrapped under it (see fbqenc.js).
//
// New envelopes use Argon2id (kdf_id=1) via hash-wasm; PBKDF2-SHA256
// (kdf_id=2) envelopes created by earlier versions still unlock.

import {
  FbqencError,
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2,
  KEYCHECK_PLAINTEXT,
  NONCE_SIZE,
  PBKDF2_ITERATIONS,
  keyIdFromDigest,
  kekFingerprint,
  unwrapFileKey,
} from "./fbqenc.js";
import { generateMnemonic, parseMnemonic } from "./mnemonic.js";
import {
  getRecoveryBlob,
  putRecoveryBlob,
  getMasterEnvelope,
  putMasterEnvelope,
  getPasskeyEntries,
} from "@/api/encryption.js";

const encoder = new TextEncoder();

function assertCrypto() {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new FbqencError(
      "Web Crypto API tidak tersedia (perlu HTTPS/localhost)",
      "unsupported",
    );
  }
}

function b64encode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function b64decode(b64) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// Spec §4 defaults for Argon2id.
export const ARGON2ID_PARAMS = Object.freeze({
  memoryKiB: 65536,
  iterations: 3,
  parallelism: 1,
});

async function deriveKekPbkdf2(passphrase, salt, iterations, extractable = false) {
  const baseKey = await globalThis.crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return globalThis.crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    extractable,
    ["encrypt", "decrypt"],
  );
}

async function deriveKekArgon2id(passphrase, salt, params, extractable = false) {
  // Lazy import keeps the wasm chunk out of the initial bundle.
  const { argon2id } = await import("hash-wasm");
  const raw = await argon2id({
    password: passphrase,
    salt,
    iterations: params.iterations,
    memorySize: params.memoryKiB,
    parallelism: params.parallelism,
    hashLength: 32,
    outputType: "binary",
  });
  return globalThis.crypto.subtle.importKey(
    "raw",
    raw,
    { name: "AES-GCM", length: 256 },
    extractable,
    ["encrypt", "decrypt"],
  );
}

// `params` mirrors the JSON envelope fields: kdfId + kdf params + salt.
async function deriveKek(passphrase, params, extractable = false) {
  const salt =
    params.salt instanceof Uint8Array
      ? params.salt
      : b64decode(params.salt);
  if (params.kdfId === KDF_ID_ARGON2ID) {
    return deriveKekArgon2id(
      passphrase,
      salt,
      {
        memoryKiB: params.memoryKiB ?? ARGON2ID_PARAMS.memoryKiB,
        iterations: params.iterations ?? ARGON2ID_PARAMS.iterations,
        parallelism: params.parallelism ?? ARGON2ID_PARAMS.parallelism,
      },
      extractable,
    );
  }
  return deriveKekPbkdf2(
    passphrase,
    salt,
    params.iterations || PBKDF2_ITERATIONS,
    extractable,
  );
}

async function makeVerifier(kek) {
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128 },
    kek,
    encoder.encode(KEYCHECK_PLAINTEXT),
  );
  const out = new Uint8Array(NONCE_SIZE + ct.byteLength);
  out.set(nonce, 0);
  out.set(new Uint8Array(ct), NONCE_SIZE);
  return out;
}

async function checkVerifier(kek, verifierBytes) {
  if (verifierBytes.length !== NONCE_SIZE + 16 + KEYCHECK_PLAINTEXT.length) {
    throw new FbqencError("Envelope master key tidak valid", "corrupt");
  }
  const nonce = verifierBytes.slice(0, NONCE_SIZE);
  const ct = verifierBytes.slice(NONCE_SIZE);
  try {
    const pt = await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, tagLength: 128 },
      kek,
      ct,
    );
    const text = new TextDecoder().decode(pt);
    if (text !== KEYCHECK_PLAINTEXT) {
      throw new FbqencError("Passphrase master key salah", "auth");
    }
  } catch (err) {
    if (err instanceof FbqencError) throw err;
    throw new FbqencError("Passphrase master key salah", "auth");
  }
}

// Envelope v2 wraps a random 256-bit master secret under the passphrase KEK,
// so the passphrase can be changed/reset without re-encrypting files, and a
// recovery blob can wrap the same secret independently.
const ENVELOPE_V2_AAD = encoder.encode("fbqenc-envelope-v2");

async function wrapMasterSecret(kekPass, masterBytes) {
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128, additionalData: ENVELOPE_V2_AAD },
    kekPass,
    masterBytes,
  );
  return { nonce: b64encode(nonce), ct: b64encode(new Uint8Array(ct)) };
}

async function unwrapMasterSecret(kekPass, wrappedKey) {
  const nonce = b64decode(wrappedKey.nonce);
  const ct = b64decode(wrappedKey.ct);
  const pt = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, tagLength: 128, additionalData: ENVELOPE_V2_AAD },
    kekPass,
    ct,
  );
  return new Uint8Array(pt);
}

async function importMasterKey(rawBytes) {
  // Extractable so the recovery flow can export the raw secret and wrap it
  // under the recovery KEK; file operations only need encrypt/decrypt.
  return globalThis.crypto.subtle.importKey(
    "raw",
    rawBytes,
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
}

// ---------- master-secret check ----------
//
// The passphrase verifier only proves the passphrase is correct — it cannot
// prove the unwrapped master secret is the one that encrypted the user's
// files. `masterCheck` is a SHA-256 fingerprint of the raw master secret,
// stored alongside the envelope (and passkey/recovery blobs). It is verified
// after every unwrap so a stale or wrong envelope fails loudly instead of
// silently producing an unusable key. Not a MAC — integrity hint only.

async function masterSecretCheck(masterBytes) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", masterBytes);
  return b64encode(new Uint8Array(digest));
}

async function verifyMasterCheck(masterBytes, check) {
  if (typeof check !== "string" || !check) return true; // legacy: no check
  return (await masterSecretCheck(masterBytes)) === check;
}

// Creates a new master-key envelope for `passphrase` and returns
// { envelope, kek }. The envelope is safe to persist; kek stays in memory.
// v2 envelopes wrap a random master secret; v1 envelopes (KEK = KDF output
// directly) are still produced never — unlockMasterKey keeps v1 read support.
export async function createMasterKey(passphrase) {
  assertCrypto();
  if (typeof passphrase !== "string" || passphrase.length < 8) {
    throw new FbqencError("Passphrase minimal 8 karakter", "auth");
  }
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const params = {
    kdfId: KDF_ID_ARGON2ID,
    salt,
    ...ARGON2ID_PARAMS,
  };
  const kekPass = await deriveKek(passphrase, params);
  const verifier = await makeVerifier(kekPass);
  const masterBytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const wrappedKey = await wrapMasterSecret(kekPass, masterBytes);
  const envelope = {
    v: 2,
    kdf: "Argon2id",
    kdfId: KDF_ID_ARGON2ID,
    memoryKiB: ARGON2ID_PARAMS.memoryKiB,
    iterations: ARGON2ID_PARAMS.iterations,
    parallelism: ARGON2ID_PARAMS.parallelism,
    salt: b64encode(salt),
    verifier: b64encode(verifier),
    wrappedKey,
    masterCheck: await masterSecretCheck(masterBytes),
  };
  const kek = await importMasterKey(masterBytes);
  return { envelope, kek };
}

// Unlocks an envelope with `passphrase`; returns the file-wrap CryptoKey.
// v2: unwraps the random master secret. v1: the passphrase KEK is the wrap key.
// Throws FbqencError('auth') on wrong passphrase.
export async function unlockMasterKey(passphrase, envelope) {
  assertCrypto();
  if (
    !envelope ||
    (envelope.kdfId !== KDF_ID_ARGON2ID && envelope.kdfId !== KDF_ID_PBKDF2)
  ) {
    throw new FbqencError("Format envelope master key tidak didukung", "unsupported");
  }
  if (envelope.v === 2) {
    const kekPass = await deriveKek(passphrase, envelope);
    const verifier = b64decode(envelope.verifier);
    await checkVerifier(kekPass, verifier);
    const masterBytes = await unwrapMasterSecret(kekPass, envelope.wrappedKey);
    // The passphrase verified, but the unwrapped secret may still belong to
    // a different master key (e.g. a stale envelope adopted from the server).
    // masterCheck catches that before a wrong key poisons the session.
    if (!(await verifyMasterCheck(masterBytes, envelope.masterCheck))) {
      throw new FbqencError(
        "Envelope ini tidak cocok dengan master key Anda",
        "auth",
      );
    }
    return importMasterKey(masterBytes);
  }
  // v1 legacy: KEK derived from passphrase wraps file keys directly.
  // Extractable so the recovery flow can export it later.
  const kek = await deriveKek(passphrase, envelope, true);
  const verifier = b64decode(envelope.verifier);
  await checkVerifier(kek, verifier);
  return kek;
}

// ---------- IndexedDB persistence (per user) ----------

const DB_NAME = "fbqenc";
const STORE = "masterKeys";
const dbReady = (() => {
  let dbPromise = null;
  return () => {
    if (!dbPromise) {
      dbPromise = new Promise((resolve, reject) => {
        const req = indexedDB.open(DB_NAME, 1);
        req.onupgradeneeded = () => req.result.createObjectStore(STORE);
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => reject(req.error);
      });
    }
    return dbPromise;
  };
})();

function idbGet(key) {
  return dbReady().then(
    (db) =>
      new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly");
        const req = tx.objectStore(STORE).get(key);
        req.onsuccess = () => resolve(req.result ?? null);
        req.onerror = () => reject(req.error);
      }),
  );
}

function idbPut(key, value) {
  return dbReady().then(
    (db) =>
      new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put(value, key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      }),
  );
}

function idbDelete(key) {
  return dbReady().then(
    (db) =>
      new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).delete(key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      }),
  );
}

function idbDeletePrefix(prefix) {
  return dbReady().then(
    (db) =>
      new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        const store = tx.objectStore(STORE);
        const req = store.getAllKeys();
        req.onsuccess = () => {
          for (const k of req.result) {
            if (typeof k === "string" && k.startsWith(prefix)) store.delete(k);
          }
        };
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      }),
  );
}

// Envelope is stored per scope key (e.g. username or "share:<hash>").
// Envelope identity — must stay in sync with envelopeID() in
// backend/internal/web/encryption.go: v2 envelopes are identified by the
// wrapped-key nonce, v1 legacy envelopes by the KDF salt.
function envelopeId(envelope) {
  if (!envelope) return "";
  if (envelope.wrappedKey?.nonce) return `v2:${envelope.wrappedKey.nonce}`;
  if (envelope.salt) return `v1:${envelope.salt}`;
  return "";
}

// ---------- master-key keyring ----------
//
// A scope can hold MULTIPLE master secrets: keys created before a passphrase
// change, keys adopted from another device, or keys recovered via passkey/
// recovery blob. Each secret has its own envelope. The keyring map key is
// the secret fingerprint id (keyIdFromDigest of the masterCheck SHA-256);
// envelopes without masterCheck fall back to `env:<envelopeId>` until they
// are unlocked once and upgraded.
//
// keyIds maps envelopeKeyId -> secretKeyId, learned at unlock time so FBQENC
// header fingerprints (which carry the secret id) can find the right key.

const KR_VERSION = 1;
const krIdbKey = (scope) => `kr:${scope}`;
const kekRecordKey = (scope, secretKeyId) => `kek:${scope}:${secretKeyId}`;

function envelopeKeyId(env) {
  if (env?.masterCheck) {
    try {
      const id = keyIdFromDigest(b64decode(env.masterCheck));
      if (id) return id;
    } catch {
      /* fall through */
    }
  }
  return `env:${envelopeId(env)}`;
}

function secretKeyIdForEnvelope(env) {
  // The secret id is only knowable without unlocking when masterCheck exists.
  return env?.masterCheck ? envelopeKeyId(env) : "";
}

function isEnvelopeObject(v) {
  return !!v && typeof v === "object" && typeof v.salt === "string" && typeof v.verifier === "string";
}

// Normalizes any stored representation — legacy single envelope, v3 server
// keyring doc, or local keyring record — into { primary, keys: Map, keyIds: Map }.
function normalizeKeyring(value) {
  const keys = new Map();
  const keyIds = new Map();
  let primary = "";
  const raw = value && typeof value === "object" ? value : null;
  if (raw?.keys && typeof raw.keys === "object") {
    for (const [id, env] of Object.entries(raw.keys)) {
      if (isEnvelopeObject(env)) keys.set(id, env);
    }
    if (raw.keyIds && typeof raw.keyIds === "object") {
      for (const [a, b] of Object.entries(raw.keyIds)) keyIds.set(a, b);
    }
    primary = typeof raw.primary === "string" ? raw.primary : "";
  } else if (isEnvelopeObject(raw)) {
    const id = envelopeKeyId(raw);
    keys.set(id, raw);
    const sid = secretKeyIdForEnvelope(raw);
    if (sid) keyIds.set(id, sid);
    primary = id;
  }
  if (!primary && keys.size) primary = keys.keys().next().value;
  return { primary, keys, keyIds };
}

function serializeKeyring(kr) {
  return {
    v: KR_VERSION,
    primary: kr.primary,
    keys: Object.fromEntries(kr.keys),
    keyIds: Object.fromEntries(kr.keyIds),
  };
}

// Server-side keyring sync state per scope: "done" | absent. Sync runs once
// per session; PUT merges are idempotent so repeat calls are cheap anyway.
const envelopeSyncState = new Map();

function isUserScope(scope) {
  return typeof scope === "string" && scope.startsWith("user:");
}

async function saveKeyringLocal(scope, kr) {
  try {
    await idbPut(krIdbKey(scope), serializeKeyring(kr));
  } catch {
    /* IndexedDB unavailable */
  }
}

// Reads the local keyring, migrating the legacy single-envelope record.
async function readLocalKeyring(scope) {
  try {
    let value = await idbGet(krIdbKey(scope));
    if (!value) {
      const legacy = await idbGet(scope);
      if (legacy) {
        value = serializeKeyring(normalizeKeyring(legacy));
        await idbPut(krIdbKey(scope), value);
        await idbDelete(scope);
      }
    }
    return normalizeKeyring(value);
  } catch {
    return normalizeKeyring(null);
  }
}

// Merges the server keyring into the local one (adopting remote-only
// envelopes) and pushes local-only keys. The backend merge is union-per-key,
// so devices converge to the union of all master secrets — no more 409
// split-brain. Runs at most once per scope per session.
async function syncKeyringWithServer(scope, kr) {
  if (!isUserScope(scope)) return;
  if (envelopeSyncState.get(scope) === "done") return;
  try {
    const remote = normalizeKeyring(await getMasterEnvelope());
    let dirty = false;
    for (const [id, env] of remote.keys) {
      if (!kr.keys.has(id)) {
        kr.keys.set(id, env);
        const sid = secretKeyIdForEnvelope(env);
        if (sid) kr.keyIds.set(id, sid);
        dirty = true;
      }
    }
    const remoteIds = new Set(remote.keys.keys());
    const missingRemote = [...kr.keys.keys()].filter((id) => !remoteIds.has(id));
    if (missingRemote.length > 0 || remote.keys.size === 0) {
      await pushKeyringToServer(scope, kr);
    } else if (dirty) {
      await saveKeyringLocal(scope, kr);
    }
    envelopeSyncState.set(scope, "done");
  } catch (err) {
    // Offline or older server — retry next session/call.
    console.debug("[fbqenc] keyring sync failed:", err?.message || err);
  }
}

export async function loadMasterKeyring(scope) {
  const kr = await readLocalKeyring(scope);
  await syncKeyringWithServer(scope, kr);
  return kr;
}

// Compat: returns the primary envelope (single-envelope view) for callers
// that only need "does a master key exist" / export flows.
export async function loadMasterEnvelope(scope) {
  try {
    const kr = await loadMasterKeyring(scope);
    const env = kr.keys.get(kr.primary) || kr.keys.values().next().value || null;
    return env;
  } catch {
    return null;
  }
}

// Compat: upserts a single envelope into the keyring and syncs.
export async function saveMasterEnvelope(scope, envelope) {
  if (!envelope || typeof envelope !== "object") return false;
  try {
    const kr = await loadMasterKeyring(scope);
    const id = envelopeKeyId(envelope);
    kr.keys.set(id, envelope);
    const sid = secretKeyIdForEnvelope(envelope);
    if (sid) kr.keyIds.set(id, sid);
    if (!kr.primary) kr.primary = id;
    await saveKeyringLocal(scope, kr);
    if (isUserScope(scope)) {
      try {
        const res = await putMasterEnvelope(serializeKeyring(kr));
        const merged = normalizeKeyring(res?.envelope);
        let dirty = false;
        for (const [mid, menv] of merged.keys) {
          if (!kr.keys.has(mid)) {
            kr.keys.set(mid, menv);
            dirty = true;
          }
        }
        if (dirty) await saveKeyringLocal(scope, kr);
        envelopeSyncState.set(scope, "done");
      } catch (err) {
        if (err?.status === 409) envelopeSyncState.set(scope, "conflict");
      }
    }
    return true;
  } catch {
    return false;
  }
}

export async function deleteMasterEnvelope(scope) {
  try {
    const kr = await readLocalKeyring(scope);
    await idbDelete(krIdbKey(scope));
    await idbDelete(scope); // legacy record, if any
    for (const sid of kr.keyIds.values()) {
      await idbDelete(kekRecordKey(scope, sid));
    }
    await idbDeletePrefix(`kek:${scope}:`);
    await idbDelete(`kek:${scope}`); // legacy kek record
  } catch {
    return false;
  }
  // NOTE: deliberately does not touch the server copy — deleting the local
  // keyring ("forget this device") must not strand other devices.
  envelopeSyncState.delete(scope);
  unlockedKeys.delete(scope);
  return true;
}

// ---------- unlocked CryptoKey persistence ----------
//
// Unlocked master CryptoKeys are stored per secretKeyId so every key in the
// keyring stays unlocked on this device without re-asking the passphrase.

// Derives the secret fingerprint id from an unlocked CryptoKey.
async function keyIdForKek(kek) {
  const fp = await kekFingerprint(kek);
  return fp ? keyIdFromDigest(fp) : "";
}

// b64 of the raw SHA-256 fingerprint — matches envelope.masterCheck format.
async function checkB64ForKek(kek) {
  const fp = await kekFingerprint(kek);
  return fp ? b64encode(fp) : null;
}

export async function saveMasterKeyCrypto(scope, kek, envelope = null) {
  try {
    let keyId = "";
    if (envelope?.masterCheck) {
      keyId = keyIdFromDigest(b64decode(envelope.masterCheck));
    }
    if (!keyId) keyId = await keyIdForKek(kek);
    if (!keyId) return null;
    await idbPut(kekRecordKey(scope, keyId), { kek, keyId });
    const slot = keySlot(scope);
    slot.keys.set(keyId, kek);
    return keyId;
  } catch {
    return null;
  }
}

// Returns Map<secretKeyId, CryptoKey> of persisted (non-expired) keys,
// migrating the legacy single `kek:{scope}` record.
async function loadPersistedKeys(scope) {
  const map = new Map();
  try {
    const kr = await readLocalKeyring(scope);
    for (const sid of new Set(kr.keyIds.values())) {
      if (!sid) continue;
      const rec = await idbGet(kekRecordKey(scope, sid));
      if (rec?.kek instanceof CryptoKey) map.set(sid, rec.kek);
    }
    // Envelopes whose secret id is already their map key.
    for (const id of kr.keys.keys()) {
      if (kr.keyIds.get(id) === id || !kr.keyIds.has(id)) {
        const rec = await idbGet(kekRecordKey(scope, id));
        if (rec?.kek instanceof CryptoKey && !map.has(id)) map.set(id, rec.kek);
      }
    }
    const legacy = await idbGet(`kek:${scope}`);
    if (legacy?.kek instanceof CryptoKey) {
      const sid = (await keyIdForKek(legacy.kek)) || `env:${legacy.env || "unknown"}`;
      await idbPut(kekRecordKey(scope, sid), { kek: legacy.kek, keyId: sid });
      if (!map.has(sid)) map.set(sid, legacy.kek);
      await idbDelete(`kek:${scope}`);
    }
  } catch {
    /* ignore */
  }
  return map;
}

export async function deleteMasterKeyCrypto(scope) {
  try {
    await idbDeletePrefix(`kek:${scope}:`);
    await idbDelete(`kek:${scope}`);
    unlockedKeys.delete(scope);
    return true;
  } catch {
    return false;
  }
}

// ---------- in-memory unlocked KEK cache ----------
//
// scope -> { primary: secretKeyId, keys: Map<secretKeyId, CryptoKey> }.
// `primary` is the key used for NEW encryptions; decrypt picks per-file via
// the header fingerprint (resolveMasterFileKey).

const unlockedKeys = new Map();

function keySlot(scope) {
  let slot = unlockedKeys.get(scope);
  if (!slot) {
    slot = { primary: null, keys: new Map() };
    unlockedKeys.set(scope, slot);
  }
  return slot;
}

export function cacheUnlockedKey(scope, kek, keyId = null) {
  const slot = keySlot(scope);
  const id = keyId || "";
  slot.keys.set(id || "__default__", kek);
  if (!slot.primary) slot.primary = id || "__default__";
}

// Primary unlocked key (used for new encryptions) or null.
export function getUnlockedKey(scope) {
  const slot = unlockedKeys.get(scope);
  if (!slot || slot.keys.size === 0) return null;
  return slot.keys.get(slot.primary) || slot.keys.values().next().value;
}

export function allUnlockedKeys(scope) {
  const slot = unlockedKeys.get(scope);
  return slot ? [...slot.keys.entries()] : [];
}

export function clearUnlockedKey(scope) {
  unlockedKeys.delete(scope);
}

// ---------- master key file export/import ----------
//
// The envelope alone cannot decrypt anything — the passphrase is still
// required. The file only carries the KDF parameters + verifier, so it is
// safe to move between browsers/devices. See ENCRYPTION_FORMAT.md §4.1.

export const MASTER_KEY_FILE_TYPE = "fbqenc-master-key";
export const MASTER_KEY_FILE_VERSION = 1;

export function masterKeyFileName(scope) {
  const user = scope.startsWith("user:") ? scope.slice(5) : scope;
  const safe = (user || "user").replace(/[^\w.-]+/g, "_");
  return `fbqenc-master-key-${safe}.json`;
}

export function serializeMasterKeyFile(scope, envelope) {
  return JSON.stringify(
    {
      type: MASTER_KEY_FILE_TYPE,
      v: MASTER_KEY_FILE_VERSION,
      scope,
      kdf: envelope.kdf,
      kdfId: envelope.kdfId,
      iterations: envelope.iterations,
      memoryKiB: envelope.memoryKiB,
      parallelism: envelope.parallelism,
      salt: envelope.salt,
      verifier: envelope.verifier,
      wrappedKey: envelope.wrappedKey,
      masterCheck: envelope.masterCheck,
    },
    null,
    2,
  );
}

export function parseMasterKeyFile(text) {
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new FbqencError("File master key tidak valid", "corrupt");
  }
  if (
    !data ||
    data.type !== MASTER_KEY_FILE_TYPE ||
    data.v !== MASTER_KEY_FILE_VERSION ||
    typeof data.scope !== "string" ||
    typeof data.salt !== "string" ||
    typeof data.verifier !== "string"
  ) {
    throw new FbqencError("File master key tidak dikenal", "corrupt");
  }
  const envelope = {
    v: data.wrappedKey ? 2 : 1,
    kdf: data.kdf || "PBKDF2-SHA256",
    kdfId: data.kdfId,
    iterations: data.iterations,
    memoryKiB: data.memoryKiB,
    parallelism: data.parallelism,
    salt: data.salt,
    verifier: data.verifier,
    wrappedKey: data.wrappedKey,
    masterCheck: data.masterCheck,
  };
  // Validate base64 fields decode to sane sizes.
  try {
    const salt = b64decode(envelope.salt);
    const verifier = b64decode(envelope.verifier);
    if (salt.length !== 16 || verifier.length < NONCE_SIZE + 16) {
      throw new Error("bad sizes");
    }
  } catch {
    throw new FbqencError("File master key rusak", "corrupt");
  }
  return { scope: data.scope, envelope };
}

export function bytesToBase64(bytes) {
  return b64encode(bytes);
}

// ---------- share-link key (ENCRYPTION_FORMAT.md §4.2) ----------
//
// A share bundle wraps the per-file key under a KEK derived from a
// share-specific passphrase chosen by the sender. It lives in the share's
// settings JSON (`encShare`), so recipients need no master key — only the
// passphrase communicated out-of-band.

// Creates a share KEK for `passphrase`; returns bundle fields (safe to
// persist in share settings) plus the in-memory CryptoKey.
export async function createShareKey(passphrase) {
  assertCrypto();
  if (typeof passphrase !== "string" || passphrase.length < 8) {
    throw new FbqencError("Passphrase share minimal 8 karakter", "auth");
  }
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const kek = await deriveKekPbkdf2(passphrase, salt, PBKDF2_ITERATIONS);
  const verifier = await makeVerifier(kek);
  return {
    kdf: "PBKDF2-SHA256",
    kdfId: KDF_ID_PBKDF2,
    iterations: PBKDF2_ITERATIONS,
    salt: b64encode(salt),
    verifier: b64encode(verifier),
    kek,
  };
}

// Unwraps the raw per-file key for a share bundle. `header` is the parsed
// FBQENC container header (its AAD binds the wrap to this exact file).
export async function unwrapShareFileKey(encShare, kek, header) {
  return unwrapFileKey(kek, header, {
    wrapNonce: b64decode(encShare.wrapNonce),
    wrappedKey: b64decode(encShare.wrappedKey),
  });
}

// Unlocks a share bundle with `passphrase`; returns the non-extractable KEK.
export async function unlockShareKey(passphrase, encShare) {
  assertCrypto();
  if (!encShare || encShare.kdfId !== KDF_ID_PBKDF2) {
    throw new FbqencError("Format kunci share tidak didukung", "unsupported");
  }
  const kek = await deriveKekPbkdf2(
    passphrase,
    b64decode(encShare.salt),
    encShare.iterations || PBKDF2_ITERATIONS,
  );
  await checkVerifier(kek, b64decode(encShare.verifier));
  return kek;
}

// Returns an unlocked share KEK for `encShare`, prompting for the share
// passphrase when needed. Cached per salt for the session.
export async function ensureShareKey(encShare) {
  const cacheScope = `share:${encShare?.salt || "unknown"}`;
  const cached = getUnlockedKey(cacheScope);
  if (cached) return cached;

  for (let attempt = 0; attempt < 3; attempt++) {
    if (!passphrasePrompter) {
      throw new FbqencError("Prompt passphrase belum terpasang", "unsupported");
    }
    const result = await passphrasePrompter({
      scope: cacheScope,
      isNew: false,
      attempt,
      kind: "share",
    });
    if (!result || typeof result.passphrase !== "string") {
      throw new FbqencError("Dibatalkan pengguna", "auth");
    }
    try {
      const kek = await unlockShareKey(result.passphrase, encShare);
      cacheUnlockedKey(cacheScope, kek);
      return kek;
    } catch (err) {
      if (err instanceof FbqencError && err.code === "auth" && attempt < 2) {
        continue;
      }
      throw err;
    }
  }
  throw new FbqencError("Passphrase share salah", "auth");
}

// ---------- recovery blob (server-side, per user) ----------
//
// The recovery blob wraps the raw master secret under a KEK derived from a
// mnemonic (BIP-39-style, 12 words). It is stored on the server via
// /api/encryption/recovery — ciphertext only, useless without the mnemonic.
// See ENCRYPTION_FORMAT.md §4.3.

const RECOVERY_AAD = encoder.encode("fbqenc-recovery-v1");

async function exportMasterBytes(kek) {
  return new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", kek));
}

// Wraps `masterBytes` under a KEK derived from `mnemonic` (normalized string).
export async function createRecoveryBlob(masterBytes, mnemonic) {
  assertCrypto();
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const params = {
    kdfId: KDF_ID_ARGON2ID,
    salt,
    ...ARGON2ID_PARAMS,
  };
  const kekRec = await deriveKek(mnemonic, params);
  const verifier = await makeVerifier(kekRec);
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
  const ct = await globalThis.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      tagLength: 128,
      additionalData: RECOVERY_AAD,
    },
    kekRec,
    masterBytes,
  );
  return {
    v: 1,
    kdf: "Argon2id",
    kdfId: KDF_ID_ARGON2ID,
    memoryKiB: ARGON2ID_PARAMS.memoryKiB,
    iterations: ARGON2ID_PARAMS.iterations,
    parallelism: ARGON2ID_PARAMS.parallelism,
    salt: b64encode(salt),
    verifier: b64encode(verifier),
    wrappedKey: { nonce: b64encode(nonce), ct: b64encode(new Uint8Array(ct)) },
    masterCheck: await masterSecretCheck(masterBytes),
  };
}

// Unwraps the recovery blob with `mnemonic`; returns the file-wrap CryptoKey.
// Throws FbqencError('auth') on wrong mnemonic.
export async function unwrapRecoveryBlob(mnemonic, blob) {
  assertCrypto();
  if (
    !blob ||
    blob.v !== 1 ||
    (blob.kdfId !== KDF_ID_ARGON2ID && blob.kdfId !== KDF_ID_PBKDF2) ||
    typeof blob.salt !== "string" ||
    typeof blob.verifier !== "string" ||
    !blob.wrappedKey ||
    typeof blob.wrappedKey.nonce !== "string" ||
    typeof blob.wrappedKey.ct !== "string"
  ) {
    throw new FbqencError("Format recovery blob tidak didukung", "unsupported");
  }
  const kekRec = await deriveKek(mnemonic, blob);
  await checkVerifier(kekRec, b64decode(blob.verifier));
  const nonce = b64decode(blob.wrappedKey.nonce);
  const ct = b64decode(blob.wrappedKey.ct);
  let masterBytes;
  try {
    masterBytes = await globalThis.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        tagLength: 128,
        additionalData: RECOVERY_AAD,
      },
      kekRec,
      ct,
    );
  } catch {
    throw new FbqencError("Recovery code salah", "auth");
  }
  if (!(await verifyMasterCheck(new Uint8Array(masterBytes), blob.masterCheck))) {
    throw new FbqencError("Recovery blob tidak cocok dengan master key", "auth");
  }
  return importMasterKey(new Uint8Array(masterBytes));
}

// Unlocks the master key using the recovery code: fetches the server blob,
// validates the mnemonic checksum, unwraps, and caches the CryptoKey.
async function unlockWithRecoveryCode(scope, words) {
  let normalized;
  try {
    normalized = await parseMnemonic(words);
  } catch {
    throw new FbqencError("Format recovery code tidak valid", "auth");
  }
  const blob = await getRecoveryBlob();
  if (!blob) {
    throw new FbqencError(
      "Recovery code belum diatur untuk akun ini",
      "auth",
    );
  }
  try {
    return await unwrapRecoveryBlob(normalized, blob);
  } catch (err) {
    if (err instanceof FbqencError) throw err;
    throw new FbqencError("Recovery code salah", "auth");
  }
}

// ---------- recovery setup prompt ----------

// The UI registers a prompter that displays a freshly generated mnemonic and
// asks the user to confirm they stored it. Resolves { words } or null.
let recoveryPrompter = null;
export function setRecoveryPrompter(fn) {
  recoveryPrompter = fn;
}

/**
 * Generates a recovery mnemonic, asks the user to confirm via the registered
 * prompter, wraps the current master key, and stores the blob server-side.
 * No-op when the prompter is absent or the user cancels. Never throws.
 */
export async function offerRecoverySetup(scope, kek) {
  if (!recoveryPrompter || !kek) return false;
  try {
    const words = await generateMnemonic();
    const result = await recoveryPrompter({ scope, words });
    if (!result || result.skip) return false;
    const normalized = await parseMnemonic(result.words || words);
    const masterBytes = await exportMasterBytes(kek);
    const blob = await createRecoveryBlob(masterBytes, normalized);
    await putRecoveryBlob(blob);
    return true;
  } catch {
    return false;
  }
}

// ---------- passkey (WebAuthn PRF) unlock ----------

// Returns true when at least one passkey-unlock entry exists server-side —
// used by the prompt UI to offer the "Use passkey" option.
export async function hasPasskeyUnlock() {
  try {
    const entries = await getPasskeyEntries();
    return !!entries && typeof entries === "object" && Object.keys(entries).length > 0;
  } catch {
    return false;
  }
}

// Caches an already-unwrapped master CryptoKey under its secret fingerprint
// id and persists it for this device. Also registers the secret id in the
// keyring (self-mapping) so loadPersistedKeys finds the record again next
// session even when the secret has no envelope (passkey/recovery-only).
// Returns the secretKeyId.
async function adoptUnlockedKek(scope, kek) {
  const sid = (await keyIdForKek(kek)) || "__default__";
  const slot = keySlot(scope);
  slot.keys.set(sid, kek);
  if (!slot.primary || slot.primary === "__default__") slot.primary = sid;
  await saveMasterKeyCrypto(scope, kek);
  if (sid !== "__default__") {
    try {
      const kr = await readLocalKeyring(scope);
      let known = false;
      for (const s of kr.keyIds.values()) {
        if (s === sid) { known = true; break; }
      }
      if (!known) {
        kr.keyIds.set(sid, sid);
        await saveKeyringLocal(scope, kr);
        void pushKeyringToServer(scope, kr);
      }
    } catch { /* keyring unavailable — persisted key still works */ }
  }
  return sid;
}

// Unlocks the master key via a registered platform passkey (biometric/PIN).
// The PRF output unwraps the stored master-secret blob; the result is cached
// under its own secret id — passkeys may wrap any keyring member, not just
// the primary. Throws FbqencError on cancel.
async function unlockMasterKeyWithPasskey(scope, kr) {
  const { unwrapMasterSecretWithPasskey } = await import("./passkey.js");
  const masterBytes = await unwrapMasterSecretWithPasskey();
  const kek = await importMasterKey(masterBytes);
  return adoptUnlockedKek(scope, kek);
}

// Unlocks every envelope in the keyring with `passphrase`, caching each
// success under its secret id. Envelopes that fail (different passphrase or
// stale) are skipped — with multiple keys the same passphrase usually opens
// all of them, but a subset is still useful. Throws FbqencError('auth')
// when none succeed so the caller can reprompt.
async function unlockKeyringWithPassphrase(scope, kr, passphrase) {
  const slot = keySlot(scope);
  let unlocked = 0;
  let lastErr = null;
  let dirty = false;
  for (const [storedId, env] of kr.keys) {
    try {
      const kek = await unlockMasterKey(passphrase, env);
      const sid = (await keyIdForKek(kek)) || storedId;
      // Stamp masterCheck on envelopes proven by this unlock — upgrades
      // legacy envelopes so future syncs carry the fingerprint.
      if (!env.masterCheck) {
        const check = await checkB64ForKek(kek);
        if (check) {
          kr.keys.set(storedId, { ...env, masterCheck: check });
          dirty = true;
        }
      }
      if (!kr.keyIds.has(storedId)) kr.keyIds.set(storedId, sid);
      slot.keys.set(sid, kek);
      if (!slot.primary || slot.primary === "__default__") slot.primary = sid;
      await saveMasterKeyCrypto(scope, kek);
      unlocked++;
    } catch (err) {
      lastErr = err;
    }
  }
  if (dirty) await saveKeyringLocal(scope, kr);
  if (unlocked === 0) {
    throw lastErr instanceof FbqencError
      ? lastErr
      : new FbqencError("Passphrase master key salah", "auth");
  }
  return unlocked;
}

// Pushes the local keyring to the server (merge semantics — existing keys
// win server-side) and adopts any keys the merged result adds.
async function pushKeyringToServer(scope, kr) {
  if (!isUserScope(scope)) return;
  try {
    const res = await putMasterEnvelope(serializeKeyring(kr));
    const merged = normalizeKeyring(res?.envelope);
    let dirty = false;
    for (const [id, env] of merged.keys) {
      if (!kr.keys.has(id)) {
        kr.keys.set(id, env);
        const sid = secretKeyIdForEnvelope(env);
        if (sid && !kr.keyIds.has(id)) kr.keyIds.set(id, sid);
        dirty = true;
      }
    }
    if (dirty) await saveKeyringLocal(scope, kr);
    envelopeSyncState.set(scope, "done");
  } catch (err) {
    console.debug("[fbqenc] keyring push failed:", err?.message || err);
  }
}

// Wraps the current master key under a new platform passkey. `kek` must be
// the extractable master CryptoKey (as returned by ensureMasterKey/create).
// Returns the new credential id, or throws FbqencError.
export async function registerPasskeyForScope(kek, username) {
  const { registerPasskeyUnlock } = await import("./passkey.js");
  return registerPasskeyUnlock(kek, username);
}

// Removes passkey-unlock entries server-side. With no id, removes all.
export async function removePasskeyForScope(credId = null) {
  const { removePasskeyEntry } = await import("./passkey.js");
  return removePasskeyEntry(credId);
}

// ---------- unlock flow ----------

// The UI registers a passphrase prompt here (see prompts/). It must resolve
// with the passphrase string, or null/undefined when cancelled.
let passphrasePrompter = null;
export function setPassphrasePrompter(fn) {
  passphrasePrompter = fn;
}

/**
 * Returns an unlocked CryptoKey for `scope`, unlocking with the stored
 * keyring when needed. The returned key is the primary (used for new
 * encryptions); other keyring members are unlocked opportunistically with
 * the same passphrase so decrypt can pick per-file via header fingerprint.
 * Creates a new key on first use. Throws FbqencError when cancelled.
 */
export async function ensureMasterKey(scope, { createIfMissing = true } = {}) {
  const cached = getUnlockedKey(scope);
  if (cached) {
    // Fire-and-forget: keep the server keyring copy in sync even when the
    // unlocked key is already in memory.
    void loadMasterKeyring(scope);
    return cached;
  }

  const kr = await loadMasterKeyring(scope);

  // Adopt every persisted CryptoKey — this device stays unlocked for all
  // known secrets without re-asking the passphrase.
  const persisted = await loadPersistedKeys(scope);
  const slot = keySlot(scope);
  for (const [sid, kek] of persisted) {
    if (!slot.keys.has(sid)) slot.keys.set(sid, kek);
  }
  if (!slot.primary && kr.primary) slot.primary = kr.primary;
  const already = getUnlockedKey(scope);
  if (already) return already;

  if (kr.keys.size === 0 && !createIfMissing) {
    throw new FbqencError("Master key belum diatur untuk user ini", "auth");
  }

  for (let attempt = 0; attempt < 3; attempt++) {
    if (!passphrasePrompter) {
      throw new FbqencError("Prompt passphrase master key belum terpasang", "unsupported");
    }
    const result = await passphrasePrompter({
      scope,
      isNew: kr.keys.size === 0,
      attempt,
    });
    if (!result || (typeof result.passphrase !== "string" && !result.recoveryWords && !result.usePasskey)) {
      throw new FbqencError("Dibatalkan pengguna", "auth");
    }
    try {
      // Passkey path: WebAuthn PRF unwraps a master secret — no KDF wait.
      if (result.usePasskey) {
        await unlockMasterKeyWithPasskey(scope, kr);
      } else if (result.recoveryWords) {
        // Recovery-code path: mnemonic unwraps the server blob directly.
        const kek = await unlockWithRecoveryCode(scope, result.recoveryWords);
        await adoptUnlockedKek(scope, kek);
      } else if (kr.keys.size === 0) {
        const created = await createMasterKey(result.passphrase);
        const id = envelopeKeyId(created.envelope);
        kr.keys.set(id, created.envelope);
        const sid = secretKeyIdForEnvelope(created.envelope);
        if (sid) kr.keyIds.set(id, sid);
        kr.primary = id;
        await saveKeyringLocal(scope, kr);
        await pushKeyringToServer(scope, kr);
        await adoptUnlockedKek(scope, created.kek);
        // Offer recovery-code setup once; never blocks the upload.
        await offerRecoverySetup(scope, created.kek);
      } else {
        // Passphrase path: try every envelope — same passphrase usually
        // opens all keyring members.
        await unlockKeyringWithPassphrase(scope, kr, result.passphrase);
      }
      const kek = getUnlockedKey(scope);
      if (kek) return kek;
      throw new FbqencError("Master key tidak dapat dibuka", "auth");
    } catch (err) {
      if (err instanceof FbqencError && err.code === "auth" && attempt < 2) {
        continue; // wrong passphrase — reprompt
      }
      throw err;
    }
  }
  throw new FbqencError("Passphrase master key salah", "auth");
}

/**
 * Non-prompting variant of ensureMasterKey for background work (e.g. encrypted
 * thumbnails): returns an unlocked CryptoKey only when one is already
 * available on this device — memory cache or persisted per-key records.
 * Returns null otherwise; never shows the passphrase prompt.
 */
export async function tryMasterKey(scope) {
  const cached = getUnlockedKey(scope);
  if (cached) return cached;

  const kr = await loadMasterKeyring(scope);
  const persisted = await loadPersistedKeys(scope);
  const slot = keySlot(scope);
  for (const [sid, kek] of persisted) {
    if (!slot.keys.has(sid)) slot.keys.set(sid, kek);
  }
  if (!slot.primary && kr.primary) slot.primary = kr.primary;
  return getUnlockedKey(scope);
}

// Returns an unlocked CryptoKey for a secret id without prompting — memory
// cache first, then the persisted per-key record.
async function unlockedKekFor(scope, secretId) {
  const slot = unlockedKeys.get(scope);
  if (slot?.keys.has(secretId)) return slot.keys.get(secretId);
  const rec = await idbGet(kekRecordKey(scope, secretId));
  if (rec?.kek instanceof CryptoKey) {
    keySlot(scope).keys.set(secretId, rec.kek);
    return rec.kek;
  }
  return null;
}

/**
 * Resolves the raw per-file key for a parsed FBQENC header, choosing the
 * master key by the header's secret fingerprint (header.keyCheck). Files
 * written before fingerprints existed fall back to trying every unlocked or
 * persisted key. When nothing works, prompts once for the passphrase to
 * unlock the remaining keyring members, then retries. Throws FbqencError
 * when the file's key is unavailable on this device.
 */
export async function resolveMasterFileKey(scope, header, { prompt = true } = {}) {
  const wanted = header?.keyCheck ? keyIdFromDigest(header.keyCheck) : "";
  const kr = await loadMasterKeyring(scope);

  // Candidate secret ids, fingerprint match first.
  const ids = new Set();
  if (wanted) {
    ids.add(wanted);
    for (const sid of kr.keyIds.values()) if (sid === wanted) ids.add(sid);
    for (const [envId, sid] of kr.keyIds) if (sid === wanted) ids.add(envId);
  }
  for (const sid of kr.keyIds.values()) ids.add(sid);
  for (const envId of kr.keys.keys()) ids.add(envId);
  for (const [sid] of allUnlockedKeys(scope)) ids.add(sid);
  const ordered = wanted
    ? [wanted, ...[...ids].filter((x) => x !== wanted)]
    : [...ids];

  const attempt = async () => {
    for (const sid of ordered) {
      const kek = await unlockedKekFor(scope, sid);
      if (!kek) continue;
      try {
        return await unwrapFileKey(kek, header);
      } catch {
        /* wrong key — try next */
      }
    }
    return null;
  };

  const fileKey = await attempt();
  if (fileKey) return fileKey;

  // Lazy passphrase prompt to unlock remaining keyring members.
  if (!prompt || !passphrasePrompter) {
    throw new FbqencError(
      "File terenkripsi dengan master key yang belum di-unlock di device ini",
      "auth",
    );
  }
  const result = await passphrasePrompter({ scope, isNew: false, attempt: 0 });
  if (!result || (typeof result.passphrase !== "string" && !result.recoveryWords && !result.usePasskey)) {
    throw new FbqencError("Dibatalkan pengguna", "auth");
  }
  try {
    if (result.usePasskey) {
      await unlockMasterKeyWithPasskey(scope, kr);
    } else if (result.recoveryWords) {
      const kek = await unlockWithRecoveryCode(scope, result.recoveryWords);
      await adoptUnlockedKek(scope, kek);
    } else if (typeof result.passphrase === "string") {
      await unlockKeyringWithPassphrase(scope, kr, result.passphrase);
    }
  } catch (err) {
    if (err instanceof FbqencError) throw err;
    throw new FbqencError("Master key tidak dapat dibuka", "auth");
  }
  const retry = await attempt();
  if (retry) return retry;
  throw new FbqencError(
    "File ini terenkripsi dengan master key yang tidak dikenal di device ini",
    "auth",
  );
}
