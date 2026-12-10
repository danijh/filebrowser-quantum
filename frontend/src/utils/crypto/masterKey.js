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

// Adds a masterCheck to an envelope that lacks one, using the already
// unlocked key. Fire-and-forget — never blocks or fails the unlock.
async function maybeUpgradeEnvelopeCheck(scope, envelope, kek) {
  try {
    if (!envelope?.wrappedKey || envelope.masterCheck) return;
    const masterBytes = await exportMasterBytes(kek);
    const upgraded = { ...envelope, masterCheck: await masterSecretCheck(masterBytes) };
    await saveMasterEnvelope(scope, upgraded);
  } catch {
    // Best-effort upgrade only.
  }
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

// Server-side envelope sync state per scope: "done" | "conflict" | absent.
// The server copy is the canonical envelope so a new device/browser can
// unlock with just the passphrase. Local IndexedDB stays the fast cache.
const envelopeSyncState = new Map();

function isUserScope(scope) {
  return typeof scope === "string" && scope.startsWith("user:");
}

// Pushes a locally-held envelope to the server when the server has none (or
// the same one). A different server envelope means another device holds a
// different master secret — local wins (it is the key that encrypted this
// device's files), the conflict is logged once per session.
async function syncEnvelopeToServer(scope, envelope) {
  if (!isUserScope(scope)) return;
  const state = envelopeSyncState.get(scope);
  if (state === "done" || state === "conflict") return;
  try {
    const remote = await getMasterEnvelope();
    if (remote && envelopeId(remote) !== envelopeId(envelope)) {
      envelopeSyncState.set(scope, "conflict");
      console.warn(
        "[fbqenc] master key envelope conflict: this device holds a different " +
          "master secret than the server copy; keeping the local one",
      );
      return;
    }
    if (remote) {
      envelopeSyncState.set(scope, "done");
      return;
    }
    await putMasterEnvelope(envelope);
    envelopeSyncState.set(scope, "done");
  } catch (err) {
    // Offline or server without envelope support — retry next call.
    console.debug("[fbqenc] envelope sync failed:", err?.message || err);
  }
}

export async function loadMasterEnvelope(scope) {
  try {
    const local = await idbGet(scope);
    if (local) {
      void syncEnvelopeToServer(scope, local);
      return local;
    }
    // No local envelope — adopt the server copy so a new device/browser can
    // unlock with the passphrase alone.
    if (isUserScope(scope)) {
      const remote = await getMasterEnvelope();
      if (remote) {
        await idbPut(scope, remote);
        return remote;
      }
    }
    return null;
  } catch {
    return null; // IndexedDB unavailable (private mode etc.)
  }
}

export async function saveMasterEnvelope(scope, envelope) {
  try {
    await idbPut(scope, envelope);
  } catch {
    return false;
  }
  // Best-effort server copy so other devices can unlock with the passphrase.
  // A 409 means the server already holds a different master secret — the
  // local envelope still wins on this device; syncEnvelopeToServer will log
  // the conflict on the next load.
  if (isUserScope(scope)) {
    try {
      await putMasterEnvelope(envelope);
      envelopeSyncState.set(scope, "done");
    } catch (err) {
      if (err?.status === 409) {
        envelopeSyncState.set(scope, "conflict");
      }
    }
  }
  return true;
}

export async function deleteMasterEnvelope(scope) {
  try {
    const db = await dbReady();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).delete(scope);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    return false;
  }
  // NOTE: deliberately does not touch the server copy — deleting the local
  // envelope ("forget this device") must not strand other devices. The
  // server envelope is only replaced via saveMasterEnvelope or removed
  // explicitly through deleteMasterEnvelopeRemote.
  envelopeSyncState.delete(scope);
  return true;
}

// ---------- unlocked CryptoKey persistence ----------
//
// The unlocked file-wrap CryptoKey is stored in IndexedDB (structured clone
// keeps it non-extractable to page JS via subtle.exportKey only if created
// non-extractable — ours is extractable for the recovery flow, so treat this
// store as "remember this device"). Presence means this browser/profile can
// encrypt/decrypt without re-entering the passphrase; a new device still
// needs the passphrase or the recovery code.

const kekIdbKey = (scope) => `kek:${scope}`;

export async function saveMasterKeyCrypto(scope, kek, envelope = null) {
  try {
    await idbPut(kekIdbKey(scope), {
      kek,
      env: envelopeId(envelope),
    });
    return true;
  } catch {
    return false;
  }
}

// Returns { kek, env } or null. Legacy records that stored a bare CryptoKey
// (pre envelope-binding) are rejected: they may belong to a rotated master
// secret, and one passphrase/recovery unlock re-saves a bound record.
export async function loadMasterKeyCrypto(scope) {
  try {
    const value = await idbGet(kekIdbKey(scope));
    if (
      value &&
      typeof value === "object" &&
      value.kek instanceof CryptoKey
    ) {
      return { kek: value.kek, env: value.env || "" };
    }
    return null;
  } catch {
    return null;
  }
}

export async function deleteMasterKeyCrypto(scope) {
  try {
    const db = await dbReady();
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, "readwrite");
      tx.objectStore(STORE).delete(kekIdbKey(scope));
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
    return true;
  } catch {
    return false;
  }
}

// ---------- in-memory unlocked KEK cache ----------

const unlockedKeys = new Map(); // scope -> CryptoKey (non-extractable)

export function cacheUnlockedKey(scope, kek) {
  unlockedKeys.set(scope, kek);
}

export function getUnlockedKey(scope) {
  return unlockedKeys.get(scope) || null;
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

// Unlocks the master key via a registered platform passkey (biometric/PIN).
// The WebAuthn PRF output unwraps the stored master-secret blob; the result
// is cached exactly like a passphrase unlock. Throws FbqencError on cancel.
async function unlockMasterKeyWithPasskey(scope, envelope) {
  const { unwrapMasterSecretWithPasskey } = await import("./passkey.js");
  const masterBytes = await unwrapMasterSecretWithPasskey();
  // When the envelope carries a masterCheck (stamped by a passphrase
  // unlock), the passkey secret must match it — otherwise the passkey wraps
  // a stale master secret and would silently shadow the canonical key.
  if (!(await verifyMasterCheck(masterBytes, envelope?.masterCheck))) {
    throw new FbqencError(
      "Passkey tidak cocok dengan master key saat ini",
      "auth",
    );
  }
  const kek = await importMasterKey(masterBytes);
  cacheUnlockedKey(scope, kek);
  await saveMasterKeyCrypto(scope, kek, envelope);
  return kek;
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
 * envelope when needed. Creates a new envelope on first use.
 * Throws FbqencError when cancelled or crypto is unavailable.
 */
export async function ensureMasterKey(scope, { createIfMissing = true } = {}) {
  const cached = getUnlockedKey(scope);
  if (cached) {
    // Fire-and-forget: make sure the server envelope copy exists/is current
    // even when the unlocked key is already in memory (loadMasterEnvelope
    // triggers syncEnvelopeToServer for locally-held envelopes).
    void loadMasterEnvelope(scope);
    return cached;
  }

  let envelope = await loadMasterEnvelope(scope);
  const envId = envelopeId(envelope);

  // Unlocked key persisted in IndexedDB — this device stays unlocked without
  // re-asking the passphrase (or recovery code). Only trusted when it is
  // bound to the current envelope (or no envelope exists to contradict it);
  // a stale key from a rotated master secret is discarded so the passphrase
  // flow can heal the state instead of failing every decrypt.
  const persisted = await loadMasterKeyCrypto(scope);
  if (persisted) {
    if (!envId || !persisted.env || persisted.env === envId) {
      cacheUnlockedKey(scope, persisted.kek);
      return persisted.kek;
    }
    await deleteMasterKeyCrypto(scope);
  }

  if (!envelope && !createIfMissing) {
    throw new FbqencError("Master key belum diatur untuk user ini", "auth");
  }

  for (let attempt = 0; attempt < 3; attempt++) {
    if (!passphrasePrompter) {
      throw new FbqencError("Prompt passphrase master key belum terpasang", "unsupported");
    }
    const result = await passphrasePrompter({
      scope,
      isNew: !envelope,
      attempt,
    });
    if (!result || (typeof result.passphrase !== "string" && !result.recoveryWords && !result.usePasskey)) {
      throw new FbqencError("Dibatalkan pengguna", "auth");
    }
    try {
      // Passkey path: WebAuthn PRF unwraps the master secret — no KDF wait.
      // NOTE: no envelope check-upgrade here — the passkey secret is not
      // provably the envelope's secret, so stamping masterCheck could
      // corrupt the envelope. Only the passphrase path upgrades.
      if (result.usePasskey) {
        const kek = await unlockMasterKeyWithPasskey(scope, envelope);
        return kek;
      }
      // Recovery-code path: mnemonic unwraps the server blob directly.
      if (result.recoveryWords) {
        const kek = await unlockWithRecoveryCode(scope, result.recoveryWords);
        cacheUnlockedKey(scope, kek);
        await saveMasterKeyCrypto(scope, kek, envelope);
        return kek;
      }
      if (!envelope) {
        const created = await createMasterKey(result.passphrase);
        envelope = created.envelope;
        const saved = await saveMasterEnvelope(scope, envelope);
        if (!saved) {
          // Envelope only lives in memory for this session.
        }
        cacheUnlockedKey(scope, created.kek);
        await saveMasterKeyCrypto(scope, created.kek, envelope);
        // Offer recovery-code setup once; never blocks the upload.
        await offerRecoverySetup(scope, created.kek);
        return created.kek;
      }
      const kek = await unlockMasterKey(result.passphrase, envelope);
      cacheUnlockedKey(scope, kek);
      await saveMasterKeyCrypto(scope, kek, envelope);
      void maybeUpgradeEnvelopeCheck(scope, envelope, kek);
      return kek;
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
 * available on this device — memory cache or the envelope-bound IndexedDB
 * record. Returns null otherwise; never shows the passphrase prompt.
 */
export async function tryMasterKey(scope) {
  const cached = getUnlockedKey(scope);
  if (cached) return cached;

  const envelope = await loadMasterEnvelope(scope);
  const envId = envelopeId(envelope);
  const persisted = await loadMasterKeyCrypto(scope);
  if (persisted && (!envId || !persisted.env || persisted.env === envId)) {
    cacheUnlockedKey(scope, persisted.kek);
    return persisted.kek;
  }
  return null;
}
