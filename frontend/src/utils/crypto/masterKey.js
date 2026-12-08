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

async function deriveKekPbkdf2(passphrase, salt, iterations) {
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
    false, // non-extractable
    ["encrypt", "decrypt"],
  );
}

async function deriveKekArgon2id(passphrase, salt, params) {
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
    false, // non-extractable
    ["encrypt", "decrypt"],
  );
}

// `params` mirrors the JSON envelope fields: kdfId + kdf params + salt.
async function deriveKek(passphrase, params) {
  const salt =
    params.salt instanceof Uint8Array
      ? params.salt
      : b64decode(params.salt);
  if (params.kdfId === KDF_ID_ARGON2ID) {
    return deriveKekArgon2id(passphrase, salt, {
      memoryKiB: params.memoryKiB ?? ARGON2ID_PARAMS.memoryKiB,
      iterations: params.iterations ?? ARGON2ID_PARAMS.iterations,
      parallelism: params.parallelism ?? ARGON2ID_PARAMS.parallelism,
    });
  }
  return deriveKekPbkdf2(
    passphrase,
    salt,
    params.iterations || PBKDF2_ITERATIONS,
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

// Creates a new master-key envelope for `passphrase` and returns
// { envelope, kek }. The envelope is safe to persist; kek stays in memory.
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
  const kek = await deriveKek(passphrase, params);
  const verifier = await makeVerifier(kek);
  const envelope = {
    v: 1,
    kdf: "Argon2id",
    kdfId: KDF_ID_ARGON2ID,
    memoryKiB: ARGON2ID_PARAMS.memoryKiB,
    iterations: ARGON2ID_PARAMS.iterations,
    parallelism: ARGON2ID_PARAMS.parallelism,
    salt: b64encode(salt),
    verifier: b64encode(verifier),
  };
  return { envelope, kek };
}

// Unlocks an envelope with `passphrase`; returns the non-extractable KEK.
// Throws FbqencError('auth') on wrong passphrase.
export async function unlockMasterKey(passphrase, envelope) {
  assertCrypto();
  if (
    !envelope ||
    (envelope.kdfId !== KDF_ID_ARGON2ID && envelope.kdfId !== KDF_ID_PBKDF2)
  ) {
    throw new FbqencError("Format envelope master key tidak didukung", "unsupported");
  }
  const kek = await deriveKek(passphrase, envelope);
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
export async function loadMasterEnvelope(scope) {
  try {
    return await idbGet(scope);
  } catch {
    return null; // IndexedDB unavailable (private mode etc.)
  }
}

export async function saveMasterEnvelope(scope, envelope) {
  try {
    await idbPut(scope, envelope);
    return true;
  } catch {
    return false;
  }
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
    v: 1,
    kdf: data.kdf || "PBKDF2-SHA256",
    kdfId: data.kdfId,
    iterations: data.iterations,
    memoryKiB: data.memoryKiB,
    parallelism: data.parallelism,
    salt: data.salt,
    verifier: data.verifier,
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
  if (cached) return cached;

  let envelope = await loadMasterEnvelope(scope);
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
    if (!result || typeof result.passphrase !== "string") {
      throw new FbqencError("Dibatalkan pengguna", "auth");
    }
    try {
      if (!envelope) {
        const created = await createMasterKey(result.passphrase);
        envelope = created.envelope;
        const saved = await saveMasterEnvelope(scope, envelope);
        if (!saved) {
          // Envelope only lives in memory for this session.
        }
        cacheUnlockedKey(scope, created.kek);
        return created.kek;
      }
      const kek = await unlockMasterKey(result.passphrase, envelope);
      cacheUnlockedKey(scope, kek);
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
