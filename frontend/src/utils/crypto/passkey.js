// Passkey (WebAuthn PRF) unlock for FBQENC master keys.
//
// A platform authenticator (Touch ID, Windows Hello, Android fingerprint,
// security key) holds a PRF secret per credential. Evaluating the PRF with a
// fixed salt yields a stable 32-byte secret that never leaves the
// authenticator boundary in usable form — we use it as an AES-GCM KEK to wrap
// the raw master secret. The wrapped blob is stored server-side per user
// (GET/PUT /api/encryption/passkeys), so any device with a registered
// passkey can unlock with biometrics/PIN instead of typing the passphrase.
//
// The PRF output itself is never transmitted or stored. This module stays
// free of masterKey.js imports to avoid a circular dependency — callers
// turn the unwrapped master-secret bytes into a CryptoKey themselves.

import { FbqencError } from "./fbqenc.js";
import {
  getPasskeyEntries,
  putPasskeyEntries,
  deletePasskeyEntries,
} from "@/api/encryption.js";

const encoder = new TextEncoder();
const PASSKEY_AAD = encoder.encode("fbqenc-passkey-v1");
const PRF_SALT_SIZE = 32;
const CHALLENGE_SIZE = 32;

function assertWebAuthn() {
  if (
    typeof window === "undefined" ||
    typeof window.PublicKeyCredential === "undefined" ||
    !window.navigator?.credentials
  ) {
    throw new FbqencError("WebAuthn tidak didukung di browser ini", "unsupported");
  }
}

export function passkeySupported() {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof window.navigator?.credentials?.get === "function"
  );
}

// True when a platform authenticator (biometrics/PIN, not roaming keys)
// is available. PRF support itself is verified lazily — most platform
// authenticators implement the PRF extension.
export async function platformAuthenticatorAvailable() {
  assertWebAuthn();
  try {
    return await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

function b64encodeBytes(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function b64decodeBytes(b64) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

// SHA-256 fingerprint of the raw master secret — lets unlock detect a
// stale/wrong passkey entry before caching a bad key. Not a MAC.
async function masterSecretCheck(masterBytes) {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", masterBytes);
  return b64encodeBytes(new Uint8Array(digest));
}

async function verifyEntryCheck(masterBytes, check) {
  if (typeof check !== "string" || !check) return true; // legacy entry
  return (await masterSecretCheck(masterBytes)) === check;
}

function rpId() {
  return window.location.hostname;
}

async function userHandle(username) {
  // WebAuthn user.id must be <=64 bytes; hash long usernames.
  const raw = encoder.encode(username || "user");
  if (raw.length <= 64) return raw;
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", raw));
}

function credentialIdB64(credential) {
  return b64encodeBytes(new Uint8Array(credential.rawId));
}

function idToBufferSource(b64) {
  const bytes = b64decodeBytes(b64);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

async function aesGcmEncrypt(keyBytes, plaintext, aad) {
  const key = await globalThis.crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-GCM", length: 256 }, false, ["encrypt"],
  );
  const nonce = randomBytes(12);
  const ct = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    key, plaintext,
  );
  return { nonce: b64encodeBytes(nonce), ct: b64encodeBytes(new Uint8Array(ct)) };
}

async function aesGcmDecrypt(keyBytes, nonceB64, ctB64, aad) {
  const key = await globalThis.crypto.subtle.importKey(
    "raw", keyBytes, { name: "AES-GCM", length: 256 }, false, ["decrypt"],
  );
  const pt = await globalThis.crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decodeBytes(nonceB64), additionalData: aad, tagLength: 128 },
    key, b64decodeBytes(ctB64),
  );
  return new Uint8Array(pt);
}

// Returns the stored passkey entry map: { "<credIdB64>": {salt,nonce,ct,createdAt} }.
export async function listPasskeyEntries() {
  const map = await getPasskeyEntries();
  return map && typeof map === "object" ? map : {};
}

// Registers a new platform passkey and stores a PRF-wrapped copy of the
// master secret server-side. `kek` must be the extractable master CryptoKey.
// Returns the credential id (base64) on success.
export async function registerPasskeyUnlock(kek, username) {
  assertWebAuthn();
  const masterBytes = new Uint8Array(
    await globalThis.crypto.subtle.exportKey("raw", kek),
  );

  const entries = await listPasskeyEntries();
  const salt = randomBytes(PRF_SALT_SIZE);
  const challenge = randomBytes(CHALLENGE_SIZE);
  const excludeIds = Object.keys(entries).map((id) => ({
    type: "publicKey",
    id: idToBufferSource(id),
  }));

  const createOptions = {
    challenge,
    rp: { name: "FileBrowser Quantum", id: rpId() },
    user: {
      id: await userHandle(username),
      name: username || "user",
      displayName: username || "user",
    },
    pubKeyCredParams: [{ type: "publicKey", alg: -7 }, { type: "publicKey", alg: -257 }],
    timeout: 60000,
    attestation: "none",
    authenticatorSelection: {
      authenticatorAttachment: "platform",
      userVerification: "required",
      residentKey: "preferred",
    },
    excludeCredentials: excludeIds,
    extensions: {
      prf: { eval: { byCredential: { create: [{ salt }] } } },
    },
  };

  const credential = await navigator.credentials.create({
    publicKey: createOptions,
  });
  if (!credential) {
    throw new FbqencError("Pembuatan passkey dibatalkan", "auth");
  }

  const ext = credential.getClientExtensionResults?.();
  const prfOut = ext?.prf?.results?.create?.first;
  if (!prfOut) {
    // Authenticator did not return a PRF secret — cannot use for unlock.
    throw new FbqencError("Authenticator tidak mendukung PRF", "unsupported");
  }

  const wrapped = await aesGcmEncrypt(
    new Uint8Array(prfOut), masterBytes, PASSKEY_AAD,
  );

  const credId = credentialIdB64(credential);
  entries[credId] = {
    salt: b64encodeBytes(salt),
    nonce: wrapped.nonce,
    ct: wrapped.ct,
    check: await masterSecretCheck(masterBytes),
    createdAt: Date.now(),
  };
  await putPasskeyEntries(entries);
  return credId;
}

// Removes one passkey entry (by credential id) or all entries when id is
// omitted. Returns the remaining entry count.
export async function removePasskeyEntry(credId = null) {
  const entries = await listPasskeyEntries();
  if (credId) {
    delete entries[credId];
  } else {
    for (const k of Object.keys(entries)) delete entries[k];
  }
  const count = Object.keys(entries).length;
  if (count === 0) {
    await deletePasskeyEntries();
  } else {
    await putPasskeyEntries(entries);
  }
  return count;
}

// Attempts passkey unlock: shows the OS biometric/PIN prompt, evaluates the
// PRF for each registered credential until one unwraps, and returns the raw
// 32-byte master secret. Callers import it into a CryptoKey and cache it.
// Throws FbqencError on cancel/failure.
export async function unwrapMasterSecretWithPasskey() {
  assertWebAuthn();
  const entries = await listPasskeyEntries();
  const ids = Object.keys(entries);
  if (ids.length === 0) {
    throw new FbqencError("Belum ada passkey terdaftar", "auth");
  }

  let lastErr = null;
  for (const credId of ids) {
    const entry = entries[credId];
    const challenge = randomBytes(CHALLENGE_SIZE);
    let assertion;
    try {
      assertion = await navigator.credentials.get({
        publicKey: {
          challenge,
          timeout: 60000,
          userVerification: "required",
          allowCredentials: [{ type: "publicKey", id: idToBufferSource(credId) }],
          extensions: {
            prf: { eval: { first: b64decodeBytes(entry.salt) } },
          },
        },
      });
    } catch (err) {
      lastErr = err;
      continue; // user cancelled or credential not on this authenticator
    }
    const ext = assertion?.getClientExtensionResults?.();
    const prfOut = ext?.prf?.results?.first;
    if (!prfOut) {
      lastErr = new FbqencError("PRF tidak didukung authenticator", "unsupported");
      continue;
    }
    try {
      const masterBytes = await aesGcmDecrypt(
        new Uint8Array(prfOut), entry.nonce, entry.ct, PASSKEY_AAD,
      );
      if (!(await verifyEntryCheck(masterBytes, entry.check))) {
        lastErr = new FbqencError(
          "Passkey entry tidak cocok dengan master key",
          "auth",
        );
        continue;
      }
      return masterBytes;
    } catch (err) {
      lastErr = err;
      continue;
    }
  }
  if (lastErr instanceof FbqencError) throw lastErr;
  throw new FbqencError("Passkey dibatalkan atau tidak cocok", "auth");
}
