// FBQENC v1 container format — see ENCRYPTION_FORMAT.md at repo root.
// Platform-agnostic: AES-256-GCM + chunked deterministic nonces.
// All multi-byte integers are little-endian unless noted otherwise.

export const FBQENC_MAGIC = "FBQENC";
export const FBQENC_MAGIC_BYTES = new TextEncoder().encode(FBQENC_MAGIC);
export const FBQENC_VERSION = 1;
export const HEADER_SIZE = 128;
export const NONCE_SIZE = 12;
export const TAG_SIZE = 16;
export const FILE_KEY_SIZE = 32;
export const WRAPPED_KEY_SIZE = FILE_KEY_SIZE + TAG_SIZE; // 48
export const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MiB
export const MIN_CHUNK_SIZE = 4096;
export const MAX_CHUNK_SIZE = 64 * 1024 * 1024; // 64 MiB

export const KDF_ID_ARGON2ID = 1;
export const KDF_ID_PBKDF2 = 2;
export const PBKDF2_ITERATIONS = 600000;
export const KEYCHECK_PLAINTEXT = "FBQENC-KEYCHECK-v1";

// The 32-byte reserved header area (offset 96..127) stores the SHA-256
// fingerprint of the master secret that wrapped this file's key. It is NOT
// covered by wrap_aad, so old parsers ignore it and new parsers can select
// the right key from a multi-keyring without trial decryption.
export const HEADER_KEYCHECK_OFFSET = 96;
export const HEADER_KEYCHECK_SIZE = 32;

// Short stable id derived from a master-secret fingerprint — used as the
// keyring map key. First 8 bytes as hex (16 chars).
export function keyIdFromDigest(digest) {
  if (!digest || digest.length < 8) return "";
  let s = "";
  for (let i = 0; i < 8; i++) s += digest[i].toString(16).padStart(2, "0");
  return s;
}

const MAGIC_LEN = FBQENC_MAGIC_BYTES.length; // 6

export class FbqencError extends Error {
  constructor(message, code) {
    super(message);
    this.name = "FbqencError";
    this.code = code; // 'magic' | 'version' | 'corrupt' | 'truncated' | 'unsupported' | 'auth'
  }
}

function assertCrypto() {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new FbqencError(
      "Web Crypto API tidak tersedia (perlu HTTPS/localhost)",
      "unsupported",
    );
  }
}

export function hasMagicBytes(bytes) {
  if (!bytes || bytes.length < MAGIC_LEN) return false;
  for (let i = 0; i < MAGIC_LEN; i++) {
    if (bytes[i] !== FBQENC_MAGIC_BYTES[i]) return false;
  }
  return true;
}

// ---------- header ----------

function wrapAadBytes({ plaintextSize, chunkSize, chunkCount, baseNonce }) {
  // magic[6] || version[1] || flags[1] || plaintext_size u64 || chunk_size u32
  // || chunk_count u32 || base_nonce[12]
  const aad = new Uint8Array(MAGIC_LEN + 1 + 1 + 8 + 4 + 4 + NONCE_SIZE);
  const dv = new DataView(aad.buffer);
  let o = 0;
  aad.set(FBQENC_MAGIC_BYTES, o); o += MAGIC_LEN;
  aad[o++] = FBQENC_VERSION;
  aad[o++] = 0; // flags
  dv.setBigUint64(o, BigInt(plaintextSize), true); o += 8;
  dv.setUint32(o, chunkSize, true); o += 4;
  dv.setUint32(o, chunkCount, true); o += 4;
  aad.set(baseNonce, o);
  return aad;
}

export function chunkAadBytes(index, plaintextSize) {
  // magic[6] || version[1] || chunk_index u32 || plaintext_size u64
  const aad = new Uint8Array(MAGIC_LEN + 1 + 4 + 8);
  const dv = new DataView(aad.buffer);
  let o = 0;
  aad.set(FBQENC_MAGIC_BYTES, o); o += MAGIC_LEN;
  aad[o++] = FBQENC_VERSION;
  dv.setUint32(o, index, true); o += 4;
  dv.setBigUint64(o, BigInt(plaintextSize), true);
  return aad;
}

export function chunkCountFor(plaintextSize, chunkSize) {
  if (plaintextSize === 0) return 0;
  return Math.ceil(plaintextSize / chunkSize);
}

export function lastChunkPlainLen(plaintextSize, chunkSize, chunkCount) {
  if (chunkCount === 0) return 0;
  const rem = plaintextSize % chunkSize;
  return rem === 0 ? chunkSize : rem;
}

// Plaintext length of chunk `index`.
export function chunkPlainLen(index, plaintextSize, chunkSize) {
  const count = chunkCountFor(plaintextSize, chunkSize);
  if (index === count - 1) return lastChunkPlainLen(plaintextSize, chunkSize, count);
  return chunkSize;
}

// On-disk record size for chunk `index`: ciphertext + 16-byte GCM tag.
export function chunkRecordSize(index, plaintextSize, chunkSize) {
  return chunkPlainLen(index, plaintextSize, chunkSize) + TAG_SIZE;
}

export function expectedCiphertextSize(plaintextSize, chunkSize) {
  const count = chunkCountFor(plaintextSize, chunkSize);
  let total = HEADER_SIZE;
  for (let i = 0; i < count; i++) total += chunkRecordSize(i, plaintextSize, chunkSize);
  return total;
}

// nonce_i = base_nonce[0..4] || u64BE( u64BE(base_nonce[4..12]) XOR index )
export function deriveChunkNonce(baseNonce, index) {
  const nonce = new Uint8Array(NONCE_SIZE);
  nonce.set(baseNonce.subarray(0, 4));
  let tail = 0n;
  for (let i = 4; i < NONCE_SIZE; i++) tail = (tail << 8n) | BigInt(baseNonce[i]);
  tail ^= BigInt(index);
  for (let i = NONCE_SIZE - 1; i >= 4; i--) {
    nonce[i] = Number(tail & 0xffn);
    tail >>= 8n;
  }
  return nonce;
}

// Serialize the 128-byte header. `wrappedKey` is the 48-byte AES-GCM output
// (32B ciphertext + 16B tag) of the file key under the master KEK.
export function buildHeader({ plaintextSize, wrapNonce, wrappedKey, chunkSize, baseNonce, keyCheck }) {
  const chunkCount = chunkCountFor(plaintextSize, chunkSize);
  const header = new Uint8Array(HEADER_SIZE);
  const dv = new DataView(header.buffer);
  header.set(FBQENC_MAGIC_BYTES, 0);
  header[6] = FBQENC_VERSION;
  header[7] = 0; // flags
  dv.setBigUint64(8, BigInt(plaintextSize), true);
  header.set(wrapNonce, 16);
  header.set(wrappedKey, 28);
  dv.setUint32(76, chunkSize, true);
  dv.setUint32(80, chunkCount, true);
  header.set(baseNonce, 84);
  // 96..127 reserved: keyCheck fingerprint when provided, else zeros.
  if (keyCheck) {
    header.set(keyCheck.subarray(0, HEADER_KEYCHECK_SIZE), HEADER_KEYCHECK_OFFSET);
  }
  return header;
}

// Parse + validate a 128-byte header. Throws FbqencError on any violation
// of ENCRYPTION_FORMAT.md §2.
export function parseHeader(headerBytes) {
  if (!(headerBytes instanceof Uint8Array) || headerBytes.length !== HEADER_SIZE) {
    throw new FbqencError("Header FBQENC tidak lengkap", "truncated");
  }
  if (!hasMagicBytes(headerBytes)) {
    throw new FbqencError("Magic bytes FBQENC tidak cocok", "magic");
  }
  const version = headerBytes[6];
  if (version !== FBQENC_VERSION) {
    throw new FbqencError(`Versi format tidak didukung: ${version}`, "unsupported");
  }
  const dv = new DataView(headerBytes.buffer, headerBytes.byteOffset, HEADER_SIZE);
  const plaintextSize = Number(dv.getBigUint64(8, true));
  const wrapNonce = headerBytes.slice(16, 28);
  const wrappedKey = headerBytes.slice(28, 76);
  const chunkSize = dv.getUint32(76, true);
  const chunkCount = dv.getUint32(80, true);
  const baseNonce = headerBytes.slice(84, 96);
  const checkBytes = headerBytes.slice(HEADER_KEYCHECK_OFFSET, HEADER_KEYCHECK_OFFSET + HEADER_KEYCHECK_SIZE);
  const keyCheck = checkBytes.some((b) => b !== 0) ? checkBytes : null;

  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) {
    throw new FbqencError(`chunk_size tidak valid: ${chunkSize}`, "corrupt");
  }
  const expectedCount = chunkCountFor(plaintextSize, chunkSize);
  if (chunkCount !== expectedCount) {
    throw new FbqencError(
      `chunk_count tidak cocok: ${chunkCount} vs ${expectedCount}`,
      "corrupt",
    );
  }
  return { plaintextSize, wrapNonce, wrappedKey, chunkSize, chunkCount, baseNonce, keyCheck };
}

// ---------- low-level AES-GCM helpers ----------

async function importAesKey(rawKeyBytes, usages) {
  return globalThis.crypto.subtle.importKey("raw", rawKeyBytes, "AES-GCM", false, usages);
}

async function aesGcmEncrypt(key, nonce, plaintext, aad) {
  return new Uint8Array(
    await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      plaintext,
    ),
  );
}

async function aesGcmDecrypt(key, nonce, data, aad) {
  return new Uint8Array(
    await globalThis.crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      data,
    ),
  );
}

async function encryptChunkRecord(fileKey, baseNonce, index, plain, plaintextSize) {
  const nonce = deriveChunkNonce(baseNonce, index);
  const aad = chunkAadBytes(index, plaintextSize);
  return aesGcmEncrypt(fileKey, nonce, plain, aad); // ciphertext || 16-byte tag
}

async function decryptChunkRecord(fileKey, baseNonce, index, record, plaintextSize) {
  const nonce = deriveChunkNonce(baseNonce, index);
  const aad = chunkAadBytes(index, plaintextSize);
  try {
    return await aesGcmDecrypt(fileKey, nonce, record, aad);
  } catch {
    throw new FbqencError(`Chunk ${index} gagal autentikasi (file rusak atau key salah)`, "auth");
  }
}

// Wrap the per-file key under the master KEK. Returns { wrapNonce, wrappedKey }.
export async function wrapFileKey(masterKek, plaintextSize, chunkSize, baseNonce, fileKeyBytes) {
  assertCrypto();
  const wrapNonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
  const aad = wrapAadBytes({
    plaintextSize,
    chunkSize,
    chunkCount: chunkCountFor(plaintextSize, chunkSize),
    baseNonce,
  });
  const wrappedKey = await aesGcmEncrypt(masterKek, wrapNonce, fileKeyBytes, aad);
  return { wrapNonce, wrappedKey };
}

// Wrap raw file-key bytes under `kek` using the header-bound AAD.
// Used both for the master-key wrap (stored in the container header) and
// for share-link wraps (stored in share settings, see ENCRYPTION_FORMAT.md §4.2).
export async function wrapRawFileKey(kek, header, fileKeyBytes) {
  assertCrypto();
  const wrapNonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
  const aad = wrapAadBytes({
    plaintextSize: header.plaintextSize,
    chunkSize: header.chunkSize,
    chunkCount: header.chunkCount,
    baseNonce: header.baseNonce,
  });
  const wrappedKey = await aesGcmEncrypt(kek, wrapNonce, fileKeyBytes, aad);
  return { wrapNonce, wrappedKey };
}

// Unwrap the per-file key. Returns raw 32-byte file key.
// `wrap` optionally overrides the nonce/ciphertext taken from the header —
// used by share links whose wrapped key lives in share settings instead.
// Throws FbqencError('auth') on wrong key / tampered header.
export async function unwrapFileKey(masterKek, header, wrap) {
  assertCrypto();
  const aad = wrapAadBytes({
    plaintextSize: header.plaintextSize,
    chunkSize: header.chunkSize,
    chunkCount: header.chunkCount,
    baseNonce: header.baseNonce,
  });
  const wrapNonce = wrap?.wrapNonce ?? header.wrapNonce;
  const wrappedKey = wrap?.wrappedKey ?? header.wrappedKey;
  let raw;
  try {
    raw = await aesGcmDecrypt(masterKek, wrapNonce, wrappedKey, aad);
  } catch {
    throw new FbqencError("Gagal membuka file key — passphrase salah atau file rusak", "auth");
  }
  if (raw.length !== FILE_KEY_SIZE) {
    throw new FbqencError("File key tidak valid", "corrupt");
  }
  return raw;
}

// ---------- streaming transforms ----------

function toUint8(chunk) {
  if (chunk instanceof Uint8Array) return chunk;
  if (typeof chunk === "string") return new TextEncoder().encode(chunk);
  return new Uint8Array(chunk);
}

function concatBytes(a, b) {
  if (a.length === 0) return b;
  if (b.length === 0) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

// Creates the header + a TransformStream that encrypts a plaintext stream
// into FBQENC chunk records. `plaintextSize` must be known upfront (File.size).
// The caller must emit `header` first, then pipe plaintext through `stream`.
export async function createEncryptor(masterKek, plaintextSize, chunkSize = DEFAULT_CHUNK_SIZE, keyCheck = null) {
  assertCrypto();
  const fileKeyBytes = globalThis.crypto.getRandomValues(new Uint8Array(FILE_KEY_SIZE));
  const baseNonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
  const { wrapNonce, wrappedKey } = await wrapFileKey(
    masterKek, plaintextSize, chunkSize, baseNonce, fileKeyBytes,
  );
  const header = buildHeader({ plaintextSize, wrapNonce, wrappedKey, chunkSize, baseNonce, keyCheck });
  const fileKey = await importAesKey(fileKeyBytes, ["encrypt"]);
  const chunkCount = chunkCountFor(plaintextSize, chunkSize);

  let pending = new Uint8Array(0);
  let index = 0;
  let produced = 0;

  const stream = new TransformStream({
    async transform(chunk, controller) {
      pending = concatBytes(pending, toUint8(chunk));
      // Emit every full chunk; a final partial chunk is handled in flush().
      // The last record is only emitted here when it is also a full chunk —
      // flush() validates that nothing is left over either way.
      while (pending.length >= chunkSize && index < chunkCount) {
        const plainLen = chunkPlainLen(index, plaintextSize, chunkSize);
        if (pending.length < plainLen) break; // wait for more data
        const plain = pending.subarray(0, plainLen);
        pending = pending.subarray(plainLen);
        controller.enqueue(
          await encryptChunkRecord(fileKey, baseNonce, index, plain, plaintextSize),
        );
        index++;
        produced += plainLen;
      }
    },
    async flush(controller) {
      const remaining = plaintextSize - produced;
      if (pending.length !== remaining) {
        throw new FbqencError(
          `Ukuran plaintext tidak cocok: sisa ${pending.length}, diharapkan ${remaining}`,
          "corrupt",
        );
      }
      if (remaining > 0) {
        controller.enqueue(
          await encryptChunkRecord(fileKey, baseNonce, index, pending, plaintextSize),
        );
        index++;
        produced += remaining;
      }
      if (index !== chunkCount || produced !== plaintextSize) {
        throw new FbqencError("Stream plaintext terpotong", "truncated");
      }
    },
  });

  return { header, stream };
}

// Creates a TransformStream that consumes an FBQENC ciphertext stream
// (header first) and emits plaintext. The master KEK must already be unlocked.
// Resolves to { stream, plaintextSize } once the header has been parsed —
// header parsing is async, so use `ready` before piping.
// `unwrapFn(header)` may replace the default master-KEK unwrap — used by
// share links that carry their own wrapped file key (see resources.js).
export function createDecryptor(masterKek, unwrapFn) {
  assertCrypto();
  let fileKey = null;
  let header = null;
  let pending = new Uint8Array(0);
  let headerDone = false;
  let index = 0;
  let produced = 0;

  // Resolves with the parsed header once the first 128 bytes arrive and the
  // file key has been unwrapped (rejects on bad passphrase / corrupt header).
  let resolveHeader;
  const headerReady = new Promise((resolve, reject) => {
    resolveHeader = { resolve, reject };
  });
  // Mark handled so early failures don't surface as unhandled rejections;
  // callers awaiting headerReady still observe the rejection.
  headerReady.catch(() => {});

  const stream = new TransformStream({
    async transform(chunk, controller) {
      pending = concatBytes(pending, toUint8(chunk));
      if (!headerDone) {
        if (pending.length < HEADER_SIZE) return;
        const headerBytes = pending.subarray(0, HEADER_SIZE);
        pending = pending.subarray(HEADER_SIZE);
        try {
          header = parseHeader(new Uint8Array(headerBytes));
          const rawKey = unwrapFn
            ? await unwrapFn(header)
            : await unwrapFileKey(masterKek, header);
          fileKey = await importAesKey(rawKey, ["decrypt"]);
        } catch (err) {
          resolveHeader.reject(err);
          throw err;
        }
        headerDone = true;
        resolveHeader.resolve(header);
      }
      // Drain every complete chunk record. Record sizes are known upfront:
      // all records are chunkSize+TAG except the last, which may be smaller.
      while (index < header.chunkCount) {
        const plainLen = chunkPlainLen(index, header.plaintextSize, header.chunkSize);
        const recordLen = plainLen + TAG_SIZE;
        const isLast = index === header.chunkCount - 1;
        // For non-last records we can consume as soon as the full record
        // arrived; for the last record we must wait for flush() to detect
        // trailing garbage — but its length is also fixed, so consume it too
        // and let flush() verify nothing remains.
        if (pending.length < recordLen) break;
        if (isLast && pending.length > recordLen) {
          // Extra bytes after the final record: still decrypt the record,
          // flush() will reject the remainder.
        }
        const record = pending.subarray(0, recordLen);
        pending = pending.subarray(recordLen);
        controller.enqueue(
          await decryptChunkRecord(fileKey, header.baseNonce, index, record, header.plaintextSize),
        );
        index++;
        produced += plainLen;
      }
    },
    async flush(_controller) {
      if (!headerDone) {
        const err = new FbqencError("Stream terpotong sebelum header lengkap", "truncated");
        resolveHeader.reject(err);
        throw err;
      }
      if (index !== header.chunkCount || produced !== header.plaintextSize) {
        throw new FbqencError("Stream ciphertext terpotong", "truncated");
      }
      if (pending.length !== 0) {
        throw new FbqencError("Data ciphertext berlebih setelah chunk terakhir", "corrupt");
      }
    },
  });

  return {
    stream,
    // Resolves with the parsed header once it arrives; rejects on
    // bad passphrase / unsupported version / corrupt header.
    headerReady,
    get headerInfo() {
      return header;
    },
    get plaintextSize() {
      return header ? header.plaintextSize : null;
    },
  };
}

// ---------- convenience blob helpers ----------

function prependChunk(first, readable) {
  const reader = readable.getReader();
  let sentFirst = false;
  return new ReadableStream({
    async pull(controller) {
      if (!sentFirst) {
        sentFirst = true;
        controller.enqueue(first);
        return;
      }
      const { done, value } = await reader.read();
      if (done) {
        controller.close();
        reader.releaseLock();
        return;
      }
      controller.enqueue(value);
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
}

// SHA-256 fingerprint of the raw key bytes — stored in the header reserved
// area so decryptors can pick the right master key from a keyring.
// Returns null for non-extractable keys (e.g. share KEKs).
export async function kekFingerprint(kek) {
  try {
    const raw = await globalThis.crypto.subtle.exportKey("raw", kek);
    const digest = await globalThis.crypto.subtle.digest("SHA-256", raw);
    return new Uint8Array(digest);
  } catch {
    return null;
  }
}

// Encrypts a whole Blob/File into an FBQENC container Blob.
// Buffers the ciphertext in memory (browser Blob); suitable for the
// upload path which re-chunks the result anyway. Stamps the master-key
// fingerprint into the header unless `keyCheck` is explicitly null.
export async function encryptBlob(blob, masterKek, chunkSize = DEFAULT_CHUNK_SIZE, keyCheck) {
  assertCrypto();
  const check = keyCheck === undefined ? await kekFingerprint(masterKek) : keyCheck;
  const { header, stream } = await createEncryptor(masterKek, blob.size, chunkSize, check);
  const cipherStream = blob.stream().pipeThrough(stream);
  const container = prependChunk(header, cipherStream);
  return new Response(container).blob();
}

// Decrypts a whole FBQENC container into a plaintext Blob.
// `container` may be a Blob or a ReadableStream of ciphertext bytes.
// `onProgress(loadedPlainBytes, plaintextSize|null)` is optional.
export async function decryptBlob(container, masterKek, onProgress, unwrapFn) {
  assertCrypto();
  const dec = createDecryptor(masterKek, unwrapFn);
  const srcStream =
    typeof container?.stream === "function" ? container.stream() : container;
  const plainStream = srcStream.pipeThrough(dec.stream);
  const reader = plainStream.getReader();
  const parts = [];
  let loaded = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
    loaded += value.length;
    if (onProgress) onProgress(loaded, dec.plaintextSize);
  }
  await dec.headerReady;
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return new Blob([out]);
}

// True when a listing item looks like an FBQENC-encrypted container:
// either flagged by the index (`encrypted`) or carrying the `.enc` suffix.
export function isEncryptedItem(item) {
  if (!item) return false;
  if (item.encrypted === true) return true;
  const name = item.name || item.path?.split("/").pop() || "";
  return name.toLowerCase().endsWith(".enc");
}

// Original download name for an encrypted container: strip the `.enc` suffix.
export function encryptedDisplayName(name) {
  return typeof name === "string" && name.toLowerCase().endsWith(".enc")
    ? name.slice(0, -".enc".length)
    : name;
}
