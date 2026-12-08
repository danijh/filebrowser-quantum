import { webcrypto } from "node:crypto";
import { describe, expect, it } from "vitest";

if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
  globalThis.crypto = webcrypto;
}

import {
  chunkAadBytes,
  chunkCountFor,
  createDecryptor,
  createEncryptor,
  deriveChunkNonce,
  expectedCiphertextSize,
  FbqencError,
  hasMagicBytes,
  HEADER_SIZE,
  MIN_CHUNK_SIZE,
  parseHeader,
} from "./fbqenc.js";
import { createMasterKey, unlockMasterKey } from "./masterKey.js";

const CHUNK = MIN_CHUNK_SIZE; // 4096

function bytesToStream(bytes, slice = 997) {
  return new ReadableStream({
    start(controller) {
      for (let i = 0; i < bytes.length; i += slice) {
        controller.enqueue(bytes.subarray(i, i + slice));
      }
      controller.close();
    },
  });
}

async function collect(stream) {
  const reader = stream.getReader();
  const parts = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value);
  }
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

async function encryptBytes(kek, plain, chunkSize = CHUNK) {
  const { header, stream } = await createEncryptor(kek, plain.length, chunkSize);
  const cipher = await collect(
    bytesToStream(plain).pipeThrough(stream),
  );
  const out = new Uint8Array(header.length + cipher.length);
  out.set(header, 0);
  out.set(cipher, header.length);
  return out;
}

async function decryptBytes(kek, container) {
  const dec = createDecryptor(kek);
  const plain = await collect(
    bytesToStream(container, 1500).pipeThrough(dec.stream),
  );
  await dec.headerReady;
  return plain;
}

function randomBytes(n) {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

describe("fbqenc container", () => {
  it("round-trips a multi-chunk file", async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const plain = randomBytes(CHUNK * 2 + 1234);
    const container = await encryptBytes(kek, plain);

    expect(container.length).toBe(expectedCiphertextSize(plain.length, CHUNK));
    expect(hasMagicBytes(container)).toBe(true);

    const header = parseHeader(container.subarray(0, HEADER_SIZE));
    expect(header.plaintextSize).toBe(plain.length);
    expect(header.chunkCount).toBe(chunkCountFor(plain.length, CHUNK));

    const back = await decryptBytes(kek, container);
    expect(back).toEqual(plain);
  });

  it("round-trips an exact chunk multiple", async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const plain = randomBytes(CHUNK * 2);
    const container = await encryptBytes(kek, plain);
    const back = await decryptBytes(kek, container);
    expect(back).toEqual(plain);
  });

  it("round-trips an empty file", async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const plain = new Uint8Array(0);
    const container = await encryptBytes(kek, plain);
    expect(container.length).toBe(HEADER_SIZE);
    const back = await decryptBytes(kek, container);
    expect(back.length).toBe(0);
  });

  it("round-trips a tiny file", async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const plain = new TextEncoder().encode("hello world");
    const container = await encryptBytes(kek, plain);
    const back = await decryptBytes(kek, container);
    expect(new TextDecoder().decode(back)).toBe("hello world");
  });

  it("rejects a wrong master passphrase at unlock", async () => {
    const { envelope } = await createMasterKey("right passphrase");
    await expect(unlockMasterKey("wrong passphrase!", envelope)).rejects.toThrow(
      FbqencError,
    );
  });

  it("rejects decryption under a different master key", async () => {
    const { kek } = await createMasterKey("first passphrase");
    const { kek: otherKek } = await createMasterKey("second passphrase");
    const plain = randomBytes(5000);
    const container = await encryptBytes(kek, plain);
    await expect(decryptBytes(otherKek, container)).rejects.toThrow(FbqencError);
  });

  it("detects a flipped ciphertext byte", async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const plain = randomBytes(CHUNK + 10);
    const container = await encryptBytes(kek, plain);
    container[HEADER_SIZE + 5] ^= 0xff;
    await expect(decryptBytes(kek, container)).rejects.toThrow(FbqencError);
  });

  it("detects truncation", async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const plain = randomBytes(CHUNK * 2);
    const container = await encryptBytes(kek, plain);
    const truncated = container.subarray(0, container.length - 20);
    await expect(decryptBytes(kek, truncated)).rejects.toThrow(FbqencError);
  });

  it("detects appended garbage", async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const plain = randomBytes(100);
    const container = await encryptBytes(kek, plain);
    const padded = new Uint8Array(container.length + 10);
    padded.set(container, 0);
    padded.set(randomBytes(10), container.length);
    await expect(decryptBytes(kek, padded)).rejects.toThrow(FbqencError);
  });

  it("rejects bad magic", () => {
    const bad = new Uint8Array(HEADER_SIZE);
    bad.set([1, 2, 3, 4, 5, 6], 0);
    expect(() => parseHeader(bad)).toThrow(FbqencError);
  });

  it("derives unique nonces per chunk index", () => {
    const base = randomBytes(12);
    const n0 = deriveChunkNonce(base, 0);
    const n1 = deriveChunkNonce(base, 1);
    const n2 = deriveChunkNonce(base, 2);
    expect(n0).not.toEqual(n1);
    expect(n1).not.toEqual(n2);
    expect(n0.slice(0, 4)).toEqual(base.slice(0, 4));
  });

  it("builds deterministic chunk AAD", () => {
    const a = chunkAadBytes(3, 12345);
    const b = chunkAadBytes(3, 12345);
    const c = chunkAadBytes(4, 12345);
    expect(a).toEqual(b);
    expect(a).not.toEqual(c);
  });
});
