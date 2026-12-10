import { describe, expect, it } from "vitest";
import {
  FbqencError,
  bytesToBase64,
  createMasterKey,
  createShareKey,
  masterKeyFileName,
  parseMasterKeyFile,
  serializeMasterKeyFile,
  unlockMasterKey,
  unlockShareKey,
  unwrapShareFileKey,
} from "./masterKey.js";
import {
  KDF_ID_ARGON2ID,
  KDF_ID_PBKDF2,
  KEYCHECK_PLAINTEXT,
  NONCE_SIZE,
  createEncryptor,
  parseHeader,
  unwrapFileKey,
  wrapRawFileKey,
} from "./fbqenc.js";

const SCOPE = "user:alice";

describe("master key file export/import", () => {
  it("round-trips envelope through serialize/parse", { timeout: 30000 }, async () => {
    const { envelope } = await createMasterKey("correct horse battery");
    const text = serializeMasterKeyFile(SCOPE, envelope);
    const parsed = parseMasterKeyFile(text);
    expect(parsed.scope).toBe(SCOPE);
    expect(parsed.envelope.salt).toBe(envelope.salt);
    expect(parsed.envelope.verifier).toBe(envelope.verifier);
    expect(parsed.envelope.kdfId).toBe(envelope.kdfId);
  });

  it("imported envelope still unlocks with same passphrase", { timeout: 30000 }, async () => {
    const passphrase = "correct horse battery";
    const { envelope } = await createMasterKey(passphrase);
    const parsed = parseMasterKeyFile(serializeMasterKeyFile(SCOPE, envelope));
    const kek = await unlockMasterKey(passphrase, parsed.envelope);
    expect(kek).toBeTruthy();
    await expect(unlockMasterKey("wrong passphrase!", parsed.envelope)).rejects.toThrow(
      FbqencError,
    );
  });

  it("rejects non-JSON input", () => {
    expect(() => parseMasterKeyFile("not json")).toThrow(FbqencError);
  });

  it("rejects JSON with wrong type marker", () => {
    expect(() =>
      parseMasterKeyFile(JSON.stringify({ type: "other", v: 1 })),
    ).toThrow(FbqencError);
  });

  it("rejects corrupted base64 fields", () => {
    const bad = {
      type: "fbqenc-master-key",
      v: 1,
      scope: SCOPE,
      salt: "!!!not-base64!!!",
      verifier: "AAAA",
    };
    expect(() => parseMasterKeyFile(JSON.stringify(bad))).toThrow(FbqencError);
  });

  it("sanitizes filename from scope", { timeout: 30000 }, async () => {
    const { envelope } = await createMasterKey("correct horse battery");
    const name = masterKeyFileName("user:danijh");
    expect(name).toBe("fbqenc-master-key-danijh.json");
    expect(masterKeyFileName("share:abc/def")).not.toContain("/");
    expect(envelope).toBeTruthy();
  });
});

describe("KDF selection", () => {
  it("new envelopes use Argon2id (kdf_id=1)", { timeout: 30000 }, async () => {
    const { envelope } = await createMasterKey("argon2 test passphrase");
    expect(envelope.kdfId).toBe(KDF_ID_ARGON2ID);
    expect(envelope.memoryKiB).toBeGreaterThan(0);
    expect(envelope.parallelism).toBeGreaterThan(0);
  });

  it("legacy PBKDF2 envelopes still unlock", async () => {
    // Hand-build a kdf_id=2 envelope the way pre-Argon2id versions did.
    const passphrase = "legacy pbkdf2 passphrase";
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const baseKey = await globalThis.crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    const kek = await globalThis.crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations: 1000, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const nonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_SIZE));
    const ct = await globalThis.crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, tagLength: 128 },
      kek,
      new TextEncoder().encode(KEYCHECK_PLAINTEXT),
    );
    const verifier = new Uint8Array(NONCE_SIZE + ct.byteLength);
    verifier.set(nonce, 0);
    verifier.set(new Uint8Array(ct), NONCE_SIZE);
    const envelope = {
      v: 1,
      kdf: "PBKDF2-SHA256",
      kdfId: KDF_ID_PBKDF2,
      iterations: 1000,
      salt: bytesToBase64(salt),
      verifier: bytesToBase64(verifier),
    };
    const unlocked = await unlockMasterKey(passphrase, envelope);
    expect(unlocked).toBeTruthy();
    await expect(
      unlockMasterKey("wrong legacy passphrase", envelope),
    ).rejects.toThrow(FbqencError);
  });

  it("rejects unknown kdf_id", async () => {
    await expect(
      unlockMasterKey("whatever pass", { kdfId: 99, salt: "AA==", verifier: "AA==" }),
    ).rejects.toThrow(FbqencError);
  });
});

describe("masterCheck", () => {
  it("new envelopes carry a masterCheck that verifies on unlock", { timeout: 30000 }, async () => {
    const { envelope } = await createMasterKey("check test passphrase");
    expect(typeof envelope.masterCheck).toBe("string");
    const kek = await unlockMasterKey("check test passphrase", envelope);
    expect(kek).toBeTruthy();
  });

  it("rejects unlock when masterCheck does not match the wrapped secret", { timeout: 30000 }, async () => {
    const { envelope } = await createMasterKey("check mismatch passphrase");
    const tampered = { ...envelope, masterCheck: bytesToBase64(new Uint8Array(32)) };
    await expect(
      unlockMasterKey("check mismatch passphrase", tampered),
    ).rejects.toThrow(FbqencError);
  });

  it("envelope without masterCheck still unlocks (legacy)", { timeout: 30000 }, async () => {
    const { envelope } = await createMasterKey("legacy check passphrase");
    const { masterCheck, ...legacy } = envelope;
    const kek = await unlockMasterKey("legacy check passphrase", legacy);
    expect(kek).toBeTruthy();
  });
});

describe("share-link encryption bundle", () => {
  const SHARE_PASS = "share-secret-passphrase";

  async function makeEncShareBundle() {
    const { kek: masterKek } = await createMasterKey("owner master pass");
    const plain = new TextEncoder().encode("secret payload for share");
    const { header: headerBytes, stream } = await createEncryptor(
      masterKek,
      plain.length,
    );
    // Drain the encryptor so the file key wrap is finalized.
    const reader = new ReadableStream({
      start(c) {
        c.enqueue(plain);
        c.close();
      },
    })
      .pipeThrough(stream)
      .getReader();
    while (!(await reader.read()).done) {}
    const header = parseHeader(headerBytes);
    const fileKey = await unwrapFileKey(masterKek, header);
    const shareKey = await createShareKey(SHARE_PASS);
    const { wrapNonce, wrappedKey } = await wrapRawFileKey(
      shareKey.kek,
      header,
      fileKey,
    );
    return {
      header,
      fileKey,
      encShare: {
        kdf: shareKey.kdf,
        kdfId: shareKey.kdfId,
        iterations: shareKey.iterations,
        salt: shareKey.salt,
        wrapNonce: bytesToBase64(wrapNonce),
        wrappedKey: bytesToBase64(wrappedKey),
        verifier: shareKey.verifier,
      },
    };
  }

  it("recipient unwraps the same file key with the share passphrase", { timeout: 30000 }, async () => {
    const { header, fileKey, encShare } = await makeEncShareBundle();
    const shareKek = await unlockShareKey(SHARE_PASS, encShare);
    const raw = await unwrapShareFileKey(encShare, shareKek, header);
    expect(raw).toEqual(fileKey);
  });

  it("rejects wrong share passphrase", { timeout: 30000 }, async () => {
    const { encShare } = await makeEncShareBundle();
    await expect(
      unlockShareKey("wrong-share-passphrase", encShare),
    ).rejects.toThrow(FbqencError);
  });

  it("rejects short share passphrase at creation", async () => {
    await expect(createShareKey("short")).rejects.toThrow(FbqencError);
  });
});
