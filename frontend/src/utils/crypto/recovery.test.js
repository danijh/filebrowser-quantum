import { describe, expect, it } from "vitest";
import { generateMnemonic, parseMnemonic } from "./mnemonic.js";
import {
  createMasterKey,
  createRecoveryBlob,
  unwrapRecoveryBlob,
} from "./masterKey.js";
import { FbqencError } from "./fbqenc.js";

describe("mnemonic", () => {
  it("generate -> parse round-trips to canonical form", async () => {
    const words = await generateMnemonic();
    expect(words.split(" ")).toHaveLength(12);
    const parsed = await parseMnemonic(words);
    expect(parsed).toBe(words);
  }, 30000);

  it("parse normalizes case and whitespace", async () => {
    const words = await generateMnemonic();
    const messy = "  " + words.toUpperCase().replace(/ /g, "   ") + "  ";
    expect(await parseMnemonic(messy)).toBe(words);
  }, 30000);

  it("rejects wrong word count and unknown words", async () => {
    await expect(parseMnemonic("abandon ability able")).rejects.toThrow();
    await expect(
      parseMnemonic(
        "abandon ".repeat(11) + "notaword",
      ),
    ).rejects.toThrow();
  });

  it("rejects corrupted checksum", async () => {
    const words = (await generateMnemonic()).split(" ");
    words[0] = words[0] === "abandon" ? "ability" : "abandon";
    await expect(parseMnemonic(words.join(" "))).rejects.toThrow();
  }, 30000);
});

describe("recovery blob", () => {
  it("wraps and unwraps the master key", { timeout: 60000 }, async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const masterBytes = new Uint8Array(
      await crypto.subtle.exportKey("raw", kek),
    );
    const words = await generateMnemonic();
    const blob = await createRecoveryBlob(masterBytes, words);
    const recovered = await unwrapRecoveryBlob(words, blob);
    // Recovered key must unwrap file keys identically — compare raw bytes.
    const recoveredBytes = new Uint8Array(
      await crypto.subtle.exportKey("raw", recovered),
    );
    expect(recoveredBytes).toEqual(masterBytes);
  });

  it("rejects wrong mnemonic", { timeout: 60000 }, async () => {
    const { kek } = await createMasterKey("correct horse battery");
    const masterBytes = new Uint8Array(
      await crypto.subtle.exportKey("raw", kek),
    );
    const words = await generateMnemonic();
    const blob = await createRecoveryBlob(masterBytes, words);
    const other = await generateMnemonic();
    await expect(unwrapRecoveryBlob(other, blob)).rejects.toBeInstanceOf(
      FbqencError,
    );
  });
});
