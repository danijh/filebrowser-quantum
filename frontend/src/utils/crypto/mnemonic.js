// BIP-39-style mnemonic generation/parsing for FBQENC recovery codes.
// 128-bit entropy -> 12 words (4-bit checksum). The mnemonic text itself is
// the KDF input for the recovery KEK — it is never transmitted or stored.

import { WORDLIST } from "./wordlist-en.js";

const WORD_INDEX = new Map(WORDLIST.map((w, i) => [w, i]));

// entropyBits -> array of 11-bit word indices (with checksum appended)
function indicesFromBits(bitString) {
  const indices = [];
  for (let i = 0; i < bitString.length; i += 11) {
    indices.push(parseInt(bitString.slice(i, i + 11), 2));
  }
  return indices;
}

function bitsFromIndices(indices) {
  return indices.map((i) => i.toString(2).padStart(11, "0")).join("");
}

async function sha256(data) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", data));
}

// Generates a 12-word mnemonic. Returns the space-joined lowercase string.
export async function generateMnemonic() {
  const entropy = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const hash = await sha256(entropy);
  const checksumBits = (hash[0] & 0xf0) >> 4; // first 4 bits of SHA-256(entropy)
  let bitString = "";
  for (const b of entropy) bitString += b.toString(2).padStart(8, "0");
  bitString += checksumBits.toString(2).padStart(4, "0");
  const words = indicesFromBits(bitString).map((i) => WORDLIST[i]);
  return words.join(" ");
}

// Normalizes and validates a mnemonic. Returns the canonical
// space-joined lowercase string suitable as KDF input.
// Throws Error on malformed input or bad checksum.
export async function parseMnemonic(text) {
  if (typeof text !== "string") throw new Error("invalid mnemonic");
  const normalized = text
    .normalize("NFKD")
    .toLowerCase()
    .trim()
    .replace(/\s+/g, " ");
  const words = normalized.split(" ").filter(Boolean);
  const validCounts = [12, 15, 18, 21, 24];
  if (!validCounts.includes(words.length)) {
    throw new Error("invalid word count");
  }
  const indices = [];
  for (const w of words) {
    const idx = WORD_INDEX.get(w);
    if (idx === undefined) throw new Error("unknown word");
    indices.push(idx);
  }
  const bitString = bitsFromIndices(indices);
  const totalBits = bitString.length; // 132 for 12 words
  const entropyBits = totalBits - totalBits / 33; // checksum = totalBits/33
  const entropyLen = entropyBits / 8;
  const entropy = new Uint8Array(entropyLen);
  for (let i = 0; i < entropyLen; i++) {
    entropy[i] = parseInt(bitString.slice(i * 8, i * 8 + 8), 2);
  }
  const hash = await sha256(entropy);
  const expectedChecksum = (hash[0] & 0xf0) >> 4;
  const actualChecksum = parseInt(
    bitString.slice(entropyBits, entropyBits + totalBits / 33),
    2,
  );
  if (actualChecksum !== expectedChecksum) {
    throw new Error("bad checksum");
  }
  return normalized;
}

// Encodes raw entropy bytes as a mnemonic (no checksum; test/interop helper).
export function mnemonicFromEntropy(entropy) {
  let bitString = "";
  for (const b of entropy) bitString += b.toString(2).padStart(8, "0");
  const words = indicesFromBits(bitString).map((i) => WORDLIST[i]);
  return words.join(" ");
}
