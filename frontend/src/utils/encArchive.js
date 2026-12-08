// Client-side archive builder for selections that contain FBQENC-encrypted
// files. The server archive would ship raw ciphertext; instead we fetch each
// member, decrypt `.enc` entries with the master key (or share bundle), and
// repackage everything as zip / tar.gz in the browser.
//
// v1 buffers members in memory — same limitation as decryptBlob.

import { zipSync } from "fflate";
import { state } from "@/store";
import { isDirectoryItem } from "@/utils/directoryItem.js";
import {
  encryptedDisplayName,
  isEncryptedItem,
} from "@/utils/crypto/fbqenc.js";
import {
  fetchDecryptedBlob,
  fetchFiles,
  fetchFilesPublic,
  fetchRawBlob,
  fetchShareDecryptedBlob,
} from "@/api/resources.js";

const MAX_ENTRIES = 20000;
const MAX_DEPTH = 32;

function joinZipPath(dir, name) {
  return dir ? `${dir}/${name}` : name;
}

// Mirrors backend archiveAttachmentStem closely enough for UI consistency.
export function archiveStem(files) {
  if (!files || files.length === 0) return "download";
  const first = files[0];
  let stem;
  if (files.length === 1) {
    stem = first.name || "download";
  } else {
    // parent directory name; root-level selections fall back to "download"
    const p = (first.path || "").replace(/\/+$/, "");
    const idx = p.lastIndexOf("/");
    stem = idx > 0 ? p.slice(idx + 1) : "download";
  }
  // never leak the .enc marker into the archive name
  if (stem.toLowerCase().endsWith(".enc")) stem = stem.slice(0, -4);
  return stem || "download";
}

async function listChildren(item, shareHash) {
  if (shareHash) {
    const data = await fetchFilesPublic(item.path || "/", shareHash);
    return data?.items || [];
  }
  const data = await fetchFiles(item.source, item.path);
  return data?.items || [];
}

// Expands the selection into leaf files with archive-relative paths.
// Returns null when expansion fails (caller falls back to server archive).
async function expandSelection(files, shareHash) {
  const entries = [];
  const stack = files.map((item) => ({ item, zipDir: "", depth: 0 }));
  while (stack.length) {
    const { item, zipDir, depth } = stack.pop();
    if (entries.length >= MAX_ENTRIES) return null;
    const zipName = joinZipPath(zipDir, item.name || item.path?.split("/").pop() || "file");
    if (isDirectoryItem(item)) {
      if (depth >= MAX_DEPTH) return null;
      let children;
      try {
        children = await listChildren(item, shareHash);
      } catch {
        return null;
      }
      for (const child of children) {
        stack.push({ item: child, zipDir: zipName, depth: depth + 1 });
      }
      continue;
    }
    entries.push({ item, zipPath: zipName });
  }
  return entries;
}

// Cheap pre-check: obvious .enc top-level items, or directories when the user
// plausibly stores encrypted files (persisted pref / share bundle present).
export function mightContainEncrypted(files, shareHash) {
  if (!files || files.length === 0) return false;
  for (const item of files) {
    if (isEncryptedItem(item)) return true;
  }
  const dirsMayHoldEnc = shareHash
    ? !!state.shareInfo?.encShare
    : !!state.user?.fileLoading?.encryptUploads;
  return dirsMayHoldEnc && files.some((item) => isDirectoryItem(item));
}

async function fetchEntryBytes(entry, shareHash, onProgress) {
  const { item } = entry;
  if (isEncryptedItem(item)) {
    const blob = shareHash
      ? await fetchShareDecryptedBlob(item, shareHash, { onProgress })
      : await fetchDecryptedBlob(item, { onProgress });
    return new Uint8Array(await blob.arrayBuffer());
  }
  const blob = await fetchRawBlob(item, shareHash);
  return new Uint8Array(await blob.arrayBuffer());
}

// ---------- tar.gz writer (ustar + gzip) ----------

function tarOctal(value, length) {
  const s = value.toString(8).padStart(length - 1, "0") + "\0";
  return s.slice(0, length);
}

function tarString(value, length) {
  const bytes = new TextEncoder().encode(value || "");
  const out = new Uint8Array(length);
  out.set(bytes.subarray(0, length - 1));
  return out;
}

function tarHeader(name, size, mtime) {
  const header = new Uint8Array(512);
  let prefix = "";
  let base = name;
  if (name.length > 100) {
    const idx = name.lastIndexOf("/");
    if (idx > 0 && name.length - idx - 1 <= 100 && idx <= 155) {
      prefix = name.slice(0, idx);
      base = name.slice(idx + 1);
    }
  }
  header.set(tarString(base, 100), 0);
  header.set(tarString("0000644", 8), 100);
  header.set(tarString("0000000", 8), 108);
  header.set(tarString("0000000", 8), 116);
  header.set(tarString(size, 12), 124);
  header.set(tarString(mtime || 0, 12), 136);
  // chksum field filled below
  header.fill(0x20, 148, 156);
  header[156] = 0x30; // typeflag '0' = regular file
  header.set(tarString("ustar\0", 8), 257);
  header.set(tarString("00", 2), 263);
  header.set(tarString("filebrowser", 32), 265);
  header.set(tarString("filebrowser", 32), 297);
  header.set(tarString(prefix, 155), 345);
  let sum = 0;
  for (const b of header) sum += b;
  const chk = tarOctal(sum, 8);
  header.set(new TextEncoder().encode(chk), 148);
  return header;
}

async function buildTarGz(entries) {
  const parts = [];
  let total = 0;
  const push = (u8) => {
    parts.push(u8);
    total += u8.length;
  };
  for (const { name, data } of entries) {
    push(tarHeader(name, data.length, Math.floor(Date.now() / 1000)));
    push(data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) push(new Uint8Array(pad));
  }
  push(new Uint8Array(1024)); // end-of-archive marker
  const tar = new Uint8Array(total);
  let o = 0;
  for (const p of parts) {
    tar.set(p, o);
    o += p.length;
  }
  const gzStream = new Blob([tar]).stream().pipeThrough(new CompressionStream("gzip"));
  return new Blob([await new Response(gzStream).arrayBuffer()], { type: "application/gzip" });
}

// ---------- public API ----------

/**
 * Attempts to build a decrypted archive client-side.
 * Returns { blob, filename } or null when the selection has no encrypted
 * members (caller should use the normal server-side archive path).
 */
export async function tryClientSideArchive(files, format, shareHash, onProgress) {
  if (!mightContainEncrypted(files, shareHash)) return null;
  const entries = await expandSelection(files, shareHash);
  if (!entries || !entries.some((e) => isEncryptedItem(e.item))) return null;

  const isZip = format === "zip";
  const out = isZip ? {} : [];
  let done = 0;
  const totalSize = entries.reduce((n, e) => n + (e.item.size || 0), 0);
  let loaded = 0;

  for (const entry of entries) {
    const zipPath = isEncryptedItem(entry.item)
      ? encryptedDisplayName(entry.zipPath)
      : entry.zipPath;
    const data = await fetchEntryBytes(entry, shareHash, (l) => {
      // per-file progress feeds the aggregate below via closure on `loaded`
      void l;
    });
    loaded += data.length;
    if (isZip) {
      out[zipPath] = data;
    } else {
      out.push({ name: zipPath, data });
    }
    done++;
    if (onProgress) onProgress(loaded, totalSize || loaded);
  }

  const stem = archiveStem(files);
  if (isZip) {
    const zipped = zipSync(out);
    return {
      blob: new Blob([zipped], { type: "application/zip" }),
      filename: `${stem}.zip`,
    };
  }
  return {
    blob: await buildTarGz(out),
    filename: `${stem}.tar.gz`,
  };
}
