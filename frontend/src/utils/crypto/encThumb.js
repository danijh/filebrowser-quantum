// Encrypted thumbnail sidecars (.fbqthumb).
//
// When an image is uploaded with client-side encryption, the browser also
// uploads a small FBQENC container holding a 200x200 WebP thumbnail, stored
// as a hidden sibling: "dir/photo.jpg" -> "dir/.photo.jpg.fbqthumb".
// The sidecar is itself FBQENC-encrypted under the same master KEK, so the
// server only ever sees ciphertext and no schema changes are needed.
import { encryptBlob, decryptBlob } from "./fbqenc.js";
import { tryMasterKey } from "./masterKey.js";
import { state } from "@/store/index.ts";
import { resourcesApi } from "@/api/index.js";

export const ENC_THUMB_SUFFIX = ".fbqthumb";
export const THUMB_SIZE = 200;

// Mimetypes the browser can decode for thumbnail generation. Keep in sync
// with the upload-side candidate check and the listing-side render check.
export const THUMBABLE_MIMES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
]);

export function isThumbableType(type) {
  return THUMBABLE_MIMES.has((type || "").toLowerCase());
}

export function isThumbableFile(file) {
  return !!file && isThumbableType(file.type);
}

// Index/storage path of the sidecar for a given file path.
// "/a/b/photo.jpg" -> "/a/b/.photo.jpg.fbqthumb"
export function encThumbPath(path) {
  const i = typeof path === "string" ? path.lastIndexOf("/") : -1;
  const dir = i >= 0 ? path.slice(0, i) : "";
  const base = i >= 0 ? path.slice(i + 1) : path;
  return `${dir}/.${base}${ENC_THUMB_SUFFIX}`;
}

function masterScope() {
  return `user:${state.user?.username || "default"}`;
}

// Generates a square WebP thumbnail from the plaintext image and returns the
// FBQENC-encrypted container as a Blob.
export async function makeEncryptedThumb(file, kek) {
  const bitmap = await createImageBitmap(file);
  try {
    const canvas = document.createElement("canvas");
    canvas.width = THUMB_SIZE;
    canvas.height = THUMB_SIZE;
    const ctx = canvas.getContext("2d");
    const scale = Math.max(THUMB_SIZE / bitmap.width, THUMB_SIZE / bitmap.height);
    const w = bitmap.width * scale;
    const h = bitmap.height * scale;
    ctx.drawImage(bitmap, (THUMB_SIZE - w) / 2, (THUMB_SIZE - h) / 2, w, h);
    const webp = await new Promise((resolve, reject) => {
      canvas.toBlob(
        (b) => (b ? resolve(b) : reject(new Error("thumbnail encode failed"))),
        "image/webp",
        0.8,
      );
    });
    const cipher = await encryptBlob(webp, kek);
    return new Blob([cipher], { type: "application/octet-stream" });
  } finally {
    bitmap.close?.();
  }
}

// Uploads (or clears) the encrypted thumbnail sidecar for a completed upload.
// Best-effort: failures are logged, never surfaced — the main upload already
// succeeded and a missing sidecar just means no thumbnail.
export async function syncEncThumbSidecar(upload) {
  if (!upload) return;
  try {
    if (upload.encThumbBlob) {
      await resourcesApi.putQuiet(upload.source, upload.encThumbPath, upload.encThumbBlob);
    } else if (upload.clearEncThumb) {
      await resourcesApi.deleteQuiet(upload.source, upload.encThumbPath);
    }
  } catch (err) {
    console.debug("encrypted thumbnail sidecar sync failed:", err);
  }
}

// ---- listing-side rendering ----

// Decrypted thumbnail Blobs cached per session so scrolling does not
// re-download/re-decrypt. Keyed by `${source}:${path}`.
const thumbBlobCache = new Map();

/**
 * Returns the decrypted thumbnail Blob for an encrypted item, or null when
 * unavailable (no sidecar, locked key, fetch/decrypt failure). Never prompts
 * for the passphrase — thumbnails only load once the master key is already
 * unlocked on this device.
 */
export async function getEncryptedThumbBlob(source, path) {
  if (!source || !path) return null;
  const key = `${source}:${path}`;
  let pending = thumbBlobCache.get(key);
  if (!pending) {
    pending = (async () => {
      const kek = await tryMasterKey(masterScope());
      if (!kek) return null;
      const cipher = await resourcesApi.fetchRawBlob({ path: encThumbPath(path), source });
      return await decryptBlob(cipher, kek);
    })();
    thumbBlobCache.set(key, pending);
    pending.catch(() => thumbBlobCache.delete(key));
  }
  try {
    return await pending;
  } catch {
    return null;
  }
}


