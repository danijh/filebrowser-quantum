// Encrypted thumbnail sidecars (.fbqthumb).
//
// When an image is uploaded with client-side encryption, the browser also
// uploads a small FBQENC container holding a 200x200 WebP thumbnail, stored
// as a hidden sibling: "dir/photo.jpg" -> "dir/.photo.jpg.fbqthumb".
// The sidecar is itself FBQENC-encrypted under the same master KEK, so the
// server only ever sees ciphertext and no schema changes are needed.
import { encryptBlob, decryptBlob } from "./fbqenc.js";
import { tryMasterKey, resolveMasterFileKey } from "./masterKey.js";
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
  "application/pdf",
  "video/mp4",
  "video/webm",
  "video/quicktime",
  "video/x-matroska",
  "video/ogg",
  "video/x-msvideo",
  "video/3gpp",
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

function canvasToWebpBlob(canvas) {
  return new Promise((resolve, reject) => {
    canvas.toBlob(
      (b) => (b ? resolve(b) : reject(new Error("thumbnail encode failed"))),
      "image/webp",
      0.8,
    );
  });
}

// Draws `source` (ImageBitmap or video element) cover-fit onto a THUMB_SIZE
// square canvas and returns a WebP blob.
async function drawToWebp(source, sw, sh) {
  const canvas = document.createElement("canvas");
  canvas.width = THUMB_SIZE;
  canvas.height = THUMB_SIZE;
  const ctx = canvas.getContext("2d");
  const scale = Math.max(THUMB_SIZE / sw, THUMB_SIZE / sh);
  const w = sw * scale;
  const h = sh * scale;
  ctx.drawImage(source, (THUMB_SIZE - w) / 2, (THUMB_SIZE - h) / 2, w, h);
  return canvasToWebpBlob(canvas);
}

async function thumbFromImage(file) {
  const bitmap = await createImageBitmap(file);
  try {
    return await drawToWebp(bitmap, bitmap.width, bitmap.height);
  } finally {
    bitmap.close?.();
  }
}

const THUMB_GEN_TIMEOUT_MS = 15000;

function withTimeout(promise, ms, label) {
  return Promise.race([
    promise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error(`${label} timed out`)), ms),
    ),
  ]);
}

// Seeks a <video> element to ~10% of the duration (bounded) and captures the
// frame. Rejects on decode errors or timeout — callers treat as "no thumb".
function thumbFromVideo(file) {
  return withTimeout(
    new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file);
      const video = document.createElement("video");
      video.muted = true;
      video.playsInline = true;
      video.preload = "auto";
      const cleanup = () => {
        video.removeAttribute("src");
        video.load();
        URL.revokeObjectURL(url);
      };
      const fail = (err) => {
        cleanup();
        reject(err instanceof Error ? err : new Error("video decode failed"));
      };
      video.onerror = () => fail(new Error("video decode failed"));
      video.onloadedmetadata = () => {
        const d = video.duration;
        video.currentTime = Number.isFinite(d) && d > 0
          ? Math.min(Math.max(d * 0.1, 0.1), 5)
          : 0;
      };
      video.onseeked = async () => {
        try {
          if (!video.videoWidth || !video.videoHeight) {
            throw new Error("video has no frames");
          }
          const blob = await drawToWebp(video, video.videoWidth, video.videoHeight);
          cleanup();
          resolve(blob);
        } catch (err) {
          fail(err);
        }
      };
      video.src = url;
    }),
    THUMB_GEN_TIMEOUT_MS,
    "video thumbnail",
  );
}

let pdfjsPromise = null;
async function loadPdfjs() {
  if (!pdfjsPromise) {
    pdfjsPromise = (async () => {
      const pdfjs = await import("pdfjs-dist");
      if (!pdfjs.GlobalWorkerOptions.workerSrc) {
        const { default: workerUrl } = await import(
          "pdfjs-dist/build/pdf.worker.min.mjs?url"
        );
        pdfjs.GlobalWorkerOptions.workerSrc = workerUrl;
      }
      return pdfjs;
    })();
    pdfjsPromise.catch(() => {
      pdfjsPromise = null;
    });
  }
  return pdfjsPromise;
}

// Renders page 1 of a PDF via pdf.js (lazy chunk) and returns a WebP blob.
async function thumbFromPdf(file) {
  return withTimeout(
    (async () => {
      const pdfjs = await loadPdfjs();
      const data = await file.arrayBuffer();
      const loadingTask = pdfjs.getDocument({ data });
      const doc = await loadingTask.promise;
      try {
        const page = await doc.getPage(1);
        const base = page.getViewport({ scale: 1 });
        const scale = THUMB_SIZE / Math.max(base.width, base.height);
        const viewport = page.getViewport({ scale });
        const canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.ceil(viewport.width));
        canvas.height = Math.max(1, Math.ceil(viewport.height));
        await page.render({
          canvas,
          canvasContext: canvas.getContext("2d"),
          viewport,
        }).promise;
        return canvasToWebpBlob(canvas);
      } finally {
        await loadingTask.destroy();
      }
    })(),
    THUMB_GEN_TIMEOUT_MS,
    "pdf thumbnail",
  );
}

// Generates a square WebP thumbnail from the plaintext file (image, video
// frame, or PDF first page). Returns null for unsupported mimetypes or
// decode failures — callers treat null as "no thumbnail".
export async function makeThumbBlob(file) {
  const type = (file?.type || "").toLowerCase();
  try {
    if (type.startsWith("image/")) return await thumbFromImage(file);
    if (type.startsWith("video/")) return await thumbFromVideo(file);
    if (type === "application/pdf") return await thumbFromPdf(file);
  } catch (err) {
    console.debug("thumbnail generation failed:", err);
    return null;
  }
  return null;
}

// Generates a thumbnail and returns the FBQENC-encrypted container as a
// Blob, or null when no thumbnail could be produced.
export async function makeEncryptedThumb(file, kek) {
  const webp = await makeThumbBlob(file);
  if (!webp) return null;
  const cipher = await encryptBlob(webp, kek);
  return new Blob([cipher], { type: "application/octet-stream" });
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
      return await decryptBlob(cipher, kek, undefined, (header) =>
        resolveMasterFileKey(masterScope(), header, { prompt: false }),
      );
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


