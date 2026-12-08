import { fetchURL } from "./utils.ts";
import { getApiPath } from "@/utils/url.js";

// FBQENC recovery blob endpoints. The blob is opaque client-side ciphertext —
// the server stores and returns it verbatim; only the client can unwrap it.

export async function getRecoveryBlob() {
  const res = await fetchURL(getApiPath("encryption/recovery"));
  const data = await res.json();
  return data?.recovery ?? null;
}

export async function putRecoveryBlob(blob) {
  const res = await fetchURL(getApiPath("encryption/recovery"), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ recovery: blob }),
  });
  return res.json();
}

export async function deleteRecoveryBlob() {
  const res = await fetchURL(getApiPath("encryption/recovery"), {
    method: "DELETE",
  });
  return res.json();
}
