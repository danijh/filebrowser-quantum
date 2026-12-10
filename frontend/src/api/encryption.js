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

// FBQENC master-key envelope endpoints. The envelope is opaque client-side
// ciphertext (KDF params + wrapped master secret) — storing it server-side
// lets a new device unlock with just the passphrase. PUT is first-writer-wins:
// a different envelope yields HTTP 409 so a stale key cannot overwrite the
// canonical one.

export async function getMasterEnvelope() {
  const res = await fetchURL(getApiPath("encryption/envelope"));
  const data = await res.json();
  return data?.envelope ?? null;
}

export async function putMasterEnvelope(envelope) {
  const res = await fetchURL(getApiPath("encryption/envelope"), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ envelope }),
  });
  return res.json();
}

export async function deleteMasterEnvelopeRemote() {
  const res = await fetchURL(getApiPath("encryption/envelope"), {
    method: "DELETE",
  });
  return res.json();
}
