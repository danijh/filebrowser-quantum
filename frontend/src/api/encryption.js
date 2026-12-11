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
// lets a new device unlock with just the passphrase. PUT merges per key:
// the server stores a {"keys": {...}} keyring union so every device
// converges to all known master secrets; the response returns the merged
// document so the client can adopt keys it did not have.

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

// FBQENC passkey-unlock endpoints. `passkeys` is a JSON object map of
// credential-id -> { salt, nonce, ct, createdAt } where each entry is an
// AES-GCM wrap of the raw master secret under that credential's WebAuthn PRF
// output. All values are opaque client-side ciphertext.

export async function getPasskeyEntries() {
  const res = await fetchURL(getApiPath("encryption/passkeys"));
  const data = await res.json();
  return data?.passkeys ?? {};
}

export async function putPasskeyEntries(passkeys) {
  const res = await fetchURL(getApiPath("encryption/passkeys"), {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ passkeys }),
  });
  return res.json();
}

export async function deletePasskeyEntries() {
  const res = await fetchURL(getApiPath("encryption/passkeys"), {
    method: "DELETE",
  });
  return res.json();
}
