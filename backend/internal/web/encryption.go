package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
)

// maxRecoveryBlobBytes bounds the client-supplied recovery blob. The real
// payload is ~1 KB; this only guards against abuse.
const maxRecoveryBlobBytes = 64 * 1024

// encryptionRecoveryGetHandler returns the caller's FBQENC recovery blob.
// The blob is opaque client-side ciphertext; the server stores and returns it
// verbatim. GET /api/encryption/recovery
func encryptionRecoveryGetHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	blob, err := state.GetUserEncryptionRecovery(d.User.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	var recovery json.RawMessage
	if blob != "" {
		recovery = json.RawMessage(blob)
	}
	return RenderJSON(w, r, map[string]json.RawMessage{"recovery": recovery})
}

// encryptionRecoveryPutHandler stores the caller's FBQENC recovery blob.
// Body: {"recovery": {...}} — any JSON object; contents are client-defined.
// PUT /api/encryption/recovery
func encryptionRecoveryPutHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRecoveryBlobBytes+1024))
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("read recovery blob: %w", err)
	}
	defer r.Body.Close()

	var req struct {
		Recovery json.RawMessage `json:"recovery"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid recovery blob JSON: %w", err)
	}
	if len(req.Recovery) == 0 || string(req.Recovery) == "null" {
		return http.StatusBadRequest, fmt.Errorf("recovery blob must be a JSON object")
	}
	trimmed := bytes.TrimSpace(req.Recovery)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return http.StatusBadRequest, fmt.Errorf("recovery blob must be a JSON object")
	}
	compact := &bytes.Buffer{}
	if err := json.Compact(compact, trimmed); err != nil {
		return http.StatusBadRequest, fmt.Errorf("invalid recovery blob JSON: %w", err)
	}
	if compact.Len() > maxRecoveryBlobBytes {
		return http.StatusBadRequest, fmt.Errorf("recovery blob too large")
	}

	if err := state.SetUserEncryptionRecovery(d.User.ID, compact.String()); err != nil {
		return http.StatusInternalServerError, err
	}
	return RenderJSON(w, r, map[string]string{"status": "ok"})
}

// encryptionRecoveryDeleteHandler removes the caller's recovery blob.
// DELETE /api/encryption/recovery
func encryptionRecoveryDeleteHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := state.ClearUserEncryptionRecovery(d.User.ID); err != nil {
		return http.StatusInternalServerError, err
	}
	return RenderJSON(w, r, map[string]string{"status": "ok"})
}

// maxEnvelopeBytes bounds the client-supplied master-key envelope. The real
// payload is a few hundred bytes; this only guards against abuse.
const maxEnvelopeBytes = 16 * 1024

// envelopeID mirrors the client-side envelope identity: the wrapped-key nonce
// for v2 envelopes, the KDF salt for v1. Two envelopes with different ids wrap
// different master secrets and cannot be interchanged.
func envelopeID(env json.RawMessage) string {
	var parsed struct {
		V          int    `json:"v"`
		Salt       string `json:"salt"`
		WrappedKey *struct {
			Nonce string `json:"nonce"`
		} `json:"wrappedKey"`
	}
	if err := json.Unmarshal(env, &parsed); err != nil {
		return ""
	}
	if parsed.WrappedKey != nil && parsed.WrappedKey.Nonce != "" {
		return "v2:" + parsed.WrappedKey.Nonce
	}
	if parsed.Salt != "" {
		return "v1:" + parsed.Salt
	}
	return ""
}

// parseEnvelopeBody validates {"envelope": {...}} and returns the compact
// envelope JSON plus its identity.
func parseEnvelopeBody(body []byte) (json.RawMessage, string, error) {
	var req struct {
		Envelope json.RawMessage `json:"envelope"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, "", fmt.Errorf("invalid envelope JSON: %w", err)
	}
	if len(req.Envelope) == 0 || string(req.Envelope) == "null" {
		return nil, "", fmt.Errorf("envelope must be a JSON object")
	}
	trimmed := bytes.TrimSpace(req.Envelope)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, "", fmt.Errorf("envelope must be a JSON object")
	}
	compact := &bytes.Buffer{}
	if err := json.Compact(compact, trimmed); err != nil {
		return nil, "", fmt.Errorf("invalid envelope JSON: %w", err)
	}
	if compact.Len() > maxEnvelopeBytes {
		return nil, "", fmt.Errorf("envelope too large")
	}
	return json.RawMessage(compact.Bytes()), envelopeID(json.RawMessage(compact.Bytes())), nil
}

// encryptionEnvelopeGetHandler returns the caller's FBQENC master-key
// envelope so other devices can unlock with the passphrase. The envelope is
// opaque client-side ciphertext; the passphrase never leaves the client.
// GET /api/encryption/envelope
func encryptionEnvelopeGetHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	blob, err := state.GetUserEncryptionEnvelope(d.User.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	var envelope json.RawMessage
	envID := ""
	if blob != "" {
		envelope = json.RawMessage(blob)
		envID = envelopeID(envelope)
	}
	return RenderJSON(w, r, map[string]any{
		"envelope": envelope,
		"envId":    envID,
	})
}

// encryptionEnvelopePutHandler stores the caller's FBQENC master-key
// envelope. First writer wins: if a different envelope (different master
// secret) is already stored, the request is rejected with 409 so a device
// holding a stale or accidentally-created key cannot silently overwrite the
// canonical one. Body: {"envelope": {...}}.
// PUT /api/encryption/envelope
func encryptionEnvelopePutHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEnvelopeBytes+1024))
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("read envelope: %w", err)
	}
	defer r.Body.Close()

	envelope, envID, err := parseEnvelopeBody(body)
	if err != nil {
		return http.StatusBadRequest, err
	}

	existing, err := state.GetUserEncryptionEnvelope(d.User.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	if existing != "" {
		existingID := envelopeID(json.RawMessage(existing))
		if existingID != envID {
			return RenderJSON(w, r, map[string]any{
				"error":   "a different master key envelope is already stored",
				"envId":   existingID,
				"message": "envelope conflict",
			}, http.StatusConflict)
		}
	}

	if err := state.SetUserEncryptionEnvelope(d.User.ID, string(envelope)); err != nil {
		return http.StatusInternalServerError, err
	}
	return RenderJSON(w, r, map[string]string{"status": "ok", "envId": envID})
}

// encryptionEnvelopeDeleteHandler removes the caller's master-key envelope.
// DELETE /api/encryption/envelope
func encryptionEnvelopeDeleteHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := state.ClearUserEncryptionEnvelope(d.User.ID); err != nil {
		return http.StatusInternalServerError, err
	}
	return RenderJSON(w, r, map[string]string{"status": "ok"})
}

// maxPasskeysBytes bounds the client-supplied passkey blob map. Each entry
// is a few hundred bytes; this only guards against abuse.
const maxPasskeysBytes = 64 * 1024

// parsePasskeysBody validates {"passkeys": {...}} and returns the compact
// JSON object.
func parsePasskeysBody(body []byte) (json.RawMessage, error) {
	var req struct {
		Passkeys json.RawMessage `json:"passkeys"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, fmt.Errorf("invalid passkeys JSON: %w", err)
	}
	if len(req.Passkeys) == 0 || string(req.Passkeys) == "null" {
		return nil, fmt.Errorf("passkeys must be a JSON object")
	}
	trimmed := bytes.TrimSpace(req.Passkeys)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, fmt.Errorf("passkeys must be a JSON object")
	}
	compact := &bytes.Buffer{}
	if err := json.Compact(compact, trimmed); err != nil {
		return nil, fmt.Errorf("invalid passkeys JSON: %w", err)
	}
	if compact.Len() > maxPasskeysBytes {
		return nil, fmt.Errorf("passkeys blob too large")
	}
	return json.RawMessage(compact.Bytes()), nil
}

// encryptionPasskeysGetHandler returns the caller's FBQENC passkey-unlock
// blob map so devices can offer biometric/PIN unlock. Entries are opaque
// client-side ciphertext (PRF-wrapped master secrets).
// GET /api/encryption/passkeys
func encryptionPasskeysGetHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	blob, err := state.GetUserEncryptionPasskeys(d.User.ID)
	if err != nil {
		return http.StatusInternalServerError, err
	}
	var passkeys json.RawMessage
	if blob != "" {
		passkeys = json.RawMessage(blob)
	}
	return RenderJSON(w, r, map[string]json.RawMessage{"passkeys": passkeys})
}

// encryptionPasskeysPutHandler stores the caller's passkey blob map.
// Body: {"passkeys": {...}} — client merges entries before PUT.
// PUT /api/encryption/passkeys
func encryptionPasskeysPutHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPasskeysBytes+1024))
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("read passkeys: %w", err)
	}
	defer r.Body.Close()

	passkeys, err := parsePasskeysBody(body)
	if err != nil {
		return http.StatusBadRequest, err
	}
	if err := state.SetUserEncryptionPasskeys(d.User.ID, string(passkeys)); err != nil {
		return http.StatusInternalServerError, err
	}
	return RenderJSON(w, r, map[string]string{"status": "ok"})
}

// encryptionPasskeysDeleteHandler removes the caller's passkey blob map.
// DELETE /api/encryption/passkeys
func encryptionPasskeysDeleteHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if err := state.ClearUserEncryptionPasskeys(d.User.ID); err != nil {
		return http.StatusInternalServerError, err
	}
	return RenderJSON(w, r, map[string]string{"status": "ok"})
}
