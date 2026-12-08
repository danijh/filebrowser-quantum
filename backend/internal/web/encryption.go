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
