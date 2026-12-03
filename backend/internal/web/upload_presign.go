package web

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/internal/activity"
	"github.com/gtsteffaniak/filebrowser/backend/internal/adapters/fs/files"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/access"
	"github.com/gtsteffaniak/filebrowser/backend/internal/quota"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/internal/storage"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/indexing"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
	"github.com/gtsteffaniak/go-logger/logger"
)

// presignUploadMeta remembers everything the commit step needs that can no
// longer be derived once the object exists at the destination (notably the
// prior file size used for quota deltas).
type presignUploadMeta struct {
	source        string
	cleanPath     string
	realPath      string
	fullIndexPath string
	username      string
	shareHash     string
	priorSize     int64
	hasPriorSize  bool
	totalSize     int64
	hasTotalSize  bool
	expiresAt     time.Time
}

var presignUploadSessions = struct {
	sync.Mutex
	m map[string]presignUploadMeta
}{m: make(map[string]presignUploadMeta)}

func sweepPresignUploadSessions(now time.Time) {
	presignUploadSessions.Lock()
	defer presignUploadSessions.Unlock()
	for id, meta := range presignUploadSessions.m {
		if now.After(meta.expiresAt) {
			delete(presignUploadSessions.m, id)
			releaseUploadQuota(id)
		}
	}
}

func storePresignUploadMeta(sessionID string, meta presignUploadMeta) {
	presignUploadSessions.Lock()
	defer presignUploadSessions.Unlock()
	presignUploadSessions.m[sessionID] = meta
}

func takePresignUploadMeta(sessionID string) (presignUploadMeta, bool) {
	presignUploadSessions.Lock()
	defer presignUploadSessions.Unlock()
	meta, ok := presignUploadSessions.m[sessionID]
	if ok {
		delete(presignUploadSessions.m, sessionID)
	}
	return meta, ok
}

// resolvePresignUploadTarget mirrors the path/permission resolution of
// ResourcePostHandler so presigned uploads enforce identical access rules.
// verifyNew controls the exists/permission/conflict gate: it must be true when
// issuing a URL (file must not exist unless override) and false when
// finalizing, because by then the uploaded object already sits at realPath.
func resolvePresignUploadTarget(d *Context, r *http.Request, verifyNew bool) (source, cleanPath, realPath, fullIndexPath string, status int, err error) {
	source = r.URL.Query().Get("source")
	cleanPath = r.URL.Query().Get("path")

	cleanPath, err = utils.SanitizePath(cleanPath)
	if err != nil {
		return "", "", "", "", http.StatusBadRequest, err
	}

	idx := indexing.GetIndex(source)
	if idx == nil {
		return "", "", "", "", http.StatusNotFound, fmt.Errorf("source %s not found", source)
	}
	if idx.Config.ReadOnly {
		return "", "", "", "", http.StatusForbidden, fmt.Errorf("source is read-only")
	}

	filePermUser := d.User
	if d.Share.Hash != "" {
		filePermUser = d.ShareUser
	}

	userscope, err := filePermUser.GetScopeForSourceName(source)
	if err != nil {
		return "", "", "", "", http.StatusForbidden, err
	}
	userscope = strings.TrimRight(userscope, "/")
	fullIndexPath = utils.JoinScopedIndexPath(userscope, cleanPath)

	mutationBound := userscope
	if d.Share.Hash != "" && d.Share.Path != "" {
		mutationBound = utils.JoinScopedIndexPath(userscope, strings.TrimPrefix(d.Share.Path, userscope))
	}
	realPath, err = idx.GetRealPathForMutation(mutationBound, fullIndexPath)
	if err != nil {
		s, e := sanitizePutPathError(err)
		return "", "", "", "", s, e
	}

	if verifyNew && d.Share.Hash == "" {
		filePerms, permErr := effectiveFilePerms(d, source)
		if permErr != nil {
			return "", "", "", "", http.StatusForbidden, permErr
		}
		_, statErr := storage.Stat(realPath)
		if status, gateErr := resourcePostPermCheck(statErr == nil, r.URL.Query().Get("override") == "true", filePerms); gateErr != nil {
			return "", "", "", "", status, gateErr
		}
	}

	if !state.AccessPermitted(idx.Path, utils.IndexPathFromNormalized(fullIndexPath, true), filePermUser.Username) {
		return "", "", "", "", http.StatusForbidden, fmt.Errorf("access denied to path %s", cleanPath)
	}
	if !state.AccessPermittedAtRealPath(idx, filePermUser.Username, realPath, access.IsDirAtRealPath(realPath)) {
		return "", "", "", "", http.StatusForbidden, fmt.Errorf("access denied to path %s", cleanPath)
	}

	if verifyNew {
		if stat, statErr := storage.Stat(realPath); statErr == nil {
			if r.URL.Query().Get("override") != "true" {
				return "", "", "", "", http.StatusConflict, nil
			}
			if stat.IsDir() {
				return "", "", "", "", http.StatusConflict, nil
			}
		}
	}

	return source, cleanPath, realPath, fullIndexPath, 0, nil
}

type presignUploadResponse struct {
	URL       string `json:"url"`
	Method    string `json:"method"`
	SessionID string `json:"sessionId"`
}

func writePresignUploadResponse(w http.ResponseWriter, r *http.Request, url, sessionID string) (int, error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	return RenderJSON(w, r, presignUploadResponse{URL: url, Method: "PUT", SessionID: sessionID}, http.StatusOK)
}

// presignUpload issues a presigned PUT URL for a remote (S3) destination.
// A 200 response with an empty url means "unsupported — fall back to the
// regular upload path". Real errors are returned normally; clients should
// still fall back so the regular flow can surface them properly.
func presignUpload(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	sweepPresignUploadSessions(time.Now())

	source, cleanPath, realPath, fullIndexPath, status, err := resolvePresignUploadTarget(d, r, true)
	if err != nil || status != 0 {
		return status, err
	}

	if !storage.IsRemote(realPath) {
		return writePresignUploadResponse(w, r, "", "")
	}

	totalSize, hasTotal, err := parseUploadTotalSize(r)
	if err != nil {
		return http.StatusBadRequest, err
	}
	sessionID := strings.TrimSpace(r.Header.Get(uploadSessionHeader))
	if sessionID == "" {
		sessionID = newQuotaSessionID()
	}

	quotaCtx := uploadQuotaContext(d, source, fullIndexPath, realPath, r, sessionID, totalSize, hasTotal)
	if quotaErr := checkUploadQuota(quotaCtx); quotaErr != nil {
		return renderQuotaError(w, r, quotaErr)
	}

	if acquireErr := activeUploadSessions.acquire(realPath, sessionID); acquireErr != nil {
		releaseUploadQuota(sessionID)
		if isUploadSessionConflict(acquireErr) {
			return http.StatusConflict, acquireErr
		}
		return http.StatusInternalServerError, acquireErr
	}

	contentType := r.URL.Query().Get("contentType")
	url, err := storage.PresignUpload(realPath, contentType)
	if err != nil {
		activeUploadSessions.release(realPath, sessionID)
		releaseUploadQuota(sessionID)
		if err == storage.ErrNoUploadPresigner {
			return writePresignUploadResponse(w, r, "", "")
		}
		logger.Warningf("presign upload failed for %s: %v", realPath, err)
		return writePresignUploadResponse(w, r, "", "")
	}

	storePresignUploadMeta(sessionID, presignUploadMeta{
		source:        source,
		cleanPath:     cleanPath,
		realPath:      realPath,
		fullIndexPath: fullIndexPath,
		username:      d.User.Username,
		shareHash:     d.Share.Hash,
		priorSize:     quotaCtx.PriorFileSize,
		hasPriorSize:  quotaCtx.HasPriorFileSize,
		totalSize:     totalSize,
		hasTotalSize:  hasTotal,
		expiresAt:     time.Now().Add(uploadSessionTTL),
	})

	return writePresignUploadResponse(w, r, url, sessionID)
}

// presignUploadHandler is the authenticated presign-upload endpoint.
// @Summary Get a presigned upload URL for a remote source
// @Description Issues a presigned PUT URL when the destination lives on a remote storage backend (e.g. S3). Returns an empty url when unsupported so clients can fall back to regular upload.
// @Tags Resources
// @Accept json
// @Produce json
// @Param source query string true "Source name"
// @Param path query string true "Destination path"
// @Param override query bool false "Override existing file"
// @Success 200 {object} presignUploadResponse
// @Router /api/resources/presign-upload [post]
func presignUploadHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	return presignUpload(w, r, d)
}

// publicPresignUploadHandler is the public-share variant of presignUpload.
// @Summary Get a presigned upload URL for a public upload share
// @Tags Resources
// @Accept json
// @Produce json
// @Param hash query string true "Share hash"
// @Param path query string true "Destination path within the share"
// @Param override query bool false "Override existing file"
// @Success 200 {object} presignUploadResponse
// @Router /public/api/resources/presign-upload [post]
func publicPresignUploadHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if d.Share.ShareType != "upload" && !d.Share.AllowCreate {
		return http.StatusForbidden, fmt.Errorf("uploading is disabled for this share")
	}
	q := r.URL.Query()
	if !d.Share.AllowReplacements && (q.Get("action") == "override" || q.Get("override") == "true") {
		return http.StatusForbidden, fmt.Errorf("cannot overwrite files for this share")
	}
	sourceInfo, ok := settings.Config.Server.SourceMap[d.Share.SourcePath]
	if !ok {
		return http.StatusNotFound, fmt.Errorf("source not found")
	}
	q.Set("source", sourceInfo.Name)
	q.Set("path", d.IndexPath)
	r.URL.RawQuery = q.Encode()
	return presignUpload(w, r, d)
}

// uploadComplete finalizes a presigned upload: verifies the object exists at
// the destination with the declared size, commits reserved quota, refreshes
// the index and records activity.
func uploadComplete(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	sweepPresignUploadSessions(time.Now())

	source, _, realPath, _, status, err := resolvePresignUploadTarget(d, r, false)
	if err != nil || status != 0 {
		return status, err
	}
	if !storage.IsRemote(realPath) {
		return http.StatusBadRequest, fmt.Errorf("upload-complete is only for remote presigned uploads")
	}

	sessionID := strings.TrimSpace(r.Header.Get(uploadSessionHeader))
	meta, ok := takePresignUploadMeta(sessionID)
	if !ok || meta.realPath != realPath || meta.username != d.User.Username || meta.shareHash != d.Share.Hash {
		return http.StatusBadRequest, fmt.Errorf("unknown or expired upload session")
	}

	info, err := storage.Stat(realPath)
	if err != nil {
		return http.StatusNotFound, fmt.Errorf("uploaded object not found")
	}
	if meta.hasTotalSize && info.Size() != meta.totalSize {
		_ = storage.Remove(realPath)
		return http.StatusBadRequest, fmt.Errorf("upload incomplete: expected %d bytes, got %d", meta.totalSize, info.Size())
	}

	// Rebuild the quota context but restore the pre-upload file size captured
	// at presign time — realPath now holds the new object.
	quotaCtx := quota.UploadContext{
		Principal:        quota.PrincipalForUpload(d.User, d.Share.UserID, d.Share.Hash),
		SourceName:       source,
		SourcePath:       "",
		DestIndexPath:    meta.fullIndexPath,
		DestRealPath:     realPath,
		ShareHash:        d.Share.Hash,
		ShareLimitBytes:  0,
		SessionID:        sessionID,
		TotalSize:        meta.totalSize,
		HasKnownSize:     meta.hasTotalSize,
		PriorFileSize:    meta.priorSize,
		HasPriorFileSize: meta.hasPriorSize,
	}
	if sourceInfo, ok := settings.Config.Server.NameToSource[source]; ok {
		quotaCtx.SourcePath = sourceInfo.Path
	}
	if d.Share.Hash != "" {
		quotaCtx.ShareLimitBytes = d.Share.QuotaLimitBytes
	}
	if commitErr := commitUploadQuotaAfterMove(quotaCtx); commitErr != nil {
		return renderQuotaError(w, r, commitErr)
	}

	activeUploadSessions.release(realPath, sessionID)

	if shouldRefreshIndexAfterPut(source) {
		go files.RefreshIndex(source, filepath.Dir(realPath), true, false) //nolint:errcheck
	}

	activity.RecordUpload(r, toActor(d), source, meta.cleanPath, false)
	return http.StatusOK, nil
}

// uploadCompleteHandler is the authenticated finalize endpoint.
// @Summary Finalize a presigned upload
// @Tags Resources
// @Param source query string true "Source name"
// @Param path query string true "Destination path"
// @Success 200 "Upload finalized"
// @Router /api/resources/upload-complete [post]
func uploadCompleteHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	return uploadComplete(w, r, d)
}

// publicUploadCompleteHandler is the public-share finalize endpoint.
// @Summary Finalize a presigned upload (public share)
// @Tags Resources
// @Param hash query string true "Share hash"
// @Param path query string true "Destination path within the share"
// @Success 200 "Upload finalized"
// @Router /public/api/resources/upload-complete [post]
func publicUploadCompleteHandler(w http.ResponseWriter, r *http.Request, d *Context) (int, error) {
	if d.Share.ShareType != "upload" && !d.Share.AllowCreate {
		return http.StatusForbidden, fmt.Errorf("uploading is disabled for this share")
	}
	sourceInfo, ok := settings.Config.Server.SourceMap[d.Share.SourcePath]
	if !ok {
		return http.StatusNotFound, fmt.Errorf("source not found")
	}
	q := r.URL.Query()
	q.Set("source", sourceInfo.Name)
	q.Set("path", d.IndexPath)
	r.URL.RawQuery = q.Encode()
	return uploadComplete(w, r, d)
}
