package s3fs

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
)

// Integration test against a real S3-compatible backend (e.g. Backblaze B2).
// Skipped unless S3FS_IT_ENDPOINT, S3FS_IT_BUCKET, S3FS_IT_KEY_ID and
// S3FS_IT_APP_KEY are set. Optional: S3FS_IT_REGION, S3FS_IT_PATH_STYLE=1,
// S3FS_IT_PREFIX (default "fb-it/").
func TestS3FSIntegration(t *testing.T) {
	endpoint := os.Getenv("S3FS_IT_ENDPOINT")
	bucket := os.Getenv("S3FS_IT_BUCKET")
	keyID := os.Getenv("S3FS_IT_KEY_ID")
	appKey := os.Getenv("S3FS_IT_APP_KEY")
	if endpoint == "" || bucket == "" || keyID == "" || appKey == "" {
		t.Skip("S3FS_IT_* env vars not set; skipping integration test")
	}

	cfg := &settings.S3SourceConfig{
		Endpoint:  endpoint,
		Region:    os.Getenv("S3FS_IT_REGION"),
		AccessKey: keyID,
		SecretKey: appKey,
		PathStyle: os.Getenv("S3FS_IT_PATH_STYLE") == "1",
	}
	prefix := os.Getenv("S3FS_IT_PREFIX")
	if prefix == "" {
		prefix = "fb-it"
	}
	virtualRoot := "/s3/" + bucket + "/" + prefix

	fsys, err := New(cfg, virtualRoot)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := fsys.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	base := virtualRoot + "/testdir"
	t.Cleanup(func() {
		_ = fsys.RemoveAll(base)
	})

	// WriteFile + ReadFile roundtrip.
	filePath := base + "/hello.txt"
	content := []byte("hello s3 integration " + time.Now().String())
	if err := fsys.WriteFile(filePath, content, 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := fsys.ReadFile(filePath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != string(content) {
		t.Fatalf("ReadFile = %q, want %q", got, content)
	}

	// Stat.
	info, err := fsys.Stat(filePath)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.IsDir() || info.Size() != int64(len(content)) {
		t.Fatalf("Stat = dir:%v size:%d", info.IsDir(), info.Size())
	}

	// ReadDir lists the directory.
	entries, err := fsys.ReadDir(base)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	found := false
	for _, e := range entries {
		if e.Name() == "hello.txt" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ReadDir missing hello.txt, got %v", entries)
	}

	// Seek/ReadAt via Open.
	f, err := fsys.Open(filePath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()
	buf := make([]byte, 5)
	if _, err := f.ReadAt(buf, 6); err != nil {
		t.Fatalf("ReadAt: %v", err)
	}
	if string(buf) != "s3 in" {
		t.Fatalf("ReadAt = %q", buf)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	all, err := io.ReadAll(f)
	if err != nil || string(all) != string(content) {
		t.Fatalf("stream read = %q err=%v", all, err)
	}

	// Rename (copy+delete).
	renamed := base + "/renamed.txt"
	if err := fsys.Rename(filePath, renamed); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if _, err := fsys.Stat(filePath); err == nil {
		t.Fatal("old path still exists after rename")
	}

	// Presigned GET — must actually fetch the object.
	presigned, err := fsys.PresignGet(renamed, time.Minute)
	if err != nil {
		t.Fatalf("PresignGet: %v", err)
	}
	if !strings.HasPrefix(presigned, "http") {
		t.Fatalf("presigned URL = %q", presigned)
	}
	httpClient := &http.Client{Timeout: 30 * time.Second}
	res, err := httpClient.Get(presigned)
	if err != nil {
		t.Fatalf("presigned GET: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("presigned GET status = %d", res.StatusCode)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("presigned GET body: %v", err)
	}
	if string(body) != string(content) {
		t.Fatalf("presigned GET body = %q, want %q", body, content)
	}

	// RemoveAll cleans up.
	if err := fsys.RemoveAll(base); err != nil {
		t.Fatalf("RemoveAll: %v", err)
	}
	if _, err := fsys.Stat(base); err == nil {
		t.Fatal("base dir still exists after RemoveAll")
	}
}
