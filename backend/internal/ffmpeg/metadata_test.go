package ffmpeg

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveMediaInput(t *testing.T) {
	t.Parallel()

	tmpFile, err := os.CreateTemp(t.TempDir(), "probe-*")
	if err != nil {
		t.Fatalf("CreateTemp() error = %v", err)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()

	tests := []struct {
		name    string
		path    string
		wantErr bool
	}{
		{name: "absolute local file", path: tmpPath},
		{name: "empty path", path: "", wantErr: true},
		{name: "remote url", path: "http://example.com/video.mp4", wantErr: true},
		{name: "rtsp url", path: "rtsp://camera/stream", wantErr: true},
		{name: "pipe protocol", path: "pipe:0", wantErr: true},
		{name: "relative path", path: "video.mp4", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := resolveMediaInput(tt.path)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("resolveMediaInput(%q) error = nil, want error", tt.path)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveMediaInput(%q) error = %v", tt.path, err)
			}
			if got.URL != filepath.Clean(tt.path) {
				t.Fatalf("resolveMediaInput(%q) URL = %q, want %q", tt.path, got.URL, filepath.Clean(tt.path))
			}
			if got.Info == nil || got.Info.IsDir() {
				t.Fatalf("resolveMediaInput(%q) returned invalid file info", tt.path)
			}
		})
	}
}
