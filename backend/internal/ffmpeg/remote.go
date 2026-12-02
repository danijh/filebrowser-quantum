package ffmpeg

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/gtsteffaniak/filebrowser/backend/internal/storage"
	goffmpeg "github.com/gtsteffaniak/go-ffmpeg"
)

// mediaInput is a resolved ffmpeg/ffprobe input: either a local file path or a
// presigned https URL for remote storage backends (S3).
type mediaInput struct {
	URL        string
	StreamType goffmpeg.StreamType
	Info       os.FileInfo
}

var blockedMediaPathPrefixes = []string{
	"pipe:",
	"concat:",
	"subfile:",
	"crypto:",
	"data:",
}

// resolveMediaInput validates mediaPath and resolves it to an ffmpeg-consumable
// input. Remote storage paths are converted to presigned https URLs so ffmpeg
// can stream them over HTTP(S) with range support; local paths pass through as
// file inputs. Remote URL schemes in the caller-supplied path are rejected.
func resolveMediaInput(mediaPath string) (mediaInput, error) {
	trimmed := strings.TrimSpace(mediaPath)
	if trimmed == "" {
		return mediaInput{}, fmt.Errorf("media path is empty")
	}
	if strings.Contains(trimmed, "://") {
		return mediaInput{}, fmt.Errorf("remote media URLs are not allowed")
	}
	lower := strings.ToLower(trimmed)
	for _, prefix := range blockedMediaPathPrefixes {
		if strings.HasPrefix(lower, prefix) {
			return mediaInput{}, fmt.Errorf("remote media protocols are not allowed")
		}
	}

	clean := filepath.Clean(trimmed)
	if !filepath.IsAbs(clean) {
		return mediaInput{}, fmt.Errorf("media path must be absolute")
	}

	info, err := storage.Stat(clean)
	if err != nil {
		return mediaInput{}, fmt.Errorf("failed to stat file: %w", err)
	}
	if info.IsDir() {
		return mediaInput{}, fmt.Errorf("media path is a directory")
	}

	if !storage.IsRemote(clean) {
		return mediaInput{URL: clean, StreamType: goffmpeg.StreamFile, Info: info}, nil
	}
	presigned, err := storage.PresignRaw(clean)
	if err != nil {
		return mediaInput{}, fmt.Errorf("failed to presign remote media %q: %w", clean, err)
	}
	return mediaInput{URL: presigned, StreamType: goffmpeg.StreamHTTP, Info: info}, nil
}

// ffmpegInputURL resolves a storage path to a plain input URL for ffmpeg args
// that take a path/URL string (e.g. "-i <url>"). Local paths pass through;
// remote paths become presigned https URLs.
func ffmpegInputURL(path string) (string, error) {
	if !storage.IsRemote(path) {
		return path, nil
	}
	presigned, err := storage.PresignRaw(path)
	if err != nil {
		return "", fmt.Errorf("failed to presign remote media %q: %w", path, err)
	}
	return presigned, nil
}
