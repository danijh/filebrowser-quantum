package ffmpeg

import (
	"context"
	"fmt"
	"time"

	goffmpeg "github.com/gtsteffaniak/go-ffmpeg"
)

// FileProbeInfo holds ffprobe results for a media file.
type FileProbeInfo struct {
	Duration   float64
	VideoCodec string
	AudioCodec string
	FormatName string
}

// ProbeFile extracts duration and codec info from a media file.
// Remote storage paths are probed via a presigned https URL.
func (s *Service) ProbeFile(ctx context.Context, mediaPath string) (*FileProbeInfo, error) {
	if s == nil || s.inner == nil {
		return nil, fmt.Errorf("ffmpeg service not available")
	}

	input, err := resolveMediaInput(mediaPath)
	if err != nil {
		return nil, err
	}

	info, err := s.inner.ProbeStream(ctx, goffmpeg.ProbeStreamOptions{
		URL:        input.URL,
		StreamType: input.StreamType,
		Timeout:    30 * time.Second,
	})
	if err != nil {
		return nil, err
	}

	return &FileProbeInfo{
		Duration:   info.Duration,
		VideoCodec: info.VideoCodec,
		AudioCodec: info.AudioCodec,
		FormatName: info.FormatName,
	}, nil
}

// GetMediaDuration extracts the duration of a media file in seconds.
func (s *Service) GetMediaDuration(ctx context.Context, mediaPath string) (float64, error) {
	if s == nil || s.inner == nil {
		return 0, fmt.Errorf("ffmpeg service not available")
	}

	input, err := resolveMediaInput(mediaPath)
	if err != nil {
		return 0, err
	}
	cacheKey := fmt.Sprintf("%s:%d", mediaPath, input.Info.ModTime().Unix())
	if duration, found := MetadataCache.Get(cacheKey); found {
		return duration, nil
	}

	var duration float64
	if input.StreamType == goffmpeg.StreamFile {
		duration, err = s.inner.GetMediaDuration(ctx, input.URL)
	} else {
		// Remote input: probe over https and take the container duration.
		info, probeErr := s.inner.ProbeStream(ctx, goffmpeg.ProbeStreamOptions{
			URL:        input.URL,
			StreamType: input.StreamType,
			Timeout:    30 * time.Second,
		})
		if probeErr == nil {
			duration = info.Duration
		}
		err = probeErr
	}
	if err != nil {
		return 0, err
	}
	if duration <= 0 {
		return 0, fmt.Errorf("duration unavailable")
	}

	MetadataCache.Set(cacheKey, duration)
	return duration, nil
}
