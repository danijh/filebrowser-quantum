package settings

import (
	"fmt"
	"path"
	"strings"
)

// S3VirtualRootPrefix is the virtual absolute path prefix under which all
// S3-backed sources are mounted: /s3/<bucket>/<prefix>. It is a plain path
// string so filepath.Join/Abs/Rel keep working unchanged downstream.
const S3VirtualRootPrefix = "/s3"

// IsS3SourcePath reports whether a configured source path uses the s3:// scheme.
func IsS3SourcePath(p string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(p)), "s3://")
}

// S3VirtualPath converts an s3://bucket/prefix URI into the canonical virtual
// root path used as the source's realPath prefix.
//   - s3://my-bucket            -> /s3/my-bucket
//   - s3://my-bucket/a/b/       -> /s3/my-bucket/a/b
func S3VirtualPath(uri string) (string, error) {
	rest := strings.TrimPrefix(strings.TrimSpace(uri), "s3://")
	if rest == uri || rest == "" {
		return "", fmt.Errorf("invalid s3 source path %q: expected s3://bucket[/prefix]", uri)
	}
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return "", fmt.Errorf("invalid s3 source path %q: bucket is required", uri)
	}
	// Bucket is the first path segment; everything after is the key prefix.
	parts := strings.SplitN(rest, "/", 2)
	bucket := parts[0]
	if bucket == "" || strings.Contains(bucket, "..") {
		return "", fmt.Errorf("invalid s3 bucket name in %q", uri)
	}
	virtual := S3VirtualRootPrefix + "/" + bucket
	if len(parts) == 2 && parts[1] != "" {
		virtual += "/" + path.Clean("/"+parts[1])
	}
	return virtual, nil
}

// S3BucketAndPrefix extracts bucket and key prefix from a virtual S3 root path
// produced by S3VirtualPath ("/s3/<bucket>[/<prefix>]").
func S3BucketAndPrefix(virtualRoot string) (bucket, prefix string, err error) {
	clean := path.Clean("/" + strings.TrimPrefix(virtualRoot, "/"))
	if !strings.HasPrefix(clean, S3VirtualRootPrefix+"/") {
		return "", "", fmt.Errorf("not an s3 virtual path: %q", virtualRoot)
	}
	rest := strings.TrimPrefix(clean, S3VirtualRootPrefix+"/")
	parts := strings.SplitN(rest, "/", 2)
	bucket = parts[0]
	if bucket == "" {
		return "", "", fmt.Errorf("missing bucket in s3 virtual path %q", virtualRoot)
	}
	if len(parts) == 2 {
		prefix = parts[1]
	}
	return bucket, prefix, nil
}
