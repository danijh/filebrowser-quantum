// Package s3fs implements storage.FS on top of an S3-compatible object store
// (AWS S3, MinIO, Cloudflare R2, Wasabi, Backblaze B2, ...).
//
// The backend is mounted at a virtual root path of the form
// /s3/<bucket>/<prefix> (see settings.S3VirtualPath). Object keys are derived
// by stripping that root and prepending the configured prefix.
//
// S3 has no real directories: a "directory" is a key prefix. Stat synthesizes
// directory FileInfo from ListObjectsV2 results; Mkdir is a no-op; Rename is
// CopyObject+Delete; writes are staged to a local temp file and uploaded on
// Close (multipart for large objects).
package s3fs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/gtsteffaniak/filebrowser/backend/internal/storage"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
	"github.com/gtsteffaniak/go-logger/logger"
)

// FS is an S3-backed storage.FS rooted at a virtual path.
type FS struct {
	client   *s3.Client
	presign  *s3.PresignClient
	tm       *transfermanager.Client
	root     string // virtual root, e.g. /s3/bucket/prefix
	bucket   string
	prefix   string // key prefix without leading/trailing slashes
	endpoint string
	region   string
	ttl      time.Duration
}

// New builds an S3 FS for the given virtual root (/s3/<bucket>[/<prefix>]).
// cfg may be nil to use the default AWS credential chain and region.
func New(cfg *settings.S3SourceConfig, virtualRoot string) (*FS, error) {
	bucket, prefix, err := settings.S3BucketAndPrefix(virtualRoot)
	if err != nil {
		return nil, err
	}

	region := "us-east-1"
	var creds aws.CredentialsProvider
	var endpoint string
	pathStyle := false
	if cfg != nil {
		if cfg.Region != "" {
			region = cfg.Region
		}
		endpoint = strings.TrimRight(cfg.Endpoint, "/")
		pathStyle = cfg.PathStyle
		if cfg.AccessKey != "" || cfg.SecretKey != "" {
			creds = credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, "")
		}
	}

	loadOpts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(region),
	}
	if creds != nil {
		loadOpts = append(loadOpts, awsconfig.WithCredentialsProvider(creds))
	}
	awsCfg, err := awsconfig.LoadDefaultConfig(context.Background(), loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("s3: load aws config: %w", err)
	}

	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
		if pathStyle {
			o.UsePathStyle = true
		}
	})

	ttl := 15 * time.Minute
	if cfg != nil && cfg.PresignTTLSeconds > 0 {
		ttl = time.Duration(cfg.PresignTTLSeconds) * time.Second
	}

	return &FS{
		client:   client,
		presign:  s3.NewPresignClient(client),
		tm:       transfermanager.New(client),
		root:     filepath.Clean(virtualRoot),
		bucket:   bucket,
		prefix:   prefix,
		endpoint: endpoint,
		region:   region,
		ttl:      ttl,
	}, nil
}

// Client exposes the underlying S3 client (presigning, multipart helpers).
func (f *FS) Client() *s3.Client { return f.client }

// PresignClient exposes the presign client for Fase 3 direct downloads/uploads.
func (f *FS) PresignClient() *s3.PresignClient { return f.presign }

// Bucket returns the configured bucket name.
func (f *FS) Bucket() string { return f.bucket }

// Root implements storage.FS.
func (f *FS) Root() string { return f.root }

// Local implements the optional locality marker: S3 is remote.
func (f *FS) Local() bool { return false }

// key maps a virtual path under root to an S3 object key.
func (f *FS) key(name string) string {
	rel := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(name)), filepath.ToSlash(f.root))
	rel = strings.TrimPrefix(rel, "/")
	if f.prefix == "" {
		return rel
	}
	if rel == "" {
		return f.prefix
	}
	return f.prefix + "/" + rel
}

// dirPrefix returns the key prefix (with trailing slash) for a virtual dir path.
// f.key already includes f.prefix, so no extra prefixing is needed here.
func (f *FS) dirPrefix(name string) string {
	k := f.key(name)
	if k == "" {
		return f.prefixSlash()
	}
	return k + "/"
}

func (f *FS) prefixSlash() string {
	if f.prefix == "" {
		return ""
	}
	return f.prefix + "/"
}

func isNotExist(err error) bool {
	var nsk *types.NoSuchKey
	var nf *types.NotFound
	if errors.As(err, &nsk) || errors.As(err, &nf) {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := apiErr.ErrorCode()
		return code == "NoSuchKey" || code == "NotFound" || code == "NoSuchBucket"
	}
	return errors.Is(err, fs.ErrNotExist)
}

func isAccessDenied(err error) bool {
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		code := apiErr.ErrorCode()
		return code == "AccessDenied" || code == "Forbidden" || code == "InvalidAccessKeyId" || code == "SignatureDoesNotMatch"
	}
	return false
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if isNotExist(err) {
		return &fs.PathError{Op: "s3", Path: "", Err: fs.ErrNotExist}
	}
	if isAccessDenied(err) {
		return &fs.PathError{Op: "s3", Path: "", Err: fs.ErrPermission}
	}
	return err
}

// ---------------------------------------------------------------------------
// FileInfo
// ---------------------------------------------------------------------------

type s3FileInfo struct {
	name    string // base name
	key     string // full object key ("" for synthesized dirs)
	size    int64
	modTime time.Time
	isDir   bool
}

func (i *s3FileInfo) Name() string { return i.name }
func (i *s3FileInfo) Size() int64  { return i.size }
func (i *s3FileInfo) Mode() fs.FileMode {
	if i.isDir {
		return fs.ModeDir | 0o755
	}
	return 0o644
}
func (i *s3FileInfo) ModTime() time.Time { return i.modTime }
func (i *s3FileInfo) IsDir() bool        { return i.isDir }
func (i *s3FileInfo) Sys() interface{}   { return i }

// StorageSameFile compares object identity (bucket + key).
func (i *s3FileInfo) StorageSameFile(other fs.FileInfo) bool {
	o, ok := other.(*s3FileInfo)
	if !ok {
		return false
	}
	return i.key == o.key && i.isDir == o.isDir
}

// statKey returns FileInfo for an object key, or a synthesized dir info when
// the key is a non-empty prefix. Returns fs.ErrNotExist otherwise.
func (f *FS) statKey(key string) (fs.FileInfo, error) {
	if key == "" || key == f.prefix {
		// virtual root / mount prefix: dir iff bucket/prefix has any content.
		// Never HeadObject the bare prefix — B2 answers 403 (not 404) for a
		// missing key, which would surface as permission denied.
		return f.statDir(key)
	}
	head, err := f.client.HeadObject(context.Background(), &s3.HeadObjectInput{
		Bucket: aws.String(f.bucket),
		Key:    aws.String(key),
	})
	if err == nil {
		name := path.Base(key)
		fi := &s3FileInfo{name: name, key: key, modTime: aws.ToTime(head.LastModified)}
		if head.ContentLength != nil {
			fi.size = *head.ContentLength
		}
		return fi, nil
	}
	if !isNotExist(err) {
		return nil, mapErr(err)
	}
	// Maybe a directory prefix
	return f.statDir(key)
}

// statDir checks whether key (a prefix path) contains any objects or common
// prefixes and returns a synthesized directory FileInfo.
func (f *FS) statDir(key string) (fs.FileInfo, error) {
	prefix := ""
	if key != "" {
		prefix = key + "/"
	} else {
		prefix = f.prefixSlash()
	}
	out, err := f.client.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
		Bucket:  aws.String(f.bucket),
		Prefix:  aws.String(prefix),
		MaxKeys: aws.Int32(1),
	})
	if err != nil {
		return nil, mapErr(err)
	}
	if len(out.Contents) == 0 && len(out.CommonPrefixes) == 0 {
		// The mount root (the configured bucket prefix itself) always exists as
		// a directory even when empty — S3 has no directory markers and users
		// must be able to upload into an empty prefix.
		if key == f.prefix || (key == "" && f.prefix == "") {
			name := path.Base(strings.TrimSuffix(key, "/"))
			if key == "" {
				name = path.Base(f.root)
			}
			return &s3FileInfo{name: name, key: key, isDir: true}, nil
		}
		return nil, &fs.PathError{Op: "stat", Path: key, Err: fs.ErrNotExist}
	}
	name := path.Base(strings.TrimSuffix(key, "/"))
	if key == "" {
		name = path.Base(f.root)
	}
	return &s3FileInfo{name: name, key: key, isDir: true}, nil
}

// ---------------------------------------------------------------------------
// Stat / Lstat / ReadDir
// ---------------------------------------------------------------------------

func (f *FS) Stat(name string) (fs.FileInfo, error) {
	return f.statKey(f.key(name))
}

// Lstat is identical to Stat: S3 has no symlinks.
func (f *FS) Lstat(name string) (fs.FileInfo, error) {
	return f.Stat(name)
}

// dirEntry adapts s3FileInfo to fs.DirEntry.
type dirEntry struct{ fi *s3FileInfo }

func (d dirEntry) Name() string               { return d.fi.Name() }
func (d dirEntry) IsDir() bool                { return d.fi.isDir }
func (d dirEntry) Type() fs.FileMode          { return d.fi.Mode().Type() }
func (d dirEntry) Info() (fs.FileInfo, error) { return d.fi, nil }

// ReadDir lists the immediate children of the virtual directory name.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	prefix := f.dirPrefix(name)
	var entries []fs.DirEntry
	var token *string
	seen := map[string]struct{}{}
	for {
		out, err := f.client.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
			Bucket:            aws.String(f.bucket),
			Prefix:            aws.String(prefix),
			Delimiter:         aws.String("/"),
			ContinuationToken: token,
		})
		if err != nil {
			return nil, mapErr(err)
		}
		for _, cp := range out.CommonPrefixes {
			if cp.Prefix == nil {
				continue
			}
			rel := strings.TrimPrefix(*cp.Prefix, prefix)
			rel = strings.TrimSuffix(rel, "/")
			if rel == "" {
				continue
			}
			// Only immediate children (no deeper slashes)
			if strings.Contains(rel, "/") {
				continue
			}
			if _, dup := seen[rel]; dup {
				continue
			}
			seen[rel] = struct{}{}
			entries = append(entries, dirEntry{fi: &s3FileInfo{
				name:  rel,
				key:   strings.TrimSuffix(*cp.Prefix, "/"),
				isDir: true,
			}})
		}
		for _, obj := range out.Contents {
			if obj.Key == nil {
				continue
			}
			rel := strings.TrimPrefix(*obj.Key, prefix)
			if rel == "" || strings.Contains(rel, "/") {
				continue
			}
			if _, dup := seen[rel]; dup {
				continue
			}
			seen[rel] = struct{}{}
			fi := &s3FileInfo{
				name:    rel,
				key:     *obj.Key,
				modTime: aws.ToTime(obj.LastModified),
			}
			if obj.Size != nil {
				fi.size = *obj.Size
			}
			entries = append(entries, dirEntry{fi: fi})
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		token = out.NextContinuationToken
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	return entries, nil
}

// ReadDirNames is a convenience wrapper.
func (f *FS) ReadDirNames(name string) ([]string, error) {
	entries, err := f.ReadDir(name)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names, nil
}

// ---------------------------------------------------------------------------
// File handles
// ---------------------------------------------------------------------------

// Open opens an object for reading. Directories return a listing handle whose
// ReadDir/Readdir enumerate children (Read/Seek return an error).
type s3File struct {
	fsys    *FS
	name    string // virtual path
	key     string
	info    fs.FileInfo
	body    io.ReadCloser
	pos     int64
	size    int64
	closed  bool
	mu      sync.Mutex
	isDirH  bool
	entries []fs.DirEntry
	readIdx int
}

func (f *FS) Open(name string) (storage.File, error) {
	info, err := f.Stat(name)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		entries, err := f.ReadDir(name)
		if err != nil {
			return nil, err
		}
		return &s3File{fsys: f, name: name, info: info, isDirH: true, entries: entries}, nil
	}
	sf := &s3File{fsys: f, name: name, key: f.key(name), info: info, size: info.Size()}
	if err := sf.openRange(0); err != nil {
		return nil, err
	}
	return sf, nil
}

func (sf *s3File) openRange(offset int64) error {
	if sf.body != nil {
		sf.body.Close()
		sf.body = nil
	}
	input := &s3.GetObjectInput{
		Bucket: aws.String(sf.fsys.bucket),
		Key:    aws.String(sf.key),
	}
	if offset > 0 {
		input.Range = aws.String(fmt.Sprintf("bytes=%d-", offset))
	}
	out, err := sf.fsys.client.GetObject(context.Background(), input)
	if err != nil {
		return mapErr(err)
	}
	sf.body = out.Body
	sf.pos = offset
	return nil
}

func (sf *s3File) Read(p []byte) (int, error) {
	if sf.isDirH {
		return 0, &fs.PathError{Op: "read", Path: sf.name, Err: errors.New("is a directory")}
	}
	sf.mu.Lock()
	defer sf.mu.Unlock()
	if sf.closed {
		return 0, fs.ErrClosed
	}
	n, err := sf.body.Read(p)
	sf.pos += int64(n)
	return n, err
}

func (sf *s3File) ReadAt(p []byte, off int64) (int, error) {
	if sf.isDirH {
		return 0, &fs.PathError{Op: "read", Path: sf.name, Err: errors.New("is a directory")}
	}
	// Range GET for each ReadAt keeps memory bounded; callers (imagemeta)
	// issue small reads.
	input := &s3.GetObjectInput{
		Bucket: aws.String(sf.fsys.bucket),
		Key:    aws.String(sf.key),
		Range:  aws.String(fmt.Sprintf("bytes=%d-%d", off, off+int64(len(p))-1)),
	}
	out, err := sf.fsys.client.GetObject(context.Background(), input)
	if err != nil {
		return 0, mapErr(err)
	}
	defer out.Body.Close()
	return io.ReadFull(out.Body, p)
}

func (sf *s3File) Seek(offset int64, whence int) (int64, error) {
	if sf.isDirH {
		return 0, &fs.PathError{Op: "seek", Path: sf.name, Err: errors.New("is a directory")}
	}
	sf.mu.Lock()
	defer sf.mu.Unlock()
	var abs int64
	switch whence {
	case io.SeekStart:
		abs = offset
	case io.SeekCurrent:
		abs = sf.pos + offset
	case io.SeekEnd:
		abs = sf.size + offset
	}
	if abs < 0 {
		return 0, &fs.PathError{Op: "seek", Path: sf.name, Err: errors.New("negative position")}
	}
	if abs != sf.pos {
		if err := sf.openRange(abs); err != nil {
			return 0, err
		}
	}
	return sf.pos, nil
}

func (sf *s3File) Write(p []byte) (int, error) {
	return 0, &fs.PathError{Op: "write", Path: sf.name, Err: errors.New("s3 files are read-only via Open; use Create/OpenFile")}
}

func (sf *s3File) Close() error {
	if sf.isDirH {
		return nil
	}
	sf.mu.Lock()
	defer sf.mu.Unlock()
	if sf.closed {
		return nil
	}
	sf.closed = true
	if sf.body != nil {
		err := sf.body.Close()
		sf.body = nil
		return err
	}
	return nil
}

func (sf *s3File) Name() string { return sf.name }

func (sf *s3File) Stat() (fs.FileInfo, error) { return sf.info, nil }

func (sf *s3File) Sync() error { return nil }

func (sf *s3File) Truncate(size int64) error {
	return &fs.PathError{Op: "truncate", Path: sf.name, Err: errors.New("not supported on s3")}
}

func (sf *s3File) Chmod(mode fs.FileMode) error {
	return &fs.PathError{Op: "chmod", Path: sf.name, Err: errors.New("not supported on s3")}
}

// Readdir returns directory entries for directory handles.
func (sf *s3File) Readdir(count int) ([]fs.FileInfo, error) {
	if !sf.isDirH {
		return nil, &fs.PathError{Op: "readdir", Path: sf.name, Err: errors.New("not a directory")}
	}
	if count <= 0 {
		infos := make([]fs.FileInfo, 0, len(sf.entries))
		for _, e := range sf.entries {
			fi, _ := e.Info()
			infos = append(infos, fi)
		}
		sf.readIdx = len(sf.entries)
		return infos, nil
	}
	if sf.readIdx >= len(sf.entries) {
		return nil, io.EOF
	}
	end := sf.readIdx + count
	if end > len(sf.entries) {
		end = len(sf.entries)
	}
	infos := make([]fs.FileInfo, 0, end-sf.readIdx)
	for _, e := range sf.entries[sf.readIdx:end] {
		fi, _ := e.Info()
		infos = append(infos, fi)
	}
	sf.readIdx = end
	return infos, nil
}

func (sf *s3File) Readdirnames(count int) ([]string, error) {
	infos, err := sf.Readdir(count)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(infos))
	for i, fi := range infos {
		names[i] = fi.Name()
	}
	return names, nil
}

func (sf *s3File) ReadDir(count int) ([]fs.DirEntry, error) {
	if !sf.isDirH {
		return nil, &fs.PathError{Op: "readdir", Path: sf.name, Err: errors.New("not a directory")}
	}
	if count <= 0 {
		out := sf.entries
		sf.readIdx = len(sf.entries)
		return out, nil
	}
	if sf.readIdx >= len(sf.entries) {
		return nil, io.EOF
	}
	end := sf.readIdx + count
	if end > len(sf.entries) {
		end = len(sf.entries)
	}
	out := sf.entries[sf.readIdx:end]
	sf.readIdx = end
	return out, nil
}

// ---------------------------------------------------------------------------
// Write path: stage to a local temp file, upload on Close.
// ---------------------------------------------------------------------------

type s3WriteFile struct {
	fsys    *FS
	name    string // virtual path
	tmp     *os.File
	tmpPath string
	key     string
	closed  bool
	info    fs.FileInfo
}

func (f *FS) Create(name string) (storage.File, error) {
	return f.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
}

func (f *FS) OpenFile(name string, flag int, perm fs.FileMode) (storage.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
		return f.createWriteFile(name, flag)
	}
	return f.Open(name)
}

func (f *FS) createWriteFile(name string, flag int) (storage.File, error) {
	tmp, err := os.CreateTemp("", "fb-s3-*.tmp")
	if err != nil {
		return nil, err
	}
	w := &s3WriteFile{
		fsys:    f,
		name:    name,
		tmp:     tmp,
		tmpPath: tmp.Name(),
		key:     f.key(name),
	}
	if flag&os.O_APPEND != 0 {
		// Append semantics: download existing object first.
		if existing, err := f.Open(name); err == nil {
			if _, err := io.Copy(tmp, existing); err != nil {
				existing.Close()
				tmp.Close()
				os.Remove(tmp.Name())
				return nil, err
			}
			existing.Close()
		}
	}
	return w, nil
}

func (w *s3WriteFile) Read(p []byte) (int, error) {
	return w.tmp.Read(p)
}

func (w *s3WriteFile) ReadAt(p []byte, off int64) (int, error) {
	return w.tmp.ReadAt(p, off)
}

func (w *s3WriteFile) Seek(offset int64, whence int) (int64, error) {
	return w.tmp.Seek(offset, whence)
}

func (w *s3WriteFile) Write(p []byte) (int, error) { return w.tmp.Write(p) }

func (w *s3WriteFile) Sync() error { return w.tmp.Sync() }

func (w *s3WriteFile) Truncate(size int64) error { return w.tmp.Truncate(size) }

func (w *s3WriteFile) Chmod(mode fs.FileMode) error { return nil }

func (w *s3WriteFile) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	defer os.Remove(w.tmpPath)
	if err := w.tmp.Close(); err != nil {
		return err
	}
	// Upload staged file.
	f, err := os.Open(w.tmpPath)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = w.fsys.tm.UploadObject(context.Background(), &transfermanager.UploadObjectInput{
		Bucket: aws.String(w.fsys.bucket),
		Key:    aws.String(w.key),
		Body:   f,
	})
	return mapErr(err)
}

func (w *s3WriteFile) Name() string { return w.name }

func (w *s3WriteFile) Stat() (fs.FileInfo, error) {
	st, err := w.tmp.Stat()
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (w *s3WriteFile) Readdir(count int) ([]fs.FileInfo, error) {
	return nil, &fs.PathError{Op: "readdir", Path: w.name, Err: errors.New("not a directory")}
}

func (w *s3WriteFile) Readdirnames(count int) ([]string, error) {
	return nil, &fs.PathError{Op: "readdir", Path: w.name, Err: errors.New("not a directory")}
}

func (w *s3WriteFile) ReadDir(count int) ([]fs.DirEntry, error) {
	return nil, &fs.PathError{Op: "readdir", Path: w.name, Err: errors.New("not a directory")}
}

// ---------------------------------------------------------------------------
// Mutation ops
// ---------------------------------------------------------------------------

func (f *FS) ReadFile(name string) ([]byte, error) {
	sf, err := f.Open(name)
	if err != nil {
		return nil, err
	}
	defer sf.Close()
	return io.ReadAll(sf)
}

func (f *FS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	w, err := f.Create(name)
	if err != nil {
		return err
	}
	if _, err := w.Write(data); err != nil {
		w.Close()
		return err
	}
	return w.Close()
}

func (f *FS) Remove(name string) error {
	key := f.key(name)
	// If it's a "directory" prefix, delete all objects under it.
	prefix := key
	if prefix != "" {
		prefix += "/"
	} else {
		prefix = f.prefixSlash()
	}
	var token *string
	for {
		out, err := f.client.ListObjectsV2(context.Background(), &s3.ListObjectsV2Input{
			Bucket:            aws.String(f.bucket),
			Prefix:            aws.String(prefix),
			ContinuationToken: token,
		})
		if err != nil {
			return mapErr(err)
		}
		if len(out.Contents) > 0 {
			ids := make([]types.ObjectIdentifier, 0, len(out.Contents))
			for _, obj := range out.Contents {
				ids = append(ids, types.ObjectIdentifier{Key: obj.Key})
			}
			_, err = f.client.DeleteObjects(context.Background(), &s3.DeleteObjectsInput{
				Bucket: aws.String(f.bucket),
				Delete: &types.Delete{Objects: ids, Quiet: aws.Bool(true)},
			})
			if err != nil {
				return mapErr(err)
			}
		}
		if !aws.ToBool(out.IsTruncated) {
			break
		}
		token = out.NextContinuationToken
	}
	// Also delete the exact key (file or marker).
	_, err := f.client.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: aws.String(f.bucket),
		Key:    aws.String(key),
	})
	return mapErr(err)
}

func (f *FS) RemoveAll(name string) error { return f.Remove(name) }

// Mkdir is a no-op: S3 directories are implicit key prefixes.
func (f *FS) Mkdir(name string, perm fs.FileMode) error { return nil }

// MkdirAll is a no-op: S3 directories are implicit key prefixes.
func (f *FS) MkdirAll(name string, perm fs.FileMode) error { return nil }

// Rename copies the object then deletes the source (S3 has no atomic rename).
func (f *FS) Rename(oldname, newname string) error {
	oldKey, newKey := f.key(oldname), f.key(newname)
	if oldKey == newKey {
		return nil
	}
	_, err := f.client.CopyObject(context.Background(), &s3.CopyObjectInput{
		Bucket:     aws.String(f.bucket),
		Key:        aws.String(newKey),
		CopySource: aws.String(f.bucket + "/" + oldKey),
	})
	if err != nil {
		return mapErr(err)
	}
	_, err = f.client.DeleteObject(context.Background(), &s3.DeleteObjectInput{
		Bucket: aws.String(f.bucket),
		Key:    aws.String(oldKey),
	})
	return mapErr(err)
}

var errUnsupported = func(op string) error {
	return &fs.PathError{Op: op, Err: errors.New("not supported on s3")}
}

func (f *FS) Symlink(oldname, newname string) error {
	return errUnsupported("symlink")
}

func (f *FS) Readlink(name string) (string, error) {
	return "", errUnsupported("readlink")
}

func (f *FS) Chtimes(name string, atime, mtime time.Time) error {
	return errUnsupported("chtimes")
}

func (f *FS) Chmod(name string, mode fs.FileMode) error {
	return errUnsupported("chmod")
}

func (f *FS) Glob(pattern string) ([]string, error) {
	var matches []string
	err := f.WalkDir(f.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ok, _ := path.Match(pattern, p); ok {
			matches = append(matches, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	return matches, nil
}

// WalkDir walks the virtual tree using ReadDir recursion.
func (f *FS) WalkDir(root string, fn fs.WalkDirFunc) error {
	info, err := f.Stat(root)
	if err != nil {
		return fn(root, nil, err)
	}
	return f.walkDir(root, info, fn)
}

func (f *FS) walkDir(dirPath string, info fs.FileInfo, fn fs.WalkDirFunc) error {
	if err := fn(dirPath, dirEntry{fi: info.(*s3FileInfo)}, nil); err != nil {
		if err == fs.SkipDir {
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return nil
	}
	entries, err := f.ReadDir(dirPath)
	if err != nil {
		return fn(dirPath, dirEntry{fi: info.(*s3FileInfo)}, err)
	}
	for _, e := range entries {
		child := filepath.ToSlash(filepath.Join(dirPath, e.Name()))
		fi, err := e.Info()
		if err != nil {
			if err := fn(child, e, err); err != nil && err != fs.SkipDir {
				return err
			}
			continue
		}
		if err := f.walkDir(child, fi, fn); err != nil {
			if err == fs.SkipDir {
				continue
			}
			return err
		}
	}
	return nil
}

func (f *FS) MkdirTemp(dir, pattern string) (string, error) {
	return "", errUnsupported("mkdirtemp")
}

func (f *FS) CreateTemp(dir, pattern string) (storage.File, error) {
	return nil, errUnsupported("createtemp")
}

// ---------------------------------------------------------------------------
// Presigning (Fase 3)
// ---------------------------------------------------------------------------

// PresignGet returns a presigned GET URL for the object at virtual path name.
func (f *FS) PresignGet(name string, ttl time.Duration) (string, error) {
	return f.presignGet(name, ttl, "")
}

// PresignGetDownload returns a presigned GET URL that forces the given
// Content-Disposition header value (RFC 6266) on the S3 response.
func (f *FS) PresignGetDownload(name string, ttl time.Duration, contentDisposition string) (string, error) {
	return f.presignGet(name, ttl, contentDisposition)
}

func (f *FS) presignGet(name string, ttl time.Duration, contentDisposition string) (string, error) {
	input := &s3.GetObjectInput{
		Bucket: aws.String(f.bucket),
		Key:    aws.String(f.key(name)),
	}
	if contentDisposition != "" {
		input.ResponseContentDisposition = aws.String(contentDisposition)
	}
	out, err := f.presign.PresignGetObject(context.Background(), input, func(o *s3.PresignOptions) {
		o.Expires = ttl
	})
	if err != nil {
		return "", mapErr(err)
	}
	return out.URL, nil
}

// PresignTTL returns the configured presigned URL lifetime.
func (f *FS) PresignTTL() time.Duration { return f.ttl }

// PresignPut returns a presigned PUT URL for uploading to virtual path name.
func (f *FS) PresignPut(name string, ttl time.Duration, contentType string) (string, error) {
	input := &s3.PutObjectInput{
		Bucket: aws.String(f.bucket),
		Key:    aws.String(f.key(name)),
	}
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	out, err := f.presign.PresignPutObject(context.Background(), input, func(o *s3.PresignOptions) {
		o.Expires = ttl
	})
	if err != nil {
		return "", mapErr(err)
	}
	return out.URL, nil
}

// Ping verifies credentials and bucket access (HeadBucket).
func (f *FS) Ping(ctx context.Context) error {
	_, err := f.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(f.bucket)})
	return mapErr(err)
}

// RegisterSources creates an S3 FS for every configured source whose path is
// under the /s3 virtual root and mounts it in the storage registry.
// Called once at startup before indexing/web services begin.
func RegisterSources(sources map[string]*settings.Source) error {
	for _, source := range sources {
		if !strings.HasPrefix(filepath.ToSlash(filepath.Clean(source.Path)), settings.S3VirtualRootPrefix+"/") {
			continue
		}
		fsys, err := New(source.Config.S3, source.Path)
		if err != nil {
			return fmt.Errorf("s3 source %q: %w", source.Path, err)
		}
		storage.Register(source.Path, fsys)
		logger.Infof("registered s3 source %q -> %s", source.Name, source.Path)
	}
	return nil
}
