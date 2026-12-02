// Package storage provides filesystem operations dispatched by path prefix.
//
// Most of the codebase passes realPath strings through deep call chains. Rather
// than threading a filesystem interface through every signature, storage
// resolves each path to a backend FS: paths under a registered root (e.g. an
// S3 source) are served by that backend; everything else falls through to the
// local OS filesystem, preserving existing behavior exactly.
package storage

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// File is the minimal file handle surface used across the codebase.
// *os.File satisfies it; remote backends provide their own implementation.
type File interface {
	io.Reader
	io.ReaderAt
	io.Seeker
	io.Writer
	io.Closer
	Name() string
	Stat() (fs.FileInfo, error)
	Sync() error
	Truncate(size int64) error
	Chmod(mode fs.FileMode) error
	Readdir(count int) ([]fs.FileInfo, error)
	Readdirnames(count int) ([]string, error)
	ReadDir(count int) ([]fs.DirEntry, error)
}

// FS is a storage backend rooted at a virtual or real path prefix.
// All paths passed to an FS are absolute-style paths under its root.
type FS interface {
	// Root returns the absolute path prefix this FS is registered under.
	// Paths equal to Root or beneath it are handled by this FS.
	Root() string

	Stat(name string) (fs.FileInfo, error)
	Lstat(name string) (fs.FileInfo, error)
	Open(name string) (File, error)
	Create(name string) (File, error)
	OpenFile(name string, flag int, perm fs.FileMode) (File, error)
	ReadFile(name string) ([]byte, error)
	WriteFile(name string, data []byte, perm fs.FileMode) error
	Remove(name string) error
	RemoveAll(name string) error
	Mkdir(name string, perm fs.FileMode) error
	MkdirAll(name string, perm fs.FileMode) error
	Rename(oldname, newname string) error
	Symlink(oldname, newname string) error
	Readlink(name string) (string, error)
	Chtimes(name string, atime, mtime time.Time) error
	Chmod(name string, mode fs.FileMode) error
	ReadDir(name string) ([]fs.DirEntry, error)
	Glob(pattern string) ([]string, error)
	WalkDir(root string, fn fs.WalkDirFunc) error
	MkdirTemp(dir, pattern string) (string, error)
	CreateTemp(dir, pattern string) (File, error)
}

var (
	registryMu sync.RWMutex
	registry   = map[string]FS{} // root -> FS
)

// Register mounts fs at root. The longest registered root prefix wins when
// dispatching paths. Register is typically called once at startup per source.
func Register(root string, fsys FS) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[filepath.Clean(root)] = fsys
}

// Unregister removes the FS registered at root.
func Unregister(root string) {
	registryMu.Lock()
	defer registryMu.Unlock()
	delete(registry, filepath.Clean(root))
}

// FSForPath returns the FS responsible for path, or nil if the path is not
// under any registered root (callers should treat nil as local OS access).
func FSForPath(path string) FS {
	registryMu.RLock()
	defer registryMu.RUnlock()
	clean := filepath.Clean(path)
	best := ""
	var bestFS FS
	for root, fsys := range registry {
		if root == clean || strings.HasPrefix(clean, root+string(filepath.Separator)) {
			if len(root) > len(best) {
				best = root
				bestFS = fsys
			}
		}
	}
	return bestFS
}

// IsRemote reports whether path is handled by a non-local backend.
func IsRemote(path string) bool {
	fsys := FSForPath(path)
	return fsys != nil && !Local(fsys)
}

// Local returns true for backends that map 1:1 onto the OS filesystem.
func Local(fsys FS) bool {
	if fsys == nil {
		return true
	}
	l, ok := fsys.(interface{ Local() bool })
	return !ok || l.Local()
}

func resolve(path string) FS {
	if fsys := FSForPath(path); fsys != nil {
		return fsys
	}
	return localBackend
}

// Stat returns file info for name, dispatched to the owning backend.
func Stat(name string) (fs.FileInfo, error) {
	return resolve(name).Stat(name)
}

// Lstat is like Stat but does not follow symlinks on local backends.
func Lstat(name string) (fs.FileInfo, error) {
	return resolve(name).Lstat(name)
}

// Open opens name for reading.
func Open(name string) (File, error) {
	return resolve(name).Open(name)
}

// Create creates or truncates name for writing.
func Create(name string) (File, error) {
	return resolve(name).Create(name)
}

// OpenFile opens name with the given flag and permission bits.
func OpenFile(name string, flag int, perm fs.FileMode) (File, error) {
	return resolve(name).OpenFile(name, flag, perm)
}

// ReadFile reads the whole file at name.
func ReadFile(name string) ([]byte, error) {
	return resolve(name).ReadFile(name)
}

// WriteFile writes data to name, creating it if needed.
func WriteFile(name string, data []byte, perm fs.FileMode) error {
	return resolve(name).WriteFile(name, data, perm)
}

// Remove deletes the named file or (empty) directory.
func Remove(name string) error {
	return resolve(name).Remove(name)
}

// RemoveAll deletes name and any children it contains.
func RemoveAll(name string) error {
	return resolve(name).RemoveAll(name)
}

// Mkdir creates a single directory.
func Mkdir(name string, perm fs.FileMode) error {
	return resolve(name).Mkdir(name, perm)
}

// MkdirAll creates name and any missing parents.
func MkdirAll(name string, perm fs.FileMode) error {
	return resolve(name).MkdirAll(name, perm)
}

// Rename renames (moves) oldname to newname.
func Rename(oldname, newname string) error {
	oldFS, newFS := resolve(oldname), resolve(newname)
	if oldFS != newFS {
		return &os.PathError{Op: "rename", Path: oldname, Err: ErrCrossBackend}
	}
	return oldFS.Rename(oldname, newname)
}

var ErrCrossBackend = errString("cannot rename across storage backends")

type errString string

func (e errString) Error() string { return string(e) }

// Symlink creates a symbolic link.
func Symlink(oldname, newname string) error {
	return resolve(newname).Symlink(oldname, newname)
}

// Readlink returns the target of a symbolic link.
func Readlink(name string) (string, error) {
	return resolve(name).Readlink(name)
}

// Chtimes changes access and modification times.
func Chtimes(name string, atime, mtime time.Time) error {
	return resolve(name).Chtimes(name, atime, mtime)
}

// Chmod changes file mode bits.
func Chmod(name string, mode fs.FileMode) error {
	return resolve(name).Chmod(name, mode)
}

// ReadDir reads the named directory and returns entries sorted by name.
func ReadDir(name string) ([]fs.DirEntry, error) {
	return resolve(name).ReadDir(name)
}

// EvalSymlinks resolves symlinks in path. Remote backends have no symlinks,
// so the cleaned path is returned directly.
func EvalSymlinks(path string) (string, error) {
	if IsRemote(path) {
		return filepath.Clean(path), nil
	}
	return filepath.EvalSymlinks(path)
}

// Glob returns names matching pattern.
func Glob(pattern string) ([]string, error) {
	return resolve(pattern).Glob(pattern)
}

// WalkDir walks the file tree rooted at root.
func WalkDir(root string, fn fs.WalkDirFunc) error {
	return resolve(root).WalkDir(root, fn)
}

// MkdirTemp creates a new temporary directory inside dir.
func MkdirTemp(dir, pattern string) (string, error) {
	return resolve(dir).MkdirTemp(dir, pattern)
}

// CreateTemp creates a new temporary file inside dir.
func CreateTemp(dir, pattern string) (File, error) {
	return resolve(dir).CreateTemp(dir, pattern)
}

// ReadDirNames is a convenience wrapper around ReadDir returning names only.
func ReadDirNames(name string) ([]string, error) {
	entries, err := ReadDir(name)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, e := range entries {
		names[i] = e.Name()
	}
	return names, nil
}

// PresignDownloader is implemented by remote backends that can vend presigned
// download URLs (e.g. s3fs). The path argument is the same virtual/real path
// used everywhere else; the backend maps it to its native object key.
type PresignDownloader interface {
	PresignGet(name string, ttl time.Duration) (string, error)
	PresignGetDownload(name string, ttl time.Duration, contentDisposition string) (string, error)
	PresignTTL() time.Duration
}

// PresignUploader is implemented by remote backends that can vend presigned
// upload URLs (e.g. s3fs PresignPut).
type PresignUploader interface {
	PresignPut(name string, ttl time.Duration, contentType string) (string, error)
	PresignTTL() time.Duration
}

// ErrNoPresigner is returned when the backend for path cannot vend presigned URLs.
var ErrNoPresigner = errString("backend does not support presigned downloads")

// ErrNoUploadPresigner is returned when the backend cannot vend presigned uploads.
var ErrNoUploadPresigner = errString("backend does not support presigned uploads")

// PresignUpload returns a presigned upload URL for path.
func PresignUpload(path, contentType string) (string, error) {
	fsys := FSForPath(path)
	if fsys == nil {
		return "", ErrNoUploadPresigner
	}
	p, ok := fsys.(PresignUploader)
	if !ok {
		return "", ErrNoUploadPresigner
	}
	return p.PresignPut(path, p.PresignTTL(), contentType)
}

// PresignDownload returns a presigned download URL for path with the given
// Content-Disposition header value, or ErrNoPresigner for local/unsupported
// backends. Callers should check storage.IsRemote first for clarity.
func PresignDownload(path, contentDisposition string) (string, error) {
	fsys := FSForPath(path)
	if fsys == nil {
		return "", ErrNoPresigner
	}
	p, ok := fsys.(PresignDownloader)
	if !ok {
		return "", ErrNoPresigner
	}
	return p.PresignGetDownload(path, p.PresignTTL(), contentDisposition)
}

// PresignRaw returns a plain presigned GET URL for path (no Content-Disposition
// override). Used for backend-to-backend fetches such as ffmpeg http inputs.
func PresignRaw(path string) (string, error) {
	fsys := FSForPath(path)
	if fsys == nil {
		return "", ErrNoPresigner
	}
	p, ok := fsys.(PresignDownloader)
	if !ok {
		return "", ErrNoPresigner
	}
	return p.PresignGet(path, p.PresignTTL())
}

// SameFileer may be implemented by remote FileInfo types to compare identity
// within their backend (local files use os.SameFile semantics instead).
type SameFileer interface {
	StorageSameFile(other fs.FileInfo) bool
}

// SameFile reports whether fi1 and fi2 describe the same file.
func SameFile(fi1, fi2 fs.FileInfo) bool {
	if s, ok := fi1.(SameFileer); ok {
		return s.StorageSameFile(fi2)
	}
	if s, ok := fi2.(SameFileer); ok {
		return s.StorageSameFile(fi1)
	}
	return os.SameFile(fi1, fi2)
}
