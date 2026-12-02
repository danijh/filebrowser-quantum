package storage

import (
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// localFS is the default backend: a thin pass-through to the os package.
// It serves both unregistered paths (fallback) and explicitly local sources.
type localFS struct{}

var localBackend FS = localFS{}

func (localFS) Root() string  { return string(os.PathSeparator) }
func (localFS) Local() bool   { return true }

func (localFS) Stat(name string) (fs.FileInfo, error)  { return os.Stat(name) }
func (localFS) Lstat(name string) (fs.FileInfo, error) { return os.Lstat(name) }
func (localFS) Open(name string) (File, error)         { return os.Open(name) }
func (localFS) Create(name string) (File, error)       { return os.Create(name) }
func (localFS) OpenFile(name string, flag int, perm fs.FileMode) (File, error) {
	return os.OpenFile(name, flag, perm)
}
func (localFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }
func (localFS) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return os.WriteFile(name, data, perm)
}
func (localFS) Remove(name string) error    { return os.Remove(name) }
func (localFS) RemoveAll(name string) error { return os.RemoveAll(name) }
func (localFS) Mkdir(name string, perm fs.FileMode) error {
	return os.Mkdir(name, perm)
}
func (localFS) MkdirAll(name string, perm fs.FileMode) error {
	return os.MkdirAll(name, perm)
}
func (localFS) Rename(oldname, newname string) error {
	return os.Rename(oldname, newname)
}
func (localFS) Symlink(oldname, newname string) error {
	return os.Symlink(oldname, newname)
}
func (localFS) Readlink(name string) (string, error) { return os.Readlink(name) }
func (localFS) Chtimes(name string, atime, mtime time.Time) error {
	return os.Chtimes(name, atime, mtime)
}
func (localFS) Chmod(name string, mode fs.FileMode) error {
	return os.Chmod(name, mode)
}
func (localFS) ReadDir(name string) ([]fs.DirEntry, error) { return os.ReadDir(name) }
func (localFS) Glob(pattern string) ([]string, error)       { return filepath.Glob(pattern) }
func (localFS) WalkDir(root string, fn fs.WalkDirFunc) error {
	return filepath.WalkDir(root, fn)
}
func (localFS) MkdirTemp(dir, pattern string) (string, error) {
	return os.MkdirTemp(dir, pattern)
}
func (localFS) CreateTemp(dir, pattern string) (File, error) {
	return os.CreateTemp(dir, pattern)
}
