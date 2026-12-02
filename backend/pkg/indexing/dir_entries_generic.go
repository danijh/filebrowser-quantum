package indexing

import (
	"errors"
	"io/fs"

	"github.com/gtsteffaniak/filebrowser/backend/internal/storage"
)

// readDirFileInfosGeneric lists a directory through the storage.File
// abstraction. It is used for remote backends (e.g. S3) that cannot provide a
// real file descriptor for fd-relative stat calls.
func readDirFileInfosGeneric(dir storage.File) ([]fs.FileInfo, error) {
	dirPath := dir.Name()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	infos := make([]fs.FileInfo, 0, len(entries))
	vanished := 0
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			if !skipEntry(dirPath, e.Name(), err) {
				return nil, err
			}
			if errors.Is(err, fs.ErrNotExist) {
				vanished++
			}
			continue
		}
		infos = append(infos, fi)
	}
	if err := checkNotAllVanished(dirPath, len(entries), vanished); err != nil {
		return nil, err
	}
	return infos, nil
}
