package iteminfo

import (
	"github.com/gtsteffaniak/filebrowser/backend/internal/storage"
)

// FBQENC container detection. Encrypted uploads are stored under their
// original filename (no `.enc` suffix); the container magic at offset 0 is
// the authoritative marker. See ENCRYPTION_FORMAT.md.
const (
	fbqencMagic       = "FBQENC"
	fbqencVersion     = 1
	encryptedSniffLen = 8 // magic[6] + version[1]
)

// IsEncryptedHeader reports whether head starts with an FBQENC container
// magic and a supported format version.
func IsEncryptedHeader(head []byte) bool {
	return len(head) >= encryptedSniffLen &&
		string(head[:len(fbqencMagic)]) == fbqencMagic &&
		head[len(fbqencMagic)] == fbqencVersion
}

// SniffEncryptedFile reports whether the file at realPath begins with an
// FBQENC container header. Only the first bytes are read — a range request
// on remote backends.
func SniffEncryptedFile(realPath string) bool {
	f, err := storage.Open(realPath)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [encryptedSniffLen]byte
	if _, err := f.ReadAt(head[:], 0); err != nil {
		return false
	}
	return IsEncryptedHeader(head[:])
}
