package state

import "fmt"

// GetUserEncryptionPasskeys returns the user's stored FBQENC passkey-unlock
// blob map (opaque ciphertext JSON), or "" when unset.
func GetUserEncryptionPasskeys(userID uint64) (string, error) {
	if sqlDb == nil {
		return "", fmt.Errorf("sql store not initialized")
	}
	return sqlDb.GetUserEncryptionPasskeys(userID)
}

// SetUserEncryptionPasskeys stores the passkey blob map for the user.
func SetUserEncryptionPasskeys(userID uint64, blob string) error {
	if sqlDb == nil {
		return fmt.Errorf("sql store not initialized")
	}
	return sqlDb.SetUserEncryptionPasskeys(userID, blob)
}

// ClearUserEncryptionPasskeys removes the user's passkey blob map.
func ClearUserEncryptionPasskeys(userID uint64) error {
	if sqlDb == nil {
		return fmt.Errorf("sql store not initialized")
	}
	return sqlDb.ClearUserEncryptionPasskeys(userID)
}
