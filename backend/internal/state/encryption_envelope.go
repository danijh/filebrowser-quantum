package state

import "fmt"

// GetUserEncryptionEnvelope returns the user's stored FBQENC master-key
// envelope (opaque ciphertext JSON), or "" when unset.
func GetUserEncryptionEnvelope(userID uint64) (string, error) {
	if sqlDb == nil {
		return "", fmt.Errorf("sql store not initialized")
	}
	return sqlDb.GetUserEncryptionEnvelope(userID)
}

// SetUserEncryptionEnvelope stores the master-key envelope for the user.
func SetUserEncryptionEnvelope(userID uint64, blob string) error {
	if sqlDb == nil {
		return fmt.Errorf("sql store not initialized")
	}
	return sqlDb.SetUserEncryptionEnvelope(userID, blob)
}

// ClearUserEncryptionEnvelope removes the user's master-key envelope.
func ClearUserEncryptionEnvelope(userID uint64) error {
	if sqlDb == nil {
		return fmt.Errorf("sql store not initialized")
	}
	return sqlDb.ClearUserEncryptionEnvelope(userID)
}
