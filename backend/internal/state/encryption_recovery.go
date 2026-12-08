package state

import "fmt"

// GetUserEncryptionRecovery returns the user's stored FBQENC recovery blob
// (opaque ciphertext JSON), or "" when unset.
func GetUserEncryptionRecovery(userID uint64) (string, error) {
	if sqlDb == nil {
		return "", fmt.Errorf("sql store not initialized")
	}
	return sqlDb.GetUserEncryptionRecovery(userID)
}

// SetUserEncryptionRecovery stores the recovery blob for the user.
func SetUserEncryptionRecovery(userID uint64, blob string) error {
	if sqlDb == nil {
		return fmt.Errorf("sql store not initialized")
	}
	return sqlDb.SetUserEncryptionRecovery(userID, blob)
}

// ClearUserEncryptionRecovery removes the user's recovery blob.
func ClearUserEncryptionRecovery(userID uint64) error {
	if sqlDb == nil {
		return fmt.Errorf("sql store not initialized")
	}
	return sqlDb.ClearUserEncryptionRecovery(userID)
}
