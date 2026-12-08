package sqldb

import (
	"database/sql"
	"fmt"
)

// GetUserEncryptionRecovery returns the stored FBQENC recovery blob for a
// user, or "" when none is set. The blob is opaque client-side ciphertext —
// the server never interprets it.
func (s *SQLStore) GetUserEncryptionRecovery(userID uint64) (string, error) {
	if userID == 0 {
		return "", fmt.Errorf("user not found")
	}
	var blob sql.NullString
	err := s.db.QueryRow(
		`SELECT encryption_recovery FROM users WHERE user_id = ?`,
		userIDDBString(userID),
	).Scan(&blob)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("user not found")
	}
	if err != nil {
		return "", fmt.Errorf("get encryption recovery: %w", err)
	}
	if !blob.Valid {
		return "", nil
	}
	return blob.String, nil
}

// SetUserEncryptionRecovery stores the recovery blob atomically in a single
// column update — it cannot race with concurrent user_data rewrites.
func (s *SQLStore) SetUserEncryptionRecovery(userID uint64, blob string) error {
	if userID == 0 {
		return fmt.Errorf("user not found")
	}
	res, err := s.db.Exec(
		`UPDATE users SET encryption_recovery = ? WHERE user_id = ?`,
		blob, userIDDBString(userID),
	)
	if err != nil {
		return fmt.Errorf("set encryption recovery: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set encryption recovery rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// ClearUserEncryptionRecovery removes the recovery blob.
func (s *SQLStore) ClearUserEncryptionRecovery(userID uint64) error {
	if userID == 0 {
		return fmt.Errorf("user not found")
	}
	res, err := s.db.Exec(
		`UPDATE users SET encryption_recovery = NULL WHERE user_id = ?`,
		userIDDBString(userID),
	)
	if err != nil {
		return fmt.Errorf("clear encryption recovery: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("clear encryption recovery rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}
