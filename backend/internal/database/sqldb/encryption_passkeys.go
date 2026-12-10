package sqldb

import (
	"database/sql"
	"fmt"
)

// GetUserEncryptionPasskeys returns the stored FBQENC passkey-unlock blob map
// for a user, or "" when none is set. The blob is opaque client-side
// ciphertext (PRF-wrapped master secrets); no secret material is readable
// server-side.
func (s *SQLStore) GetUserEncryptionPasskeys(userID uint64) (string, error) {
	if userID == 0 {
		return "", fmt.Errorf("user not found")
	}
	var blob sql.NullString
	err := s.db.QueryRow(
		`SELECT encryption_passkeys FROM users WHERE user_id = ?`,
		userIDDBString(userID),
	).Scan(&blob)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("user not found")
	}
	if err != nil {
		return "", fmt.Errorf("get encryption passkeys: %w", err)
	}
	if !blob.Valid {
		return "", nil
	}
	return blob.String, nil
}

// SetUserEncryptionPasskeys stores the passkey blob map atomically in a
// single column update — it cannot race with concurrent user_data rewrites.
func (s *SQLStore) SetUserEncryptionPasskeys(userID uint64, blob string) error {
	if userID == 0 {
		return fmt.Errorf("user not found")
	}
	res, err := s.db.Exec(
		`UPDATE users SET encryption_passkeys = ? WHERE user_id = ?`,
		blob, userIDDBString(userID),
	)
	if err != nil {
		return fmt.Errorf("set encryption passkeys: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set encryption passkeys rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// ClearUserEncryptionPasskeys removes the passkey blob map.
func (s *SQLStore) ClearUserEncryptionPasskeys(userID uint64) error {
	if userID == 0 {
		return fmt.Errorf("user not found")
	}
	res, err := s.db.Exec(
		`UPDATE users SET encryption_passkeys = NULL WHERE user_id = ?`,
		userIDDBString(userID),
	)
	if err != nil {
		return fmt.Errorf("clear encryption passkeys: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("clear encryption passkeys rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}
