package sqldb

import (
	"database/sql"
	"fmt"
)

// GetUserEncryptionEnvelope returns the stored FBQENC master-key envelope for
// a user, or "" when none is set. The envelope is opaque client-side
// ciphertext (KDF params + wrapped master secret); the passphrase never
// leaves the client.
func (s *SQLStore) GetUserEncryptionEnvelope(userID uint64) (string, error) {
	if userID == 0 {
		return "", fmt.Errorf("user not found")
	}
	var blob sql.NullString
	err := s.db.QueryRow(
		`SELECT encryption_envelope FROM users WHERE user_id = ?`,
		userIDDBString(userID),
	).Scan(&blob)
	if err == sql.ErrNoRows {
		return "", fmt.Errorf("user not found")
	}
	if err != nil {
		return "", fmt.Errorf("get encryption envelope: %w", err)
	}
	if !blob.Valid {
		return "", nil
	}
	return blob.String, nil
}

// SetUserEncryptionEnvelope stores the envelope atomically in a single
// column update — it cannot race with concurrent user_data rewrites.
func (s *SQLStore) SetUserEncryptionEnvelope(userID uint64, blob string) error {
	if userID == 0 {
		return fmt.Errorf("user not found")
	}
	res, err := s.db.Exec(
		`UPDATE users SET encryption_envelope = ? WHERE user_id = ?`,
		blob, userIDDBString(userID),
	)
	if err != nil {
		return fmt.Errorf("set encryption envelope: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set encryption envelope rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}

// ClearUserEncryptionEnvelope removes the envelope.
func (s *SQLStore) ClearUserEncryptionEnvelope(userID uint64) error {
	if userID == 0 {
		return fmt.Errorf("user not found")
	}
	res, err := s.db.Exec(
		`UPDATE users SET encryption_envelope = NULL WHERE user_id = ?`,
		userIDDBString(userID),
	)
	if err != nil {
		return fmt.Errorf("clear encryption envelope: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("clear encryption envelope rows: %w", err)
	}
	if affected == 0 {
		return fmt.Errorf("user not found")
	}
	return nil
}
