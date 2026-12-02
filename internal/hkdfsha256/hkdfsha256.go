package hkdfsha256

import (
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
)

// DeriveKey derives a key of keyLength bytes from non-empty secret, salt, and info using HKDF-SHA256.
func DeriveKey(secret, salt []byte, info string, keyLength int) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("secret must not be empty")
	}
	if len(salt) == 0 {
		return nil, errors.New("salt must not be empty")
	}
	if info == "" {
		return nil, errors.New("info must not be empty")
	}
	if keyLength <= 0 {
		return nil, fmt.Errorf("invalid key length: %d", keyLength)
	}

	return hkdf.Key(sha256.New, secret, salt, info, keyLength)
}

// Extract derives a pseudorandom key from non-empty secret and salt using HKDF-Extract with SHA-256.
func Extract(secret, salt []byte) ([]byte, error) {
	if len(secret) == 0 {
		return nil, errors.New("secret must not be empty")
	}
	if len(salt) == 0 {
		return nil, errors.New("salt must not be empty")
	}

	return hkdf.Extract(sha256.New, secret, salt)
}

// Expand derives a key of keyLength bytes from a pseudorandom key and non-empty info using HKDF-Expand with SHA-256.
func Expand(pseudorandomKey []byte, info string, keyLength int) ([]byte, error) {
	if len(pseudorandomKey) < sha256.Size {
		return nil, fmt.Errorf("pseudorandom key too short: got %d, want at least %d", len(pseudorandomKey), sha256.Size)
	}
	if info == "" {
		return nil, errors.New("info must not be empty")
	}
	if keyLength <= 0 {
		return nil, fmt.Errorf("invalid key length: %d", keyLength)
	}

	return hkdf.Expand(sha256.New, pseudorandomKey, info, keyLength)
}
