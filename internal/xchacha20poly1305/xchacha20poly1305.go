package xchacha20poly1305

import (
	"errors"

	"github.com/JRI98/incognitomessaging/internal/cryptorandom"
	"golang.org/x/crypto/chacha20poly1305"
)

// Encrypt encrypts data with key and authenticates non-empty additionalData using XChaCha20-Poly1305.
func Encrypt(data, key, additionalData []byte) ([]byte, error) {
	if len(additionalData) == 0 {
		return nil, errors.New("additionalData must not be nil or empty")
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	nonce, err := cryptorandom.RandomBytes(aead.NonceSize())
	if err != nil {
		return nil, err
	}

	return aead.Seal(nonce, nonce, data, additionalData), nil
}

// Decrypt decrypts data encrypted by Encrypt and verifies non-empty additionalData.
func Decrypt(data, key, additionalData []byte) ([]byte, error) {
	if len(additionalData) == 0 {
		return nil, errors.New("additionalData must not be nil or empty")
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	nonceSize := aead.NonceSize()
	if len(data) < nonceSize+aead.Overhead() {
		return nil, errors.New("ciphertext too short")
	}

	return aead.Open(nil, data[:nonceSize], data[nonceSize:], additionalData)
}
