package ed25519

import (
	"crypto/ed25519"
	"errors"
	"fmt"
)

const (
	PrivateKeySize = ed25519.PrivateKeySize
	PublicKeySize  = ed25519.PublicKeySize
	SignatureSize  = ed25519.SignatureSize
)

type (
	PublicKey  = ed25519.PublicKey
	PrivateKey = ed25519.PrivateKey
)

// Generate creates a new Ed25519 public and private key pair.
func Generate() (PublicKey, PrivateKey) {
	publicKey, privateKey, _ := ed25519.GenerateKey(nil) // nil Reader uses crypto/rand.Reader, which is guaranteed to succeed

	return publicKey, privateKey
}

// Sign signs message using privateKey and returns the Ed25519 signature.
func Sign(privateKey PrivateKey, message []byte) ([]byte, error) {
	if len(privateKey) != PrivateKeySize {
		return nil, fmt.Errorf("invalid private key size: got %d, want %d", len(privateKey), PrivateKeySize)
	}

	return ed25519.Sign(privateKey, message), nil
}

// Verify reports whether signature is a valid Ed25519 signature of message by publicKey.
func Verify(publicKey PublicKey, message []byte, signature []byte) bool {
	if len(publicKey) != PublicKeySize || len(signature) != SignatureSize {
		return false
	}

	return ed25519.Verify(publicKey, message, signature)
}

// PublicKeyFromBytes parses an Ed25519 public key from its 32-byte encoding.
func PublicKeyFromBytes(bytes []byte) (PublicKey, error) {
	if len(bytes) != PublicKeySize {
		return nil, errors.New("invalid public key size")
	}
	return PublicKey(bytes), nil
}

// PrivateKeyFromBytes parses an Ed25519 private key from its 64-byte encoding.
func PrivateKeyFromBytes(bytes []byte) (PrivateKey, error) {
	if len(bytes) != PrivateKeySize {
		return nil, errors.New("invalid private key size")
	}
	return PrivateKey(bytes), nil
}
