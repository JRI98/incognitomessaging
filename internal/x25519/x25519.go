package x25519

import (
	"crypto/ecdh"
	"errors"
)

const (
	PublicKeySize  = 32
	PrivateKeySize = 32
)

type (
	PublicKey  = ecdh.PublicKey
	PrivateKey = ecdh.PrivateKey
)

// Generate creates a new X25519 public and private key pair.
func Generate() (*PublicKey, *PrivateKey) {
	privateKey, _ := ecdh.X25519().GenerateKey(nil) // nil Reader uses crypto/rand.Reader, which is guaranteed to succeed

	return privateKey.PublicKey(), privateKey
}

// ECDH computes the X25519 shared secret between privateKey and publicKey.
func ECDH(privateKey *PrivateKey, publicKey *PublicKey) ([]byte, error) {
	if privateKey == nil {
		return nil, errors.New("private key must not be nil")
	}
	if publicKey == nil {
		return nil, errors.New("public key must not be nil")
	}

	return privateKey.ECDH(publicKey)
}

// PublicKeyFromBytes parses an X25519 public key from its 32-byte encoding.
func PublicKeyFromBytes(bytes []byte) (*PublicKey, error) {
	return ecdh.X25519().NewPublicKey(bytes)
}

// PrivateKeyFromBytes parses an X25519 private key from its 32-byte encoding.
func PrivateKeyFromBytes(bytes []byte) (*PrivateKey, error) {
	return ecdh.X25519().NewPrivateKey(bytes)
}
