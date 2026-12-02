package cryptorandom

import (
	"crypto/rand"
	"fmt"
)

// RandomBytes returns n cryptographically secure random bytes.
func RandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, fmt.Errorf("invalid random byte length: %d", n)
	}

	data := make([]byte, n)
	_, _ = rand.Read(data) // crypto/rand.Read is guaranteed to succeed

	return data, nil
}
