package ciphersuite

import (
	"fmt"
	"testing"
)

// recoverPanic runs f and returns the value of a panic, or "" when f returns normally.
func recoverPanic(f func() error) (p string, err error) {
	defer func() {
		if r := recover(); r != nil {
			p = fmt.Sprint(r)
		}
	}()
	return "", f()
}

// TestInvalidInputsReturnErrors checks that the exported HKDF.Expand and ChaCha20-Poly1305 helpers return
// an error for a negative length or a nonce of the wrong size instead of panicking, and that a valid nonce
// still round-trips.
func TestInvalidInputsReturnErrors(t *testing.T) {
	key := make([]byte, 32)
	cases := []struct {
		name string
		f    func() error
	}{
		{"HKDF.Expand(-1)", func() error { _, err := NewHKDF().Expand(make([]byte, 32), nil, -1); return err }},
		{"ChaCha20Poly1305Encrypt(5-byte nonce)", func() error {
			_, err := ChaCha20Poly1305Encrypt(key, make([]byte, 5), []byte("x"), nil)
			return err
		}},
		{"ChaCha20Poly1305Decrypt(5-byte nonce)", func() error {
			_, err := ChaCha20Poly1305Decrypt(key, make([]byte, 5), make([]byte, 20), nil)
			return err
		}},
	}
	for _, c := range cases {
		p, err := recoverPanic(c.f)
		if p != "" {
			t.Errorf("%s panicked: %s", c.name, p)
			continue
		}
		if err == nil {
			t.Errorf("%s: no error", c.name)
		}
	}

	// A valid nonce still round-trips.
	nonce := make([]byte, 12)
	ct, err := ChaCha20Poly1305Encrypt(key, nonce, []byte("x"), nil)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if pt, err := ChaCha20Poly1305Decrypt(key, nonce, ct, nil); err != nil || string(pt) != "x" {
		t.Fatalf("Decrypt = %q, %v", pt, err)
	}
}
