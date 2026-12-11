package ciphersuite

import (
	"bytes"
	"errors"
	"testing"
)

func newErasableSecret() *Secret {
	return NewSecretForCS(MLS128DHKEMX25519, bytes.Repeat([]byte{0x42}, 32))
}

// TestEraseZeroesTheSecretAndRefusesEveryDerivation checks that an erased secret keeps its length, holds only
// zeros and returns ErrSecretErased from every operation that would derive a value from it.
func TestEraseZeroesTheSecretAndRefusesEveryDerivation(t *testing.T) {
	s := newErasableSecret()
	s.Erase()
	if len(s.Value) != 32 || !bytes.Equal(s.Value, make([]byte, 32)) {
		t.Fatalf("erased secret holds %x, want 32 zero bytes", s.Value)
	}

	ops := map[string]func() error{
		"HKDFExpand": func() error { _, err := s.HKDFExpand([]byte("info"), 32); return err },
		"DeriveSecret": func() error {
			_, err := s.DeriveSecret(MLS128DHKEMX25519, "label")
			return err
		},
		"KdfExpandLabel": func() error { _, err := s.KdfExpandLabel("label", nil, 32); return err },
		"HKDFExtract as salt": func() error {
			_, err := s.HKDFExtract(newErasableSecret())
			return err
		},
		"HKDFExtract as input": func() error {
			_, err := newErasableSecret().HKDFExtract(s)
			return err
		},
		"Hmac": func() error { _, err := s.Hmac([]byte("message")); return err },
	}
	for name, op := range ops {
		if err := op(); !errors.Is(err, ErrSecretErased) {
			t.Errorf("%s on an erased secret: err = %v, want ErrSecretErased", name, err)
		}
	}
}

// TestEraseLeavesOtherSecretsUsable checks that a secret that was not erased keeps deriving values.
func TestEraseLeavesOtherSecretsUsable(t *testing.T) {
	erased := newErasableSecret()
	erased.Erase()
	live := newErasableSecret()
	if _, err := live.HKDFExpand([]byte("info"), 32); err != nil {
		t.Errorf("HKDFExpand: %v", err)
	}
	if _, err := live.Hmac([]byte("message")); err != nil {
		t.Errorf("Hmac: %v", err)
	}
	if _, err := live.HKDFExtract(newErasableSecret()); err != nil {
		t.Errorf("HKDFExtract: %v", err)
	}
}

// TestEraseOfNilSecretIsANoOp checks that erasing a nil secret does not panic.
func TestEraseOfNilSecretIsANoOp(_ *testing.T) {
	var s *Secret
	s.Erase()
}

// TestCloneOfAnErasedSecretIsErased checks that a copy of an erased secret does not turn the zeros back into a
// usable key.
func TestCloneOfAnErasedSecretIsErased(t *testing.T) {
	for _, tc := range []struct {
		name   string
		secret *Secret
	}{
		{name: "with bytes", secret: newErasableSecret()},
		{name: "zero value", secret: &Secret{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.secret.Erase()
			if _, err := tc.secret.Clone().HKDFExpand([]byte("info"), 32); !errors.Is(err, ErrSecretErased) {
				t.Fatalf("HKDFExpand on a clone of an erased secret: err = %v, want ErrSecretErased", err)
			}
		})
	}
}
