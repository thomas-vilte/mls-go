package ciphersuite

import (
	"errors"
	"testing"
)

// TestCipherSuite_KEM verifies that KEM() returns the hpke.KEM whose id
// matches HPKEConfig().KEM for every supported suite. If hpke.NewKEM ever
// changes its accepted ids, this fails before any caller does.
func TestCipherSuite_KEM(t *testing.T) {
	suites := []CipherSuite{
		MLS128DHKEMX25519,
		MLS128DHKEMP256,
		MLS128DHKEMX25519ChaCha20,
		MLS256DHKEMP521AES256GCM,
	}
	for _, cs := range suites {
		t.Run(cs.String(), func(t *testing.T) {
			kem, err := cs.KEM()
			if err != nil {
				t.Fatalf("KEM(): %v", err)
			}
			if kem == nil {
				t.Fatal("KEM() returned nil")
			}
			if got, want := kem.ID(), uint16(cs.HPKEConfig().KEM); got != want {
				t.Errorf("KEM().ID() = 0x%04x, want 0x%04x", got, want)
			}
		})
	}
}

func TestKEM_UnsupportedSuite(t *testing.T) {
	_, err := CipherSuite(0x0004).KEM()
	if err == nil {
		t.Fatal("expected error for unsupported suite")
	}
	if !errors.Is(err, ErrUnsupportedSuite) {
		t.Errorf("err = %v, want ErrUnsupportedSuite", err)
	}
}

func TestEncryptWithLabel_UnsupportedSuite(t *testing.T) {
	pubBytes := make([]byte, 65)
	pubBytes[0] = 0x04
	_, err := EncryptWithLabel(pubBytes, "lbl", nil, []byte("pt"), CipherSuite(0x0004))
	if err == nil {
		t.Fatal("expected error for unsupported suite")
	}
	if !errors.Is(err, ErrUnsupportedSuite) {
		t.Errorf("err = %v, want ErrUnsupportedSuite", err)
	}
}

func TestDecryptWithLabel_UnsupportedSuite(t *testing.T) {
	ct := &HPKECiphertext{KEMOutput: make([]byte, 65), Ciphertext: []byte("ct")}
	_, err := DecryptWithLabel(make([]byte, 32), "lbl", nil, ct, CipherSuite(0x0004))
	if err == nil {
		t.Fatal("expected error for unsupported suite")
	}
	if !errors.Is(err, ErrUnsupportedSuite) {
		t.Errorf("err = %v, want ErrUnsupportedSuite", err)
	}
}

func TestEncryptWithLabel_MalformedPublicKey(t *testing.T) {
	_, err := EncryptWithLabel([]byte{0x00}, "lbl", nil, []byte("pt"), MLS128DHKEMP256)
	if err == nil {
		t.Fatal("expected error for malformed public key")
	}
}

func TestDecryptWithLabel_MalformedPrivateKey(t *testing.T) {
	ct := &HPKECiphertext{KEMOutput: make([]byte, 65), Ciphertext: []byte("ct")}
	_, err := DecryptWithLabel([]byte{0x00}, "lbl", nil, ct, MLS128DHKEMP256)
	if err == nil {
		t.Fatal("expected error for malformed private key")
	}
}
