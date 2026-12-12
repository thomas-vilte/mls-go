package ciphersuite

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"testing"
)

// TestHPKECompatibilityWithOneShot verifies that the stateful
// NewSender/NewRecipient path in encryptWithLabelNative and
// decryptWithLabelNative produces and consumes the same wire format as
// the one-shot hpke.Seal and hpke.Open. The native path must keep the
// same wire format as the one-shot API; only how the library splits the
// output differs.
func TestHPKECompatibilityWithOneShot(t *testing.T) {
	suites := []CipherSuite{
		MLS128DHKEMX25519,
		MLS128DHKEMP256,
		MLS128DHKEMX25519ChaCha20,
		MLS256DHKEMP521AES256GCM,
	}
	label := "compat"
	context := []byte("test context")
	plaintext := []byte("hello hpke")

	for _, cs := range suites {
		t.Run(cs.String(), func(t *testing.T) {
			curve := cs.Curve()
			if curve == nil {
				t.Fatalf("Curve() nil for supported suite %v", cs)
			}
			priv, err := curve.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatalf("generate key: %v", err)
			}
			pubBytes := priv.PublicKey().Bytes()

			kdf := hpkeKDF(cs)
			aead, err := hpkeAEAD(cs)
			if err != nil {
				t.Fatalf("hpkeAEAD: %v", err)
			}

			encCtx := NewEncryptContext(label, context)
			info := encCtx.Marshal()

			// Old seal, new open.
			t.Run("one_shot_seal_new_open", func(t *testing.T) {
				hpkePub, err := hpke.NewDHKEMPublicKey(priv.PublicKey())
				if err != nil {
					t.Fatalf("hpke.NewDHKEMPublicKey: %v", err)
				}
				encapAndCt, err := hpke.Seal(hpkePub, kdf, aead, info, plaintext)
				if err != nil {
					t.Fatalf("hpke.Seal: %v", err)
				}
				n := len(pubBytes)
				if len(encapAndCt) < n {
					t.Fatalf("hpke.Seal output too short: %d", len(encapAndCt))
				}
				ct := &HPKECiphertext{
					KEMOutput:  encapAndCt[:n],
					Ciphertext: encapAndCt[n:],
				}
				got, err := DecryptWithLabel(priv.Bytes(), label, context, ct, cs)
				if err != nil {
					t.Fatalf("DecryptWithLabel: %v", err)
				}
				if !bytes.Equal(got, plaintext) {
					t.Errorf("plaintext mismatch")
				}
			})

			// New seal, old open.
			t.Run("new_seal_one_shot_open", func(t *testing.T) {
				ct, err := EncryptWithLabel(pubBytes, label, context, plaintext, cs)
				if err != nil {
					t.Fatalf("EncryptWithLabel: %v", err)
				}
				concatenated := append(append([]byte{}, ct.KEMOutput...), ct.Ciphertext...)
				sk, err := hpke.NewDHKEMPrivateKey(priv)
				if err != nil {
					t.Fatalf("hpke.NewDHKEMPrivateKey: %v", err)
				}
				got, err := hpke.Open(sk, kdf, aead, info, concatenated)
				if err != nil {
					t.Fatalf("hpke.Open: %v", err)
				}
				if !bytes.Equal(got, plaintext) {
					t.Errorf("plaintext mismatch")
				}
			})
		})
	}
}
