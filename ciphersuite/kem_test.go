package ciphersuite

import "testing"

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
