package ciphersuite

import (
	"encoding/hex"
	"testing"
)

// TestDeriveKeyPairStable pins the public-key bytes that DeriveKeyPair
// produces for a fixed IKM under each supported cipher suite. Phase 2
// changes DeriveKeyPair's return type; this test fails if the bytes
// change with it.
func TestDeriveKeyPairStable(t *testing.T) {
	ikm := make([]byte, 32)
	for i := range ikm {
		ikm[i] = byte(i)
	}

	cases := []struct {
		cs   CipherSuite
		want string
	}{
		{MLS128DHKEMX25519, "b1f1b840de7a3241b02748cf9b05b74dc8c5e8451298738817bd76aa8ebe8c2b"},
		{MLS128DHKEMP256, "04cfb264d85c7eb276cf60773c461d722e25b64bf345d077c1a8b10c05b8decb45b7ad849cce5e9660102f3f368afd22fe797caf6c3a9cbcbe7657b27bbcddfdb1"},
		{MLS256DHKEMP521AES256GCM, "04006b6d04046ce96d40fa568567db66a9ba844e138fdc10e922e9c56cd2a8ce94f12f3aac49078cd2ac6913b4fbdd39b270cfd0c25c481524a23a5b85e00e9d8e393d00583cc2911daa2c6b5a08401142ddfc2d777246cd3498cf2153b6bf88befec963ecc28cccee8ca53f0a331683485f4b5d10dc009b1cb9d1f919d111e59d2fe67f78"},
	}

	for _, tc := range cases {
		t.Run(tc.cs.String(), func(t *testing.T) {
			priv, err := DeriveKeyPair(tc.cs, ikm)
			if err != nil {
				t.Fatalf("DeriveKeyPair: %v", err)
			}
			got := hex.EncodeToString(priv.PublicKey().Bytes())
			if got != tc.want {
				t.Errorf("DeriveKeyPair drifted:\n  got  %s\n  want %s", got, tc.want)
			}
		})
	}
}
