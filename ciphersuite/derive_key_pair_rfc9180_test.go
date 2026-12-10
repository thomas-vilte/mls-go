package ciphersuite

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// TestDeriveKeyPairFunctionsMatchRFC9180 checks that DeriveKeyPairX25519 and DeriveKeyPairP256 implement
// DeriveKeyPair of RFC 9180 §7.1.3: the public key is the pkRm of the vector for the ikmR of RFC 9180
// Appendix A.1 (DHKEM(X25519, HKDF-SHA256)) and A.3 (DHKEM(P-256, HKDF-SHA256)), and the pair is the one
// that DeriveKeyPair returns for the cipher suite.
func TestDeriveKeyPairFunctionsMatchRFC9180(t *testing.T) {
	cases := []struct {
		name   string
		cs     CipherSuite
		derive func([]byte) ([]byte, []byte, error)
		ikm    string
		pk     string
	}{
		{"X25519", MLS128DHKEMX25519, DeriveKeyPairX25519,
			"6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037",
			"3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d"},
		{"P256", MLS128DHKEMP256, DeriveKeyPairP256,
			"668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550",
			"04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0"},
	}
	for _, c := range cases {
		ikm, _ := hex.DecodeString(c.ikm)
		want, _ := hex.DecodeString(c.pk)
		pub, priv, err := c.derive(ikm)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !bytes.Equal(pub, want) {
			t.Errorf("%s: pk = %x, want pkRm %x", c.name, pub, want)
		}
		ref, err := DeriveKeyPair(c.cs, ikm)
		if err != nil {
			t.Fatalf("%s: DeriveKeyPair: %v", c.name, err)
		}
		if !bytes.Equal(priv, ref.Bytes()) {
			t.Errorf("%s: private key differs from DeriveKeyPair(%v)", c.name, c.cs)
		}
	}
}
