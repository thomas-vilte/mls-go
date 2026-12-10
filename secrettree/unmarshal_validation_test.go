package secrettree

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// encodeCompactTree encodes a tree in the format of Tree.Marshal: VL(encryption_secret) || leaf_count || generation.
func encodeCompactTree(secret []byte, leafCount uint32, trailing ...byte) []byte {
	w := tls.NewWriter()
	w.WriteVLBytes(secret)
	w.WriteUint32(leafCount)
	w.WriteUint64(0)
	return append(w.Bytes(), trailing...)
}

// TestUnmarshalRefusesWhatUnmarshalFullRefuses checks that Unmarshal applies the checks of UnmarshalFull:
// no trailing bytes, leaf_count > 0, and an encryption_secret of Nh bytes that is not all zeros.
func TestUnmarshalRefusesWhatUnmarshalFullRefuses(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	good := bytes.Repeat([]byte{7}, cs.HashLength())
	if _, err := Unmarshal(encodeCompactTree(good, 2), cs); err != nil {
		t.Fatalf("Unmarshal(valid): %v", err)
	}
	cases := []struct {
		name string
		data []byte
	}{
		{"trailing bytes", encodeCompactTree(good, 2, 0xAA, 0xBB)},
		{"leaf_count 0", encodeCompactTree(good, 0)},
		{"short secret", encodeCompactTree(good[:16], 2)},
		{"all-zero secret", encodeCompactTree(make([]byte, cs.HashLength()), 2)},
	}
	for _, c := range cases {
		if _, err := Unmarshal(c.data, cs); err == nil {
			t.Errorf("%s: Unmarshal accepted the input", c.name)
		}
	}
}
