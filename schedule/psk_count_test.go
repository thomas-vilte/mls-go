package schedule

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// TestComputePskInputRejectsMoreThanUint16PSKs checks that ComputePskInput rejects a list that PSKLabel.count
// and index, which are uint16, cannot encode (RFC 9420 §8.4). count and index wrapped around, so two labels
// could be equal.
func TestComputePskInputRejectsMoreThanUint16PSKs(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	psks := make([]Psk, math.MaxUint16+1)
	for i := range psks {
		id := make([]byte, 4)
		binary.BigEndian.PutUint32(id, uint32(i))
		psks[i] = Psk{PskType: PskTypeExternal, PskID: id, PskNonce: make([]byte, 32), Psk: bytes.Repeat([]byte{1}, 32)}
	}
	if _, err := ComputePskInput(psks, cs); err == nil {
		t.Fatalf("ComputePskInput accepted %d PSKs", len(psks))
	}
	if _, err := ComputePskInput(psks[:2], cs); err != nil {
		t.Fatalf("ComputePskInput(2 PSKs): %v", err)
	}
}
