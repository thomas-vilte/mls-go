package keypackages

import "testing"

// TestGREASEValuesAreExactlyTheReservedValues checks that isGREASEValue accepts the 15 values that
// RFC 9420 §13.5 reserves (0x0A0A, 0x1A1A, ..., 0xEAEA) and no other, and that greaseValues lists
// those 15. The table also held 0xFAFA, so one KeyPackage in 16 advertised as GREASE a value that is
// not reserved.
func TestGREASEValuesAreExactlyTheReservedValues(t *testing.T) {
	reserved := map[uint16]bool{}
	for n := uint16(0); n <= 0xE; n++ {
		reserved[n<<12|0x0A00|n<<4|0x0A] = true
	}
	for v := 0; v <= 0xFFFF; v++ {
		if got, want := isGREASEValue(uint16(v)), reserved[uint16(v)]; got != want {
			t.Fatalf("isGREASEValue(0x%04X) = %v, want %v", v, got, want)
		}
	}
	listed := map[uint16]bool{}
	for _, v := range greaseValues {
		if !reserved[v] {
			t.Errorf("greaseValues lists 0x%04X, which RFC 9420 §13.5 does not reserve", v)
		}
		listed[v] = true
	}
	if len(listed) != len(reserved) {
		t.Errorf("greaseValues lists %d distinct values, want %d", len(listed), len(reserved))
	}
}

// TestDefaultCapabilitiesAdvertiseAReservedGREASEValue checks that the GREASE value that
// DefaultCapabilities adds to the extensions and proposals is always a reserved one (RFC 9420 §13.5).
func TestDefaultCapabilitiesAdvertiseAReservedGREASEValue(t *testing.T) {
	seen := map[uint16]bool{}
	for range 2000 {
		caps := DefaultCapabilities()
		if len(caps.Extensions) != 1 || len(caps.Proposals) != 1 {
			t.Fatalf("DefaultCapabilities: extensions %v, proposals %v, want one GREASE value each", caps.Extensions, caps.Proposals)
		}
		v := caps.Extensions[0]
		if !isGREASEValue(v) || caps.Proposals[0] != v {
			t.Fatalf("DefaultCapabilities advertised extension 0x%04X and proposal 0x%04X, want the same reserved GREASE value", v, caps.Proposals[0])
		}
		seen[v] = true
	}
	if len(seen) != len(greaseValues) {
		t.Errorf("2000 calls advertised %d distinct GREASE values, want all %d", len(seen), len(greaseValues))
	}
}
