package credentials_test

import (
	"testing"

	"github.com/thomas-vilte/mls-go/credentials"
)

// TestGREASECredentialTypesAreExactlyTheReservedValues checks that IsGREASE accepts the 15 values that
// RFC 9420 §13.5 reserves (0x0A0A, 0x1A1A, ..., 0xEAEA) and no other credential type, such as 0x0A1A or 0xFAFA.
func TestGREASECredentialTypesAreExactlyTheReservedValues(t *testing.T) {
	reserved := map[uint16]bool{}
	for n := uint16(0); n <= 0xE; n++ {
		reserved[n<<12|0x0A00|n<<4|0x0A] = true
	}
	if len(reserved) != 15 {
		t.Fatalf("test setup: %d reserved values, want 15", len(reserved))
	}
	for v := 0; v <= 0xFFFF; v++ {
		cred := &credentials.Credential{CredentialType: credentials.CredentialType(v)}
		if got, want := cred.IsGREASE(), reserved[uint16(v)]; got != want {
			t.Fatalf("IsGREASE(0x%04X) = %v, want %v", v, got, want)
		}
	}
}
