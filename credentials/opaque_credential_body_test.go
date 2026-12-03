package credentials_test

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// TestUnknownCredentialBodyRoundTrips checks that the body of a GREASE or unknown credential is kept by both
// parsers and written back by Marshal. A leaf node that carries such a credential has to keep the bytes its
// signature and the tree hash cover (RFC 9420 §5.3, §7.8).
func TestUnknownCredentialBodyRoundTrips(t *testing.T) {
	body := []byte("opaque credential body")
	for _, ct := range []uint16{0x0A0A, 0xEAEA, 0x0B0B, 0x1234} {
		w := tls.NewWriter()
		w.WriteUint16(ct)
		w.WriteVLBytes(body)
		wire := w.Bytes()

		cred, err := credentials.UnmarshalCredential(wire)
		if err != nil {
			t.Fatalf("UnmarshalCredential(0x%04X): %v", ct, err)
		}
		if !bytes.Equal(cred.OpaqueData, body) {
			t.Fatalf("0x%04X: OpaqueData = %q, want %q", ct, cred.OpaqueData, body)
		}
		if got := cred.Marshal(); !bytes.Equal(got, wire) {
			t.Fatalf("0x%04X: Marshal(UnmarshalCredential(x)) = %x, want %x", ct, got, wire)
		}

		fromReader, err := credentials.UnmarshalCredentialFromReader(tls.NewReader(wire))
		if err != nil {
			t.Fatalf("UnmarshalCredentialFromReader(0x%04X): %v", ct, err)
		}
		if got := fromReader.Marshal(); !bytes.Equal(got, wire) {
			t.Fatalf("0x%04X: Marshal(UnmarshalCredentialFromReader(x)) = %x, want %x", ct, got, wire)
		}

		empty := &credentials.Credential{CredentialType: credentials.CredentialType(ct)}
		if bytes.Equal(cred.Hash(), empty.Hash()) {
			t.Fatalf("0x%04X: the credential hash ignores the body", ct)
		}
	}
}
