package schedule

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// TestEpochSecretsZeroMarksEverySecretAsErased checks that Zero erases all nine epoch secrets, so that a holder
// of any of the pointers gets ErrSecretErased instead of values derived from zeros.
func TestEpochSecretsZeroMarksEverySecretAsErased(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMX25519
	secret := func(b byte) *ciphersuite.Secret {
		return ciphersuite.NewSecretForCS(cs, bytes.Repeat([]byte{b}, cs.HashLength()))
	}
	es := &EpochSecrets{
		SenderDataSecret: secret(1), EncryptionSecret: secret(2), ExporterSecret: secret(3),
		AuthenticationSecret: secret(4), ConfirmationKey: secret(5), MembershipKey: secret(6),
		ExternalSecret: secret(7), ResumptionSecret: secret(8), InitSecret: secret(9),
	}
	kept := es.ExporterSecret
	es.Zero()

	for name, s := range map[string]*ciphersuite.Secret{
		"sender_data": es.SenderDataSecret, "encryption": es.EncryptionSecret, "exporter": es.ExporterSecret,
		"authentication": es.AuthenticationSecret, "confirmation": es.ConfirmationKey,
		"membership": es.MembershipKey, "external": es.ExternalSecret, "resumption": es.ResumptionSecret,
		"init": es.InitSecret,
	} {
		if _, err := s.HKDFExpand([]byte("info"), 32); !errors.Is(err, ciphersuite.ErrSecretErased) {
			t.Errorf("%s secret after Zero: err = %v, want ErrSecretErased", name, err)
		}
	}
	if _, err := Exporter(kept, cs, ExporterLabel("app"), nil, 32); !errors.Is(err, ciphersuite.ErrSecretErased) {
		t.Errorf("Exporter with a pointer kept from before Zero: err = %v, want ErrSecretErased", err)
	}
}
