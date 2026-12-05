package schedule

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// TestKeyScheduleZeroErasesSecrets checks that Zero erases the bytes held by every schedule field.
func TestKeyScheduleZeroErasesSecrets(t *testing.T) {
	ks := &KeySchedule{ciphersuite: ciphersuite.MLS128DHKEMP256}
	fields := []struct {
		name string
		slot **ciphersuite.Secret
	}{
		{"init", &ks.initSecret}, {"commit", &ks.commitSecret}, {"joiner", &ks.joinerSecret},
		{"raw PSK", &ks.rawPskSecret}, {"PSK", &ks.pskSecret}, {"welcome", &ks.welcomeSecret}, {"epoch", &ks.epochSecret},
	}
	values := make([][]byte, len(fields))
	for i, field := range fields {
		*field.slot = ciphersuite.NewSecretForCS(ks.ciphersuite, bytes.Repeat([]byte{byte(i + 1)}, ks.ciphersuite.HashLength()))
		values[i] = (*field.slot).AsSlice()
	}
	ks.Zero()
	for i, field := range fields {
		if *field.slot != nil || !bytes.Equal(values[i], make([]byte, len(values[i]))) {
			t.Errorf("%s secret was not erased and released", field.name)
		}
	}
}
