package group

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// TestCommitErasesPreviousEpochSecrets checks that a merged commit clears the old epoch's
// unused secrets while its historical decryption material remains available.
func TestCommitErasesPreviousEpochSecrets(t *testing.T) {
	g, privKeys := newSingleMemberGroup(t, "alice")
	advanceEpoch(t, g, privKeys)
	previousEpoch := g.Epoch().AsUint64()
	oldSecrets := g.epochSecrets
	oldScheduleInit := g.keySchedule.InitSecret()
	advanceEpoch(t, g, privKeys)

	for _, field := range []struct {
		name   string
		secret *ciphersuite.Secret
	}{
		{"encryption_secret", oldSecrets.EncryptionSecret},
		{"exporter_secret", oldSecrets.ExporterSecret},
		{"authentication_secret", oldSecrets.AuthenticationSecret},
		{"confirmation_key", oldSecrets.ConfirmationKey},
		{"membership_key", oldSecrets.MembershipKey},
		{"external_secret", oldSecrets.ExternalSecret},
		{"resumption_secret", oldSecrets.ResumptionSecret},
		{"init_secret", oldSecrets.InitSecret},
		{"key schedule init_secret", oldScheduleInit},
	} {
		value := field.secret.AsSlice()
		if len(value) == 0 || !bytes.Equal(value, make([]byte, len(value))) {
			t.Errorf("previous epoch %s was not erased", field.name)
		}
	}

	history := g.epochHistory[previousEpoch]
	if history == nil {
		t.Fatal("previous epoch is missing from history")
	}
	if senderData := history.SenderDataSecret.AsSlice(); bytes.Equal(senderData, make([]byte, len(senderData))) {
		t.Error("previous epoch sender data needed by history was erased")
	}
	if saved := history.SecretTree.MarshalFull(); saved == nil || bytes.Equal(saved.EncryptionSecret, make([]byte, len(saved.EncryptionSecret))) {
		t.Error("previous epoch tree root needed by history was erased")
	}
	if g.epochSecrets == oldSecrets {
		t.Fatal("the group did not install the new epoch secrets")
	}
}
