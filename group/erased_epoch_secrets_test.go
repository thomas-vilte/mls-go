package group

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/schedule"
)

// TestEpochSecretsKeptAcrossACommitRefuseToDerive checks that a caller that kept the pointer returned by
// EpochSecrets and uses it after a commit gets ErrSecretErased, not an exporter value derived from zeros, while
// the secrets of the current epoch keep working.
func TestEpochSecretsKeptAcrossACommitRefuseToDerive(t *testing.T) {
	g, privKeys := newSingleMemberGroup(t, "alice")
	cs := g.cipherSuite
	kept := g.EpochSecrets()
	if _, err := schedule.Exporter(kept.ExporterSecret, cs, schedule.ExporterLabel("app"), nil, 32); err != nil {
		t.Fatalf("Exporter before the commit: %v", err)
	}

	advanceEpoch(t, g, privKeys)

	if _, err := schedule.Exporter(kept.ExporterSecret, cs, schedule.ExporterLabel("app"), nil, 32); !errors.Is(err, ciphersuite.ErrSecretErased) {
		t.Fatalf("Exporter with the secret of the epoch that was left: err = %v, want ErrSecretErased", err)
	}
	if _, err := schedule.Exporter(g.EpochSecrets().ExporterSecret, cs, schedule.ExporterLabel("app"), nil, 32); err != nil {
		t.Fatalf("Exporter with the current epoch's secret: %v", err)
	}
}

// TestEvictedEpochSenderDataSecretRefusesToDerive checks that the sender_data_secret of an epoch that left the
// history window is erased and marked, so a holder of the old pointer cannot derive from it.
func TestEvictedEpochSenderDataSecretRefusesToDerive(t *testing.T) {
	g, privKeys := newSingleMemberGroup(t, "alice")
	advanceEpoch(t, g, privKeys)
	history := g.epochHistory[0]
	if history == nil {
		t.Fatal("epoch 0 is missing from the history")
	}
	for i := 0; i < maxCachedEpochs; i++ {
		advanceEpoch(t, g, privKeys)
	}
	if _, ok := g.epochHistory[0]; ok {
		t.Fatal("epoch 0 is still in the history")
	}
	if _, err := history.SenderDataSecret.HKDFExpand([]byte("info"), 32); !errors.Is(err, ciphersuite.ErrSecretErased) {
		t.Fatalf("HKDFExpand on the evicted sender_data_secret: err = %v, want ErrSecretErased", err)
	}
}
