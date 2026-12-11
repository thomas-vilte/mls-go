package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

const stagedExportLabel = "staged-export-test"

var stagedExportContext = []byte("probe")

// TestStagedCommitExportsTheEpochItCreates checks that a staged commit exports the secret of the epoch it
// creates: the value differs from the current epoch's, is stable, and is the one the committer exports after
// MergeCommit and the receiver exports after processing the commit.
func TestStagedCommitExportsTheEpochItCreates(t *testing.T) {
	aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
	current, err := aliceGroup.Export(stagedExportLabel, stagedExportContext, 32)
	if err != nil {
		t.Fatalf("Export(current epoch): %v", err)
	}

	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	next, err := sc.Export(stagedExportLabel, stagedExportContext, 32)
	if err != nil {
		t.Fatalf("StagedCommit.Export: %v", err)
	}
	if len(next) != 32 {
		t.Fatalf("StagedCommit.Export returned %d bytes, want 32", len(next))
	}
	if bytes.Equal(next, current) {
		t.Fatal("the staged commit exported the secret of the current epoch")
	}
	again, err := sc.Export(stagedExportLabel, stagedExportContext, 32)
	if err != nil || !bytes.Equal(again, next) {
		t.Fatalf("second StagedCommit.Export = %x, %v; want %x", again, err, next)
	}
	other, err := sc.Export("other-label", stagedExportContext, 32)
	if err != nil || bytes.Equal(other, next) {
		t.Fatalf("StagedCommit.Export with another label = %x, %v; want a different secret", other, err)
	}

	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	merged, err := aliceGroup.Export(stagedExportLabel, stagedExportContext, 32)
	if err != nil || !bytes.Equal(merged, next) {
		t.Fatalf("Export after MergeCommit = %x, %v; want the staged value %x", merged, err, next)
	}

	if err := bobGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(aliceGroup.ownLeafIndex), bobGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit(bob): %v", err)
	}
	received, err := bobGroup.Export(stagedExportLabel, stagedExportContext, 32)
	if err != nil || !bytes.Equal(received, next) {
		t.Fatalf("bob Export after the commit = %x, %v; want the staged value %x", received, err, next)
	}
}

// TestStagedCommitThatWillNotBeMergedErasesItsEpochSecrets checks that a staged commit that is discarded, or
// superseded because another commit is merged, refuses to export with ErrNoPendingCommit and erases the
// secrets of its epoch and its joiner secret.
func TestStagedCommitThatWillNotBeMergedErasesItsEpochSecrets(t *testing.T) {
	requireErased := func(t *testing.T, sc *StagedCommit) {
		t.Helper()
		if _, err := sc.Export(stagedExportLabel, stagedExportContext, 32); !errors.Is(err, ErrNoPendingCommit) {
			t.Fatalf("StagedCommit.Export = %v, want ErrNoPendingCommit", err)
		}
		_, err := schedule.Exporter(sc.precomputedEpochSecrets.ExporterSecret, sc.precomputedGroupContext.CipherSuite,
			schedule.ExporterLabel(stagedExportLabel), stagedExportContext, 32)
		if !errors.Is(err, ciphersuite.ErrSecretErased) {
			t.Fatalf("exporting from the kept exporter_secret = %v, want ErrSecretErased", err)
		}
		if sc.joinerSecret == nil {
			t.Fatal("the staged commit has no joiner secret")
		}
		if _, err := sc.joinerSecret.HKDFExpand([]byte("probe"), 32); !errors.Is(err, ciphersuite.ErrSecretErased) {
			t.Fatalf("expanding the kept joiner secret = %v, want ErrSecretErased", err)
		}
	}

	t.Run("discarded", func(t *testing.T) {
		aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
		sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if err := aliceGroup.DiscardPendingCommit(); err != nil {
			t.Fatalf("DiscardPendingCommit: %v", err)
		}
		requireErased(t, sc)
	})

	t.Run("superseded by a received commit", func(t *testing.T) {
		aliceGroup, bobGroup, alice, bob := makeTwoMemberGroups(t)
		sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(alice): %v", err)
		}
		winner, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(bob): %v", err)
		}
		if err := bobGroup.MergeCommit(winner); err != nil {
			t.Fatalf("MergeCommit(bob): %v", err)
		}
		if err := aliceGroup.ProcessReceivedCommit(winner.authenticatedContent, treesync.LeafIndex(bobGroup.ownLeafIndex), aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(alice): %v", err)
		}
		requireErased(t, sc)
	})
}

// TestStagedCommitExportNeedsTheSecretsOfItsEpoch checks that a staged commit without the secrets of its epoch,
// such as one not created by this member, refuses to export.
func TestStagedCommitExportNeedsTheSecretsOfItsEpoch(t *testing.T) {
	for name, sc := range map[string]*StagedCommit{"nil": nil, "without epoch secrets": {}} {
		if _, err := sc.Export(stagedExportLabel, stagedExportContext, 32); err == nil {
			t.Errorf("%s: StagedCommit.Export succeeded, want an error", name)
		}
	}
}
