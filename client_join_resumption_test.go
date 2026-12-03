package mls

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/schedule"
)

// TestClientReInitJoinUnsupported checks that the resolver reports unsupported
// reinitialization when the Client does not have the old group's ReInit.
func TestClientReInitJoinUnsupported(t *testing.T) {
	ctx := t.Context()
	c, err := NewClient([]byte("alice-reinit"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	gid, err := c.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, err = c.resumptionContextResolver(ctx)(gid, 0, schedule.ResumptionUsageReinit)
	if !errors.Is(err, ErrReInitJoinUnsupported) {
		t.Fatalf("resolver(reinit): err = %v, want ErrReInitJoinUnsupported", err)
	}
}

// TestClientBranchWelcomeRejectsStaleEpoch checks that JoinGroupWithPSKs reports
// ErrWelcomeInvalidPSK when the old group has advanced past the named epoch.
func TestClientBranchWelcomeRejectsStaleEpoch(t *testing.T) {
	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice-branch"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	charlie, err := NewClient([]byte("charlie-branch"), cs)
	if err != nil {
		t.Fatalf("NewClient(charlie): %v", err)
	}
	kp, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	oldGID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, w, err := alice.InviteMember(ctx, oldGID, kp)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err := charlie.JoinGroup(ctx, w); err != nil {
		t.Fatalf("JoinGroup(old): %v", err)
	}
	pskKey, pskSecret, err := charlie.ResumptionPSK(ctx, oldGID)
	if err != nil {
		t.Fatalf("ResumptionPSK: %v", err)
	}
	branchKP, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(branch): %v", err)
	}
	_, _, branchWelcome, err := alice.Branch(ctx, oldGID, [][]byte{branchKP})
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	// The old group moves on before Charlie joins the subgroup.
	commit, err := alice.SelfUpdate(ctx, oldGID)
	if err != nil {
		t.Fatalf("SelfUpdate: %v", err)
	}
	if err := charlie.ProcessCommit(ctx, oldGID, commit); err != nil {
		t.Fatalf("ProcessCommit: %v", err)
	}
	_, err = charlie.JoinGroupWithPSKs(ctx, branchWelcome, map[string][]byte{pskKey: pskSecret})
	if !errors.Is(err, group.ErrWelcomeInvalidPSK) {
		t.Fatalf("JoinGroupWithPSKs(branch PSK of a past epoch): err = %v, want ErrWelcomeInvalidPSK", err)
	}
}
