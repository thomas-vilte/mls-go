package group

import (
	"bytes"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

// TestBeginBranchQueuesInitialResumptionPSK checks that a new group with a chosen ID
// can branch and include exactly one branch PSK in its first Commit.
func TestBeginBranchQueuesInitialResumptionPSK(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)
	charlie := newTestUser(t, "charlie-begin-branch")

	sub, err := NewGroup(NewGroupID([]byte("chosen-branch-id")), aliceGroup.cipherSuite, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	if err := sub.BeginBranch(aliceGroup); err != nil {
		t.Fatalf("BeginBranch: %v", err)
	}
	if err := sub.BeginBranch(aliceGroup); err == nil {
		t.Fatal("BeginBranch accepted a second call")
	}
	if _, err := sub.AddMember(charlie.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sc, err := sub.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("first Commit of the branch: %v", err)
	}
	ids := sc.PskIDs()
	if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageBranch) ||
		!bytes.Equal(ids[0].PskGroupID, aliceGroup.ID().AsSlice()) || ids[0].PskEpoch != aliceGroup.Epoch().AsUint64() {
		t.Fatalf("first Commit PSK IDs = %+v, want one branch PSK for the old group", ids)
	}
}

// TestBeginBranchRejectsIncompatibleGroup checks that a branch starts at epoch 0 with the old suite.
func TestBeginBranchRejectsIncompatibleGroup(t *testing.T) {
	aliceGroup, _, _, _ := makeTwoMemberGroups(t)
	if err := aliceGroup.BeginBranch(aliceGroup); err == nil {
		t.Fatal("BeginBranch accepted a group past epoch 0")
	}
	cs := ciphersuite.MLS128DHKEMX25519
	cred, _, err := credentials.GenerateCredentialWithKeyForCS([]byte("other-suite"), cs)
	if err != nil {
		t.Fatal(err)
	}
	kp, priv, err := keypackages.Generate(cred, cs)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewGroup(NewGroupID([]byte("other-suite-branch")), cs, kp, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := sub.BeginBranch(aliceGroup); err == nil {
		t.Fatal("BeginBranch accepted a different cipher suite")
	}
}

func TestBeginBranchRejectsPendingCommit(t *testing.T) {
	old, _, alice, _ := makeTwoMemberGroups(t)
	sub, err := NewGroup(NewGroupID([]byte("pending-commit-branch")), old.cipherSuite, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sub.Commit(alice.sigPriv, alice.sigPub, nil); err != nil {
		t.Fatal(err)
	}
	if err := sub.BeginBranch(old); !errors.Is(err, ErrGroupNotOperational) {
		t.Fatalf("BeginBranch with a pending commit: got %v, want %v", err, ErrGroupNotOperational)
	}
}

func TestBeginBranchRejectsOldGroupID(t *testing.T) {
	old, _, alice, _ := makeTwoMemberGroups(t)
	sub, err := NewGroup(NewGroupID(old.ID().AsSlice()), old.cipherSuite, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := sub.BeginBranch(old); err == nil {
		t.Fatal("BeginBranch accepted the old group ID")
	}
}
