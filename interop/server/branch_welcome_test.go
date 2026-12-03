package main

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/interop/server/proto"
)

// TestHandleBranchWelcomeSharesEpochAuthenticator checks that the branch creator
// and the joiner derive the same epoch authenticator.
func TestHandleBranchWelcomeSharesEpochAuthenticator(t *testing.T) {
	ctx := t.Context()
	s := NewServer()
	cs := uint32(ciphersuite.MLS128DHKEMX25519)
	alice, err := s.CreateGroup(ctx, &proto.CreateGroupRequest{GroupId: []byte("g"), CipherSuite: cs, Identity: []byte("alice")})
	if err != nil {
		t.Fatal(err)
	}
	bobKP, err := s.CreateKeyPackage(ctx, &proto.CreateKeyPackageRequest{CipherSuite: cs, Identity: []byte("bob")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddProposal(ctx, &proto.AddProposalRequest{StateId: alice.StateId, KeyPackage: bobKP.KeyPackage}); err != nil {
		t.Fatal(err)
	}
	cr, err := s.Commit(ctx, &proto.CommitRequest{StateId: alice.StateId})
	if err != nil {
		t.Fatal(err)
	}
	hp, err := s.HandlePendingCommit(ctx, &proto.HandlePendingCommitRequest{StateId: alice.StateId})
	if err != nil {
		t.Fatal(err)
	}
	aliceState := hp.StateId
	bob, err := s.JoinGroup(ctx, &proto.JoinGroupRequest{TransactionId: bobKP.TransactionId, Welcome: cr.Welcome})
	if err != nil {
		t.Fatal(err)
	}
	// Branch: alice creates subgroup with a fresh KP for bob.
	bobKP2, err := s.CreateKeyPackage(ctx, &proto.CreateKeyPackageRequest{CipherSuite: cs, Identity: []byte("bob")})
	if err != nil {
		t.Fatal(err)
	}
	br, err := s.CreateBranch(ctx, &proto.CreateBranchRequest{StateId: aliceState, GroupId: []byte("branch"), KeyPackages: [][]byte{bobKP2.KeyPackage}})
	if err != nil {
		t.Fatalf("CreateBranch: %v", err)
	}
	hb, err := s.HandleBranch(ctx, &proto.HandleBranchRequest{StateId: bob.StateId, TransactionId: bobKP2.TransactionId, Welcome: br.Welcome})
	if err != nil {
		t.Fatalf("HandleBranch: %v", err)
	}
	if !bytes.Equal(hb.EpochAuthenticator, br.EpochAuthenticator) {
		t.Fatal("epoch authenticator mismatch")
	}
}
