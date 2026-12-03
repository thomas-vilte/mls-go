package main

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/interop/server/proto"
)

func setupReInitWelcomeGroup(t *testing.T, s *Server, cs uint32, names []string) map[string]uint32 {
	t.Helper()
	ctx := t.Context()
	st := map[string]uint32{}
	g, err := s.CreateGroup(ctx, &proto.CreateGroupRequest{GroupId: []byte("old"), CipherSuite: cs, Identity: []byte(names[0])})
	if err != nil {
		t.Fatal(err)
	}
	tx := map[string]uint32{}
	for _, n := range names[1:] {
		kp, err := s.CreateKeyPackage(ctx, &proto.CreateKeyPackageRequest{CipherSuite: cs, Identity: []byte(n)})
		if err != nil {
			t.Fatal(err)
		}
		tx[n] = kp.TransactionId
		if _, err := s.AddProposal(ctx, &proto.AddProposalRequest{StateId: g.StateId, KeyPackage: kp.KeyPackage}); err != nil {
			t.Fatal(err)
		}
	}
	cr, err := s.Commit(ctx, &proto.CommitRequest{StateId: g.StateId})
	if err != nil {
		t.Fatal(err)
	}
	hp, err := s.HandlePendingCommit(ctx, &proto.HandlePendingCommitRequest{StateId: g.StateId})
	if err != nil {
		t.Fatal(err)
	}
	st[names[0]] = hp.StateId
	for _, n := range names[1:] {
		j, err := s.JoinGroup(ctx, &proto.JoinGroupRequest{TransactionId: tx[n], Welcome: cr.Welcome})
		if err != nil {
			t.Fatal(err)
		}
		st[n] = j.StateId
	}
	return st
}

func checkReInitWelcome(t *testing.T, cs, newCS uint32, proposer, committer, welcomer string, members []string, exts []*proto.Extension) {
	t.Helper()
	ctx := t.Context()
	s := NewServer()
	names := []string{"alice", "bob", "charlie", "diana", "eliza"}
	st := setupReInitWelcomeGroup(t, s, cs, names)
	notCommitter := map[string]bool{welcomer: true, proposer: true}
	notWelcomer := map[string]bool{committer: true, proposer: true}
	for _, m := range members {
		notCommitter[m] = true
		notWelcomer[m] = true
	}
	delete(notCommitter, committer)
	delete(notWelcomer, welcomer)
	pr, err := s.ReInitProposal(ctx, &proto.ReInitProposalRequest{StateId: st[proposer], CipherSuite: newCS, GroupId: []byte("new"), Extensions: exts})
	if err != nil {
		t.Fatalf("ReInitProposal: %v", err)
	}
	cr, err := s.ReInitCommit(ctx, &proto.CommitRequest{StateId: st[committer], ByReference: [][]byte{pr.Proposal}})
	if err != nil {
		t.Fatalf("ReInitCommit: %v", err)
	}
	reinitIDs := map[string]uint32{}
	kps := map[string][]byte{}
	hp, err := s.HandlePendingReInitCommit(ctx, &proto.HandlePendingCommitRequest{StateId: st[committer]})
	if err != nil {
		t.Fatalf("HandlePendingReInitCommit: %v", err)
	}
	reinitIDs[committer] = hp.ReinitId
	kps[committer] = hp.KeyPackage
	for m := range notCommitter {
		r, err := s.HandleReInitCommit(ctx, &proto.HandleCommitRequest{StateId: st[m], Proposal: [][]byte{pr.Proposal}, Commit: cr.Commit})
		if err != nil {
			t.Fatalf("HandleReInitCommit(%s): %v", m, err)
		}
		if !bytes.Equal(r.EpochAuthenticator, hp.EpochAuthenticator) {
			t.Fatalf("epoch auth mismatch %s", m)
		}
		reinitIDs[m] = r.ReinitId
		kps[m] = r.KeyPackage
	}
	var list [][]byte
	for m := range notWelcomer {
		list = append(list, kps[m])
	}
	wr, err := s.ReInitWelcome(ctx, &proto.ReInitWelcomeRequest{ReinitId: reinitIDs[welcomer], KeyPackage: list})
	if err != nil {
		t.Fatalf("ReInitWelcome: %v", err)
	}
	for m := range notWelcomer {
		r, err := s.HandleReInitWelcome(ctx, &proto.HandleReInitWelcomeRequest{ReinitId: reinitIDs[m], Welcome: wr.Welcome})
		if err != nil {
			t.Fatalf("HandleReInitWelcome(%s): %v", m, err)
		}
		if !bytes.Equal(r.EpochAuthenticator, wr.EpochAuthenticator) {
			t.Fatalf("reinit epoch auth mismatch %s", m)
		}
	}
}

// TestHandleReInitWelcomeSharesEpochAuthenticator checks that the reinitialized
// group agrees on the epoch authenticator across parameter and committer changes.
func TestHandleReInitWelcomeSharesEpochAuthenticator(t *testing.T) {
	cs1 := uint32(ciphersuite.MLS128DHKEMX25519)
	cs2 := uint32(ciphersuite.MLS128DHKEMP256)
	t.Run("change_group_id", func(t *testing.T) {
		checkReInitWelcome(t, cs1, cs1, "alice", "bob", "charlie", []string{"diana", "eliza"}, nil)
	})
	t.Run("change_cs", func(t *testing.T) {
		checkReInitWelcome(t, cs1, cs2, "alice", "bob", "charlie", []string{"diana", "eliza"}, nil)
	})
	t.Run("all_same_actor", func(t *testing.T) {
		checkReInitWelcome(t, cs1, cs1, "alice", "alice", "alice", []string{"bob", "charlie", "diana", "eliza"}, nil)
	})
	t.Run("extensions", func(t *testing.T) {
		checkReInitWelcome(t, cs1, cs1, "alice", "bob", "charlie", []string{"diana", "eliza"}, []*proto.Extension{{ExtensionType: 3, ExtensionData: []byte{0, 0, 0}}})
	})
}
