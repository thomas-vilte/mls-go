package main

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/interop/server/proto"
)

// TestJoinGroupDoesNotCarryOtherGroupsPSKs checks that a member joining one
// group does not get the PSKs of an unrelated group held by the same server.
// The server used to hand every joiner all the PSKs it had seen, and the join
// keeps them, so in a long run each joined group carried a copy of all of them
// and the server ran out of memory.
func TestJoinGroupDoesNotCarryOtherGroupsPSKs(t *testing.T) {
	for _, freeSource := range []bool{false, true} {
		name := "source alive"
		if freeSource {
			name = "source freed"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			s := NewServer()
			cs := uint32(ciphersuite.MLS128DHKEMX25519)

			// Group A loads an external PSK and moves to a new epoch, so its
			// PSKs were published by the old code.
			alice, err := s.CreateGroup(ctx, &proto.CreateGroupRequest{GroupId: []byte("group-a"), CipherSuite: cs, Identity: []byte("alice")})
			if err != nil {
				t.Fatal(err)
			}
			pskID := []byte("group-a-psk")
			if _, err := s.StorePSK(ctx, &proto.StorePSKRequest{StateOrTransactionId: alice.StateId, PskId: pskID, PskSecret: bytes.Repeat([]byte{0xaa}, 32)}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Commit(ctx, &proto.CommitRequest{StateId: alice.StateId}); err != nil {
				t.Fatal(err)
			}
			aliceNext, err := s.HandlePendingCommit(ctx, &proto.HandlePendingCommitRequest{StateId: alice.StateId})
			if err != nil {
				t.Fatal(err)
			}
			if freeSource {
				if _, err := s.Free(ctx, &proto.FreeRequest{StateId: aliceNext.StateId}); err != nil {
					t.Fatal(err)
				}
			}

			// Dave joins the unrelated group B through a Welcome without PSKs.
			carol, err := s.CreateGroup(ctx, &proto.CreateGroupRequest{GroupId: []byte("group-b"), CipherSuite: cs, Identity: []byte("carol")})
			if err != nil {
				t.Fatal(err)
			}
			daveKP, err := s.CreateKeyPackage(ctx, &proto.CreateKeyPackageRequest{CipherSuite: cs, Identity: []byte("dave")})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.AddProposal(ctx, &proto.AddProposalRequest{StateId: carol.StateId, KeyPackage: daveKP.KeyPackage}); err != nil {
				t.Fatal(err)
			}
			cr, err := s.Commit(ctx, &proto.CommitRequest{StateId: carol.StateId})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.HandlePendingCommit(ctx, &proto.HandlePendingCommitRequest{StateId: carol.StateId}); err != nil {
				t.Fatal(err)
			}
			dave, err := s.JoinGroup(ctx, &proto.JoinGroupRequest{TransactionId: daveKP.TransactionId, Welcome: cr.Welcome})
			if err != nil {
				t.Fatal(err)
			}

			gVal, ok := s.groups.Load(dave.StateId)
			if !ok {
				t.Fatal("dave's state not found")
			}
			psks := gVal.(*group.Group).CachedPsks()
			if _, ok := psks[string(pskID)]; ok {
				t.Error("dave's group holds group A's external PSK")
			}
			for epoch := uint64(0); epoch <= 1; epoch++ {
				if _, ok := psks[group.ResumptionPskCacheKey([]byte("group-a"), epoch)]; ok {
					t.Errorf("dave's group holds group A's resumption PSK for epoch %d", epoch)
				}
			}
		})
	}
}
