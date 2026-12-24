package mls

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
	filestore "github.com/thomas-vilte/mls-go/storage/file"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

// twoClientsForLeave returns a group created by alice with bob joined: alice is leaf 0 and bob is leaf 1.
func twoClientsForLeave(t *testing.T, ctx context.Context) (alice, bob *Client, aliceGroupID, bobGroupID []byte) {
	t.Helper()
	cs := ciphersuite.MLS128DHKEMP256
	alice, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("creating alice client: %v", err)
	}
	bob, err = NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("creating bob client: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("creating bob key package: %v", err)
	}
	aliceGroupID, err = alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("creating group: %v", err)
	}
	_, bobWelcome, err := alice.InviteMember(ctx, aliceGroupID, bobKP)
	if err != nil {
		t.Fatalf("inviting bob: %v", err)
	}
	bobGroupID, err = bob.JoinGroup(ctx, bobWelcome)
	if err != nil {
		t.Fatalf("bob joining group: %v", err)
	}
	return alice, bob, aliceGroupID, bobGroupID
}

// TestLeaveGroupReturnsRemoveProposal checks, at the Client level, that a member cannot remove itself with a
// Commit (RFC 9420 §12.2), so:
//   - RemoveMember with the caller's own identity is refused and leaves no pending proposal behind;
//   - LeaveGroup returns a signed Remove proposal for the caller's own leaf, not a Commit. Another member
//     processes it and commits it, and the leaver's local state is deleted.
func TestLeaveGroupReturnsRemoveProposal(t *testing.T) {
	t.Run("commit_removing_own_identity_is_refused", func(t *testing.T) {
		ctx := context.Background()
		_, bob, _, bobGroupID := twoClientsForLeave(t, ctx)

		epochBefore, err := bob.Epoch(ctx, bobGroupID)
		if err != nil {
			t.Fatalf("Epoch before RemoveMember: %v", err)
		}
		if _, err := bob.RemoveMember(ctx, bobGroupID, []byte("bob")); err == nil {
			t.Fatal("RemoveMember with the caller's own identity succeeded, want an error (RFC 9420 §12.2)")
		}
		epochAfter, err := bob.Epoch(ctx, bobGroupID)
		if err != nil {
			t.Fatalf("Epoch after refused RemoveMember: %v", err)
		}
		if epochAfter != epochBefore {
			t.Fatalf("epoch after refused RemoveMember = %d, want %d", epochAfter, epochBefore)
		}
		// The refused removal must not leave a Remove of the committer in the pending proposals,
		// otherwise every later commit of this member would fail.
		if _, err := bob.SelfUpdate(ctx, bobGroupID); err != nil {
			t.Fatalf("SelfUpdate after refused RemoveMember: %v", err)
		}
	})

	t.Run("leave_returns_remove_proposal_another_member_commits", func(t *testing.T) {
		ctx := context.Background()
		alice, bob, aliceGroupID, bobGroupID := twoClientsForLeave(t, ctx)

		msg, err := bob.LeaveGroup(ctx, bobGroupID)
		if err != nil {
			t.Fatalf("LeaveGroup: %v", err)
		}

		// The output is a signed PublicMessage that carries a Remove proposal for the leaver's own leaf (leaf 1).
		mlsMsg, err := framing.UnmarshalMLSMessage(msg)
		if err != nil {
			t.Fatalf("LeaveGroup output does not parse as an MLSMessage: %v", err)
		}
		pub, ok := mlsMsg.AsPublic()
		if !ok {
			t.Fatal("LeaveGroup output is not a PublicMessage")
		}
		if got := pub.Content.ContentType(); got != framing.ContentTypeProposal {
			t.Fatalf("LeaveGroup output content type = %v, want a proposal: a member must not commit its own removal (RFC 9420 §12.2)", got)
		}
		body, ok := pub.Content.Body.(framing.ProposalBody)
		if !ok {
			t.Fatal("LeaveGroup proposal has no proposal body")
		}
		proposal, err := group.UnmarshalProposal(body.Data)
		if err != nil {
			t.Fatalf("parsing leave proposal: %v", err)
		}
		if proposal.Type != group.ProposalTypeRemove || proposal.Remove == nil || proposal.Remove.Removed != group.LeafNodeIndex(1) {
			t.Fatalf("leave proposal = %+v, want a Remove of leaf 1", proposal)
		}
		if pub.Content.Sender.LeafIndex != 1 {
			t.Fatalf("leave proposal sender = %d, want 1", pub.Content.Sender.LeafIndex)
		}

		// The leaver's local state is deleted.
		if _, err := bob.Epoch(ctx, bobGroupID); !errors.Is(err, ErrGroupNotFound) {
			t.Fatalf("Epoch after LeaveGroup = %v, want ErrGroupNotFound", err)
		}

		// Alice processes the proposal and commits it, and the commit removes bob.
		if err := alice.ProcessPublicMessage(ctx, aliceGroupID, msg); err != nil {
			t.Fatalf("alice processing leave proposal: %v", err)
		}
		commit, _, err := alice.CommitPendingProposals(ctx, aliceGroupID)
		if err != nil {
			t.Fatalf("alice committing leave proposal: %v", err)
		}
		if len(commit) == 0 {
			t.Fatal("CommitPendingProposals returned no commit")
		}
		members, err := alice.ListMembers(ctx, aliceGroupID)
		if err != nil {
			t.Fatalf("listing members: %v", err)
		}
		if len(members) != 1 || string(members[0].Identity) != "alice" {
			t.Fatalf("members after alice committed bob's leave = %v, want only alice", members)
		}
	})
}

// clientTestStore is the backend a client uses for both group state and key material.
type clientTestStore interface {
	group.GroupStorage
	group.KeyStore
}

// failingLeafKeyDeleteStore is an in-memory store whose leaf key deletion always fails.
type failingLeafKeyDeleteStore struct {
	*memorystore.Store
	err error
}

// DeleteLeafEncryptionKeys fails with the injected error and deletes nothing.
func (s failingLeafKeyDeleteStore) DeleteLeafEncryptionKeys(context.Context, *group.ID) error {
	return s.err
}

// clientStoreBackend returns a fresh store for bob and the directory where it keeps its files
// ("" when the store is in memory).
type clientStoreBackend func(t *testing.T) (clientTestStore, string)

// fileStoreBackend returns a file store in a temporary directory and that directory.
func fileStoreBackend(t *testing.T) (store clientTestStore, dir string) {
	t.Helper()
	dir = t.TempDir()
	fs, err := filestore.NewStore(dir)
	if err != nil {
		t.Fatalf("file.NewStore: %v", err)
	}
	return fs, dir
}

// memoryStoreBackend returns an in-memory store and an empty directory.
func memoryStoreBackend(t *testing.T) (store clientTestStore, dir string) {
	t.Helper()
	return memorystore.NewStore(), ""
}

// newTwoMemberClientGroup creates a two-member group. Alice creates it and bob, who is leaf 1, joins it with
// bobStore, strategy and extra options. Both clients are closed when the test ends.
func newTwoMemberClientGroup(t *testing.T, bobStore clientTestStore, strategy CacheStrategy, extra ...ClientOption) (alice, bob *Client, groupID []byte) {
	t.Helper()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMX25519
	var err error
	alice, err = NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	opts := append([]ClientOption{WithStorage(bobStore, bobStore), WithCacheStrategy(strategy)}, extra...)
	bob, err = NewClient([]byte("bob"), cs, opts...)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	t.Cleanup(func() {
		_ = alice.Close()
		_ = bob.Close()
	})
	groupID, err = alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, groupID, bobKP)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("JoinGroup: %v", err)
	}
	return alice, bob, groupID
}

// remainingGroupMaterial lists what store and dir still hold for groupID: the group state, the signature
// key, the leaf key of leaf 1, and every file in dir that stores group state or a leaf key.
// An empty result means no state or key material of the group remains.
func remainingGroupMaterial(t *testing.T, store clientTestStore, dir string, groupID []byte) []string {
	t.Helper()
	ctx := context.Background()
	gid := group.NewGroupID(groupID)
	var present []string
	if _, err := store.LoadGroupState(ctx, gid); err == nil {
		present = append(present, "group state")
	}
	if _, err := store.LoadSignatureKey(ctx, gid); err == nil {
		present = append(present, "signature key")
	}
	if _, err := store.LoadLeafEncryptionKey(ctx, gid, 1); err == nil {
		present = append(present, "leaf key 1")
	}
	if dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		for _, e := range entries {
			if name := e.Name(); strings.Contains(name, ".bin") || strings.Contains(name, ".leaf.") {
				present = append(present, "file "+name)
			}
		}
	}
	return present
}

// TestClientDeletesGroupMaterialOnLeaveAndRemoval checks that a member that leaves a group or is removed from
// it deletes the group state and its leaf HPKE keys (RFC 9420 §9.2). The controls check that an active group
// keeps both, and that a commit that fails for another reason does not remove the member.
func TestClientDeletesGroupMaterialOnLeaveAndRemoval(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		backend  clientStoreBackend
		strategy CacheStrategy
	}{
		{"file/CacheNone", fileStoreBackend, CacheNone},
		{"file/CacheAlways", fileStoreBackend, CacheAlways},
		{"memory/CacheNone", memoryStoreBackend, CacheNone},
		{"memory/CacheAlways", memoryStoreBackend, CacheAlways},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("control/active", func(t *testing.T) {
				store, dir := tc.backend(t)
				alice, bob, gid := newTwoMemberClientGroup(t, store, tc.strategy)
				commit, err := alice.SelfUpdate(ctx, gid)
				if err != nil {
					t.Fatalf("SelfUpdate: %v", err)
				}
				if err := bob.ProcessCommit(ctx, gid, commit); err != nil {
					t.Fatalf("ProcessCommit(self update): %v", err)
				}
				present := remainingGroupMaterial(t, store, dir, gid)
				for _, want := range []string{"group state", "signature key", "leaf key 1"} {
					if !slices.Contains(present, want) {
						t.Errorf("active group no longer holds %q; present = %v", want, present)
					}
				}
				if dir != "" {
					for _, name := range []string{hex.EncodeToString(gid) + ".bin", hex.EncodeToString(gid) + ".leaf.1.bin"} {
						if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
							t.Errorf("active group file %s: %v", name, err)
						}
					}
				}
			})

			t.Run("control/failed_commit", func(t *testing.T) {
				store, dir := tc.backend(t)
				alice, bob, gid := newTwoMemberClientGroup(t, store, tc.strategy)
				commit, err := alice.SelfUpdate(ctx, gid)
				if err != nil {
					t.Fatalf("SelfUpdate: %v", err)
				}
				tampered := slices.Clone(commit)
				tampered[len(tampered)-1] ^= 0x01
				if err := bob.ProcessCommit(ctx, gid, tampered); err == nil || errors.Is(err, ErrRemovedFromGroup) {
					t.Fatalf("ProcessCommit(tampered commit) = %v, want a failure other than ErrRemovedFromGroup", err)
				}
				present := remainingGroupMaterial(t, store, dir, gid)
				for _, want := range []string{"group state", "signature key", "leaf key 1"} {
					if !slices.Contains(present, want) {
						t.Errorf("rejected commit removed %q; present = %v", want, present)
					}
				}
				if err := bob.ProcessCommit(ctx, gid, commit); err != nil {
					t.Fatalf("ProcessCommit(valid commit) after a rejected one: %v", err)
				}
			})

			t.Run("leave", func(t *testing.T) {
				store, dir := tc.backend(t)
				_, bob, gid := newTwoMemberClientGroup(t, store, tc.strategy)
				if _, err := bob.LeaveGroup(ctx, gid); err != nil {
					t.Fatalf("LeaveGroup: %v", err)
				}
				if left := remainingGroupMaterial(t, store, dir, gid); len(left) != 0 {
					t.Errorf("LeaveGroup left state or key material behind: %v", left)
				}
			})

			t.Run("removed", func(t *testing.T) {
				store, dir := tc.backend(t)
				events := make(chan GroupEvent, 64)
				alice, bob, gid := newTwoMemberClientGroup(t, store, tc.strategy, WithEventHandler(func(e GroupEvent) {
					select {
					case events <- e:
					default:
					}
				}))
				removeCommit, err := alice.RemoveMember(ctx, gid, []byte("bob"))
				if err != nil {
					t.Fatalf("RemoveMember: %v", err)
				}
				if err := bob.ProcessCommit(ctx, gid, removeCommit); !errors.Is(err, ErrRemovedFromGroup) {
					t.Fatalf("ProcessCommit(removal of bob) = %v, want ErrRemovedFromGroup", err)
				}
				if left := remainingGroupMaterial(t, store, dir, gid); len(left) != 0 {
					t.Errorf("removal left state or key material behind: %v", left)
				}
				if _, err := bob.SendMessage(ctx, gid, []byte("after removal")); !errors.Is(err, ErrGroupNotFound) {
					t.Errorf("SendMessage after removal = %v, want ErrGroupNotFound", err)
				}
				seen := awaitEventTypes(t, events, EventMemberRemoved)
				if got := string(seen[EventMemberRemoved].MemberIdentity); got != "bob" {
					t.Errorf("EventMemberRemoved identity = %q, want bob", got)
				}
			})

			t.Run("removed_public", func(t *testing.T) {
				store, dir := tc.backend(t)
				alice, bob, gid := newTwoMemberClientGroup(t, store, tc.strategy)
				removeCommit, err := alice.RemoveMember(ctx, gid, []byte("bob"))
				if err != nil {
					t.Fatalf("RemoveMember: %v", err)
				}
				if err := bob.ProcessPublicMessage(ctx, gid, removeCommit); !errors.Is(err, ErrRemovedFromGroup) {
					t.Fatalf("ProcessPublicMessage(removal of bob) = %v, want ErrRemovedFromGroup", err)
				}
				if left := remainingGroupMaterial(t, store, dir, gid); len(left) != 0 {
					t.Errorf("public removal left state or key material behind: %v", left)
				}
			})
		})
	}
}

// TestLeaveGroupReportsLeafKeyDeletionFailure checks that LeaveGroup still forgets the group state and returns
// the store error when the leaf keys cannot be deleted.
func TestLeaveGroupReportsLeafKeyDeletionFailure(t *testing.T) {
	ctx := context.Background()
	errDelete := errors.New("test: leaf keys cannot be deleted")
	store := failingLeafKeyDeleteStore{Store: memorystore.NewStore(), err: errDelete}
	_, bob, gid := newTwoMemberClientGroup(t, store, CacheAlways)
	if _, err := bob.LeaveGroup(ctx, gid); !errors.Is(err, errDelete) {
		t.Fatalf("LeaveGroup = %v, want the leaf key deletion error", err)
	}
	if _, err := bob.Epoch(ctx, gid); !errors.Is(err, ErrGroupNotFound) {
		t.Errorf("Epoch after LeaveGroup = %v, want ErrGroupNotFound", err)
	}
}

// TestConfirmPendingCommitAfterRemovalDoesNotRestoreState checks that a staged commit confirmed after the local
// member was removed fails and does not write the group state back.
func TestConfirmPendingCommitAfterRemovalDoesNotRestoreState(t *testing.T) {
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMX25519
	for _, tc := range []struct {
		name     string
		backend  clientStoreBackend
		strategy CacheStrategy
	}{
		{"file/CacheNone", fileStoreBackend, CacheNone},
		{"memory/CacheAlways", memoryStoreBackend, CacheAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, dir := tc.backend(t)
			alice, bob, gid := newTwoMemberClientGroup(t, store, tc.strategy)
			carol, err := NewClient([]byte("carol"), cs)
			if err != nil {
				t.Fatalf("NewClient(carol): %v", err)
			}
			t.Cleanup(func() { _ = carol.Close() })
			carolKP, err := carol.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes(carol): %v", err)
			}
			// Bob stages a commit that adds carol and does not confirm it yet.
			if _, err := bob.ProposeAddMember(ctx, gid, carolKP); err != nil {
				t.Fatalf("ProposeAddMember: %v", err)
			}
			handle, err := bob.CommitPendingProposalsStaged(ctx, gid)
			if err != nil {
				t.Fatalf("CommitPendingProposalsStaged: %v", err)
			}
			// Alice removes bob while bob's commit is still pending.
			removeCommit, err := alice.RemoveMember(ctx, gid, []byte("bob"))
			if err != nil {
				t.Fatalf("RemoveMember: %v", err)
			}
			if err := bob.ProcessCommit(ctx, gid, removeCommit); !errors.Is(err, ErrRemovedFromGroup) {
				t.Fatalf("ProcessCommit(removal of bob) = %v, want ErrRemovedFromGroup", err)
			}
			if _, err := bob.ConfirmPendingCommit(ctx, handle); !errors.Is(err, ErrGroupNotFound) {
				t.Errorf("ConfirmPendingCommit after removal = %v, want ErrGroupNotFound", err)
			}
			if left := remainingGroupMaterial(t, store, dir, gid); len(left) != 0 {
				t.Errorf("confirming a pending commit after removal restored state or keys: %v", left)
			}
			// Discard is the other way to resolve the handle. It must refuse as well, and must not
			// count the handle out a second time.
			if err := bob.DiscardPendingCommit(ctx, handle); !errors.Is(err, ErrGroupNotFound) {
				t.Errorf("DiscardPendingCommit after removal = %v, want ErrGroupNotFound", err)
			}
			if left := remainingGroupMaterial(t, store, dir, gid); len(left) != 0 {
				t.Errorf("discarding a pending commit after removal restored state or keys: %v", left)
			}
			// The handle was released, so Close does not wait for it.
			closed := make(chan error, 1)
			go func() { closed <- bob.Close() }()
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("Close blocked on a pending commit handle that was released after removal")
			}
		})
	}
}

// errExpelled is another error in the chain that removedErrorValidator returns.
var errExpelled = errors.New("test: carol was expelled")

// removedErrorValidator refuses the identity "carol" with an error that wraps ErrRemovedFromGroup.
type removedErrorValidator struct{}

func (removedErrorValidator) ValidateCredential(_ context.Context, cred *credentials.Credential) error {
	if string(cred.Identity) == "carol" {
		return fmt.Errorf("%w: %w", errExpelled, ErrRemovedFromGroup)
	}
	return nil
}

// TestValidatorErrorIsNotARemoval checks that bob keeps his group when his validator refuses a credential with an
// error that wraps ErrRemovedFromGroup, in a commit or in a proposal.
func TestValidatorErrorIsNotARemoval(t *testing.T) {
	for _, tc := range []struct {
		name     string
		proposal bool
		process  func(*Client, context.Context, []byte, []byte) error
	}{
		{"commit/ProcessCommit", false, (*Client).ProcessCommit},
		{"commit/ProcessPublicMessage", false, (*Client).ProcessPublicMessage},
		{"proposal/ProcessPublicMessage", true, (*Client).ProcessPublicMessage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			alice, bob, gid := newTwoMemberClientGroup(t, memorystore.NewStore(), CacheNone, WithCredentialValidator(removedErrorValidator{}))
			carol, err := NewClient([]byte("carol"), ciphersuite.MLS128DHKEMX25519)
			if err != nil {
				t.Fatalf("NewClient(carol): %v", err)
			}
			t.Cleanup(func() { _ = carol.Close() })
			kp, err := carol.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			var msg []byte
			if tc.proposal {
				msg, err = alice.ProposeAddMember(ctx, gid, kp)
			} else {
				msg, _, err = alice.InviteMember(ctx, gid, kp)
			}
			if err != nil {
				t.Fatalf("adding carol: %v", err)
			}
			epoch, err := bob.Epoch(ctx, gid)
			if err != nil {
				t.Fatalf("Epoch: %v", err)
			}

			err = tc.process(bob, ctx, gid, msg)
			if !errors.Is(err, errExpelled) {
				t.Fatalf("err = %v, want the validator's error", err)
			}
			if errors.Is(err, ErrRemovedFromGroup) {
				t.Errorf("err = %v matches ErrRemovedFromGroup, but bob was not removed", err)
			}
			if got, err := bob.Epoch(ctx, gid); err != nil || got != epoch {
				t.Fatalf("bob's group after the refused message: epoch %d, err %v; want epoch %d", got, err, epoch)
			}
		})
	}
}
