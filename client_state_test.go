package mls

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/group"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

// errGroupStateDelete is the error that failingGroupStateDeleteStore returns when the group state cannot be deleted.
var errGroupStateDelete = errors.New("test: group state cannot be deleted")

// failingGroupStateDeleteStore is an in-memory store whose DeleteGroupState always fails. It counts the calls to
// DeleteLeafEncryptionKeys, which still succeed.
type failingGroupStateDeleteStore struct {
	*memorystore.Store
	leafDeletes int
}

// DeleteGroupState fails with errGroupStateDelete and deletes nothing.
func (s *failingGroupStateDeleteStore) DeleteGroupState(context.Context, *group.ID) error {
	return errGroupStateDelete
}

// DeleteLeafEncryptionKeys counts the call and deletes the leaf keys.
func (s *failingGroupStateDeleteStore) DeleteLeafEncryptionKeys(ctx context.Context, groupID *group.ID) error {
	s.leafDeletes++
	return s.Store.DeleteLeafEncryptionKeys(ctx, groupID)
}

// TestRemovedMemberCannotOperateWhenStateDeletionFails checks that a removed member still gets
// ErrRemovedFromGroup when its group state cannot be deleted, and that it can no longer send or read through
// the group.
func TestRemovedMemberCannotOperateWhenStateDeletionFails(t *testing.T) {
	ctx := context.Background()
	store := &failingGroupStateDeleteStore{Store: memorystore.NewStore()}
	alice, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)
	commit, err := alice.RemoveMember(ctx, gid, []byte("bob"))
	if err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if err := bob.ProcessCommit(ctx, gid, commit); !errors.Is(err, ErrRemovedFromGroup) {
		t.Fatalf("ProcessCommit(remove bob) = %v, want ErrRemovedFromGroup", err)
	}
	if _, err := bob.SendMessage(ctx, gid, []byte("after removal")); !errors.Is(err, ErrGroupNotFound) {
		t.Errorf("SendMessage after removal = %v, want ErrGroupNotFound", err)
	}
	if _, err := bob.Epoch(ctx, gid); !errors.Is(err, ErrGroupNotFound) {
		t.Errorf("Epoch after removal = %v, want ErrGroupNotFound", err)
	}
}

// TestLeaveGroupReturnsProposalWhenStateDeletionFails checks that the leave proposal is returned together with the
// deletion error, so the remaining members can still receive it, and that the Client forgets the group.
func TestLeaveGroupReturnsProposalWhenStateDeletionFails(t *testing.T) {
	ctx := context.Background()
	store := &failingGroupStateDeleteStore{Store: memorystore.NewStore()}
	_, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)
	proposal, err := bob.LeaveGroup(ctx, gid)
	if !errors.Is(err, errGroupStateDelete) {
		t.Fatalf("LeaveGroup error = %v, want the group state deletion error", err)
	}
	if len(proposal) == 0 {
		t.Fatal("LeaveGroup returned no proposal although the proposal was created")
	}
	if _, err := bob.Epoch(ctx, gid); !errors.Is(err, ErrGroupNotFound) {
		t.Errorf("Epoch after LeaveGroup = %v, want ErrGroupNotFound", err)
	}
}

// TestLeaveGroupDeletesLeafKeysWhenStateDeletionFails checks that a failed group state deletion does not skip
// the deletion of the leaf keys.
func TestLeaveGroupDeletesLeafKeysWhenStateDeletionFails(t *testing.T) {
	ctx := context.Background()
	store := &failingGroupStateDeleteStore{Store: memorystore.NewStore()}
	_, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)
	store.leafDeletes = 0
	if _, err := bob.LeaveGroup(ctx, gid); !errors.Is(err, errGroupStateDelete) {
		t.Fatalf("LeaveGroup error = %v, want the group state deletion error", err)
	}
	if store.leafDeletes != 1 {
		t.Errorf("DeleteLeafEncryptionKeys called %d times, want 1", store.leafDeletes)
	}
}

// TestLeaveGroupReturnsProposalWhenLeafKeyDeletionFails checks that the leave proposal is still returned together
// with the error when the leaf keys cannot be deleted, and that the group state is gone.
func TestLeaveGroupReturnsProposalWhenLeafKeyDeletionFails(t *testing.T) {
	ctx := context.Background()
	errDelete := errors.New("test: leaf keys cannot be deleted")
	store := failingLeafKeyDeleteStore{Store: memorystore.NewStore(), err: errDelete}
	_, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)
	proposal, err := bob.LeaveGroup(ctx, gid)
	if !errors.Is(err, errDelete) {
		t.Fatalf("LeaveGroup error = %v, want the leaf key deletion error", err)
	}
	if len(proposal) == 0 {
		t.Fatal("LeaveGroup returned no proposal although the proposal was created")
	}
	if _, err := bob.Epoch(ctx, gid); !errors.Is(err, ErrGroupNotFound) {
		t.Errorf("Epoch after LeaveGroup = %v, want ErrGroupNotFound", err)
	}
}

// TestClientRefusesReplayWithCacheNone checks that the replay protection survives the reload that CacheNone
// does before each operation, so the last application message is not delivered a second time.
func TestClientRefusesReplayWithCacheNone(t *testing.T) {
	ctx := context.Background()
	alice, bob, gid := newTwoMemberClientGroup(t, memorystore.NewStore(), CacheNone)
	ct, err := alice.SendMessage(ctx, gid, []byte("pay 10"))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if _, err := bob.ReceiveMessage(ctx, gid, ct); err != nil {
		t.Fatalf("ReceiveMessage(first): %v", err)
	}
	if msg, err := bob.ReceiveMessage(ctx, gid, ct); err == nil {
		t.Errorf("replay of the last application message accepted with CacheNone: plaintext %q delivered again", msg.Plaintext)
	}
}

// TestClientRefusesStateOfAnotherGroup checks that the Client refuses the state of gid2 handed back by a store
// under the key of gid1, and that it keeps serving gid2.
func TestClientRefusesStateOfAnotherGroup(t *testing.T) {
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMX25519
	store := memorystore.NewStore()
	bob, err := NewClient([]byte("bob"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	t.Cleanup(func() { _ = bob.Close() })

	join := func(identity string) []byte {
		alice, err := NewClient([]byte(identity), cs)
		if err != nil {
			t.Fatalf("NewClient(%s): %v", identity, err)
		}
		t.Cleanup(func() { _ = alice.Close() })
		gid, err := alice.CreateGroup(ctx)
		if err != nil {
			t.Fatalf("CreateGroup(%s): %v", identity, err)
		}
		kp, err := bob.FreshKeyPackageBytes(ctx)
		if err != nil {
			t.Fatalf("FreshKeyPackageBytes: %v", err)
		}
		_, welcome, err := alice.InviteMember(ctx, gid, kp)
		if err != nil {
			t.Fatalf("InviteMember(%s): %v", identity, err)
		}
		if _, err := bob.JoinGroup(ctx, welcome); err != nil {
			t.Fatalf("JoinGroup(%s): %v", identity, err)
		}
		return gid
	}
	gid1 := join("alice1")
	gid2 := join("alice2")

	st2, err := store.LoadGroupState(ctx, group.NewGroupID(gid2))
	if err != nil {
		t.Fatalf("LoadGroupState(gid2): %v", err)
	}
	if err := store.SaveGroupState(ctx, group.NewGroupID(gid1), st2); err != nil {
		t.Fatalf("SaveGroupState(swap): %v", err)
	}
	if _, err := bob.ListMembers(ctx, gid1); !errors.Is(err, errStateGroupMismatch) {
		t.Errorf("ListMembers(gid1) with the state of gid2 = %v, want errStateGroupMismatch", err)
	}
	if _, err := bob.Epoch(ctx, gid1); !errors.Is(err, errStateGroupMismatch) {
		t.Errorf("Epoch(gid1) with the state of gid2 = %v, want errStateGroupMismatch", err)
	}
	if _, err := bob.ListMembers(ctx, gid2); err != nil {
		t.Errorf("ListMembers(gid2) = %v, want nil", err)
	}
}

// groupLoadHookStore runs onLoad once, inside LoadGroupState. A read of a group that
// has no registered entry loads it through LoadGroupState without holding c.mu,
// so the hook can register an entry or close the Client at that point.
type groupLoadHookStore struct {
	*memorystore.Store
	onLoad func()
}

func (s *groupLoadHookStore) LoadGroupState(ctx context.Context, groupID *group.ID) ([]byte, error) {
	if f := s.onLoad; f != nil {
		s.onLoad = nil
		f()
	}
	return s.Store.LoadGroupState(ctx, groupID)
}

// randomClientGroupID returns a fresh random group ID, modelling a caller that
// picks arbitrary identifiers.
func randomClientGroupID(t *testing.T) []byte {
	t.Helper()

	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return id
}

// clientGroupEntryCount returns the number of group entries registered on c.
func clientGroupEntryCount(c *Client) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.groupEntries)
}

func TestClientEpochDoesNotRegisterUnknownGroups(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256

	c, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close(c): %v", err)
		}
	})

	for i := 0; i < 1000; i++ {
		if _, err := c.Epoch(ctx, randomClientGroupID(t)); !errors.Is(err, ErrGroupNotFound) {
			t.Fatalf("Epoch with unknown ID %d: err = %v, want ErrGroupNotFound", i, err)
		}
	}
	if n := clientGroupEntryCount(c); n != 0 {
		t.Fatalf("len(groupEntries) = %d after 1000 reads of unknown groups, want 0", n)
	}

	// Control: an existing group still returns its epoch and is registered.
	groupID, err := c.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	epoch, err := c.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch on existing group: %v", err)
	}
	if epoch != 0 {
		t.Fatalf("Epoch on new group = %d, want 0", epoch)
	}
	if n := clientGroupEntryCount(c); n != 1 {
		t.Fatalf("len(groupEntries) = %d after CreateGroup and Epoch, want 1", n)
	}
}

func TestClientReadOperationsDoNotRegisterUnknownGroups(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256

	c, err := NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close(c): %v", err)
		}
	})

	ops := map[string]func(groupID []byte) error{
		"Epoch": func(id []byte) error {
			_, err := c.Epoch(ctx, id)
			return err
		},
		"OwnLeafIndex": func(id []byte) error {
			_, err := c.OwnLeafIndex(ctx, id)
			return err
		},
		"ListMembers": func(id []byte) error {
			_, err := c.ListMembers(ctx, id)
			return err
		},
		"Export": func(id []byte) error {
			_, err := c.Export(ctx, id, "test", nil, 32)
			return err
		},
		"EpochAuthenticator": func(id []byte) error {
			_, err := c.EpochAuthenticator(ctx, id)
			return err
		},
		"ResumptionPSK": func(id []byte) error {
			_, _, err := c.ResumptionPSK(ctx, id)
			return err
		},
		"GroupInfo": func(id []byte) error {
			_, err := c.GroupInfo(ctx, id)
			return err
		},
	}
	for name, op := range ops {
		for i := 0; i < 10; i++ {
			if err := op(randomClientGroupID(t)); !errors.Is(err, ErrGroupNotFound) {
				t.Fatalf("%s with unknown ID: err = %v, want ErrGroupNotFound", name, err)
			}
		}
		if err := op(nil); !errors.Is(err, ErrEmptyGroupID) {
			t.Fatalf("%s with empty ID: err = %v, want ErrEmptyGroupID", name, err)
		}
	}
	if n := clientGroupEntryCount(c); n != 0 {
		t.Fatalf("len(groupEntries) = %d after read-only calls on unknown groups, want 0", n)
	}
}

func TestClientReadStoredGroupRegistersEntry(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	store := memorystore.NewStore()

	first, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(first): %v", err)
	}
	t.Cleanup(func() {
		if err := first.Close(); err != nil {
			t.Errorf("Close(first): %v", err)
		}
	})
	groupID, err := first.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	// A second Client on the same storage starts with no entries, as after a restart.
	second, err := NewClient([]byte("alice"), cs, WithStorage(store, store), WithCacheStrategy(CacheAlways))
	if err != nil {
		t.Fatalf("NewClient(second): %v", err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Errorf("Close(second): %v", err)
		}
	})
	if n := clientGroupEntryCount(second); n != 0 {
		t.Fatalf("len(groupEntries) = %d before any read, want 0", n)
	}
	epoch, err := second.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch after restart: %v", err)
	}
	if epoch != 0 {
		t.Fatalf("Epoch after restart = %d, want 0", epoch)
	}
	if n := clientGroupEntryCount(second); n != 1 {
		t.Fatalf("len(groupEntries) = %d after Epoch on a stored group, want 1", n)
	}
	members, err := second.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("ListMembers after restart: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("ListMembers after restart: %d members, want 1", len(members))
	}
	if n := clientGroupEntryCount(second); n != 1 {
		t.Fatalf("len(groupEntries) = %d after ListMembers, want 1", n)
	}
}

func TestClientReadReusesEntryRegisteredDuringLoad(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	store := &groupLoadHookStore{Store: memorystore.NewStore()}

	first, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(first): %v", err)
	}
	t.Cleanup(func() {
		if err := first.Close(); err != nil {
			t.Errorf("Close(first): %v", err)
		}
	})
	groupID, err := first.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	second, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(second): %v", err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Errorf("Close(second): %v", err)
		}
	})

	cacheKey := groupCacheKeyBytes(groupID)
	var registered *groupEntry
	store.onLoad = func() {
		// Another operation registers an entry for the group while the read loads it.
		second.mu.Lock()
		registered = second.groupEntries[cacheKey]
		if registered == nil {
			registered = &groupEntry{}
			second.groupEntries[cacheKey] = registered
		}
		second.mu.Unlock()
	}
	epoch, err := second.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}
	if epoch != 0 {
		t.Fatalf("Epoch = %d, want 0", epoch)
	}
	if registered == nil {
		t.Fatal("hook did not run during the load")
	}
	second.mu.Lock()
	current := second.groupEntries[cacheKey]
	second.mu.Unlock()
	if current != registered {
		t.Fatal("Epoch replaced the entry that was registered while the group was loaded")
	}
	if n := clientGroupEntryCount(second); n != 1 {
		t.Fatalf("len(groupEntries) = %d, want 1", n)
	}
}

func TestClientReadFailsWhenClosedDuringLoad(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	store := &groupLoadHookStore{Store: memorystore.NewStore()}

	first, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(first): %v", err)
	}
	t.Cleanup(func() {
		if err := first.Close(); err != nil {
			t.Errorf("Close(first): %v", err)
		}
	})
	groupID, err := first.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	second, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(second): %v", err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Errorf("Close(second): %v", err)
		}
	})

	var closeErr error
	store.onLoad = func() { closeErr = second.Close() }
	epoch, err := second.Epoch(ctx, groupID)
	if closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}
	// A read that finishes after Close must not succeed on the closed Client. This is
	// the contract that Branch documents for the same race (see lockGroup).
	if !errors.Is(err, ErrClientClosed) {
		t.Fatalf("Epoch while Close runs: err = %v, want ErrClientClosed", err)
	}
	if epoch != 0 {
		t.Fatalf("Epoch while Close runs = %d, want 0", epoch)
	}
	if n := clientGroupEntryCount(second); n != 0 {
		t.Fatalf("len(groupEntries) = %d after Close, want 0", n)
	}
}

func TestClientWriteOperationsDoNotRegisterUnknownGroups(t *testing.T) {
	t.Parallel()

	ctx := t.Context()

	c, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close(c): %v", err)
		}
	})

	ops := map[string]func(id []byte) error{
		"SendMessage": func(id []byte) error {
			_, err := c.SendMessage(ctx, id, []byte("x"))
			return err
		},
		"ReceiveMessage": func(id []byte) error {
			_, err := c.ReceiveMessage(ctx, id, []byte{1, 2, 3, 4})
			return err
		},
		"ProcessCommit": func(id []byte) error {
			return c.ProcessCommit(ctx, id, []byte{1, 2, 3, 4})
		},
		"ProcessPublicMessage": func(id []byte) error {
			return c.ProcessPublicMessage(ctx, id, []byte{1, 2, 3, 4})
		},
		"LeaveGroup": func(id []byte) error {
			_, err := c.LeaveGroup(ctx, id)
			return err
		},
		"SelfUpdate": func(id []byte) error {
			_, err := c.SelfUpdate(ctx, id)
			return err
		},
		"RemoveMember": func(id []byte) error {
			_, err := c.RemoveMember(ctx, id, []byte("bob"))
			return err
		},
		"ProposeRemoveMember": func(id []byte) error {
			_, err := c.ProposeRemoveMember(ctx, id, []byte("bob"))
			return err
		},
		"ProposeAddMember": func(id []byte) error {
			_, err := c.ProposeAddMember(ctx, id, []byte{1})
			return err
		},
		"InviteMember": func(id []byte) error {
			_, _, err := c.InviteMember(ctx, id, []byte{1})
			return err
		},
		"CommitPendingProposals": func(id []byte) error {
			_, _, err := c.CommitPendingProposals(ctx, id)
			return err
		},
		"CommitPendingProposalsStaged": func(id []byte) error {
			_, err := c.CommitPendingProposalsStaged(ctx, id)
			return err
		},
		"CommitPendingProposalsWithOptions": func(id []byte) error {
			_, _, err := c.CommitPendingProposalsWithOptions(ctx, id, CommitPendingProposalsOptions{})
			return err
		},
		"Branch": func(id []byte) error {
			_, _, _, err := c.Branch(ctx, id, nil)
			return err
		},
		"RevokeProposals": func(id []byte) error {
			return c.RevokeProposals(ctx, id, nil)
		},
		"CancelPendingProposals": func(id []byte) error {
			return c.CancelPendingProposals(ctx, id)
		},
		"ProposeGroupContextExtensions": func(id []byte) error {
			_, err := c.ProposeGroupContextExtensions(ctx, id, []byte{0})
			return err
		},
		"ProposeResumptionPSK": func(id []byte) error {
			_, err := c.ProposeResumptionPSK(ctx, id, 0)
			return err
		},
		"ProposeReInit": func(id []byte) error {
			_, err := c.ProposeReInit(ctx, id, []byte("new-group"))
			return err
		},
	}

	for name, op := range ops {
		for i := 0; i < 25; i++ {
			if err := op(randomClientGroupID(t)); !errors.Is(err, ErrGroupNotFound) {
				t.Fatalf("%s with unknown ID (call %d): err = %v, want ErrGroupNotFound", name, i, err)
			}
		}
		if err := op(nil); !errors.Is(err, ErrEmptyGroupID) {
			t.Fatalf("%s with empty ID: err = %v, want ErrEmptyGroupID", name, err)
		}
	}
	if n := clientGroupEntryCount(c); n != 0 {
		t.Fatalf("len(groupEntries) = %d after write calls on unknown groups, want 0", n)
	}
}

func TestClientWriteStoredGroupRegistersEntry(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	store := memorystore.NewStore()

	first, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(first): %v", err)
	}
	t.Cleanup(func() {
		if err := first.Close(); err != nil {
			t.Errorf("Close(first): %v", err)
		}
	})
	groupID, err := first.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	second, err := NewClient([]byte("alice"), cs, WithStorage(store, store), WithCacheStrategy(CacheAlways))
	if err != nil {
		t.Fatalf("NewClient(second): %v", err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Errorf("Close(second): %v", err)
		}
	})
	if n := clientGroupEntryCount(second); n != 0 {
		t.Fatalf("len(groupEntries) = %d before any call, want 0", n)
	}
	// CancelPendingProposals is a write that loads and saves the group without signing
	// anything. A signing write would fail here: the restarted Client has a new signature
	// key, which does not match the stored leaf.
	if err := second.CancelPendingProposals(ctx, groupID); err != nil {
		t.Fatalf("CancelPendingProposals on a stored group after restart: %v", err)
	}
	if n := clientGroupEntryCount(second); n != 1 {
		t.Fatalf("len(groupEntries) = %d after a write to a stored group, want 1", n)
	}
	members, err := second.ListMembers(ctx, groupID)
	if err != nil {
		t.Fatalf("ListMembers after CancelPendingProposals: %v", err)
	}
	if len(members) != 1 {
		t.Fatalf("ListMembers = %d members, want 1", len(members))
	}
	if n := clientGroupEntryCount(second); n != 1 {
		t.Fatalf("len(groupEntries) = %d after ListMembers, want 1", n)
	}
}

func TestClientWriteFailsWhenClosedDuringLoad(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	store := &groupLoadHookStore{Store: memorystore.NewStore()}

	first, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(first): %v", err)
	}
	t.Cleanup(func() {
		if err := first.Close(); err != nil {
			t.Errorf("Close(first): %v", err)
		}
	})
	groupID, err := first.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	second, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient(second): %v", err)
	}
	t.Cleanup(func() {
		if err := second.Close(); err != nil {
			t.Errorf("Close(second): %v", err)
		}
	})

	var closeErr error
	store.onLoad = func() { closeErr = second.Close() }
	_, err = second.SelfUpdate(ctx, groupID)
	if closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}
	if !errors.Is(err, ErrClientClosed) {
		t.Fatalf("SelfUpdate while Close runs: err = %v, want ErrClientClosed", err)
	}
	if n := clientGroupEntryCount(second); n != 0 {
		t.Fatalf("len(groupEntries) = %d after Close, want 0", n)
	}
	// The group must still be at epoch 0 for the other Client: nothing was persisted.
	epoch, err := first.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch on the other Client: %v", err)
	}
	if epoch != 0 {
		t.Fatalf("Epoch on the other Client = %d, want 0 (the aborted write must not persist)", epoch)
	}
}

func TestClientReadRegisteredGroupFailsWhenClosedDuringLoad(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	store := &groupLoadHookStore{Store: memorystore.NewStore()}

	// The default cache strategy (CacheNone) reloads the group from storage on each call,
	// so the store hook runs on every read.
	c, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close(c): %v", err)
		}
	})
	groupID, err := c.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if n := clientGroupEntryCount(c); n != 1 {
		t.Fatalf("len(groupEntries) = %d after CreateGroup, want 1 (the entry must be registered)", n)
	}

	var closeErr error
	store.onLoad = func() { closeErr = c.Close() }
	epoch, err := c.Epoch(ctx, groupID)
	if closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}
	if !errors.Is(err, ErrClientClosed) {
		t.Fatalf("Epoch while Close runs on a registered entry: err = %v, want ErrClientClosed", err)
	}
	if epoch != 0 {
		t.Fatalf("Epoch while Close runs = %d, want 0", epoch)
	}
}
