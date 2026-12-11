package mls

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/storage"
	filestore "github.com/thomas-vilte/mls-go/storage/file"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

// errInjectedSave is the storage failure that the tests below inject.
var errInjectedSave = errors.New("injected SaveGroupState failure")

// failingGroupStorage wraps a real GroupStorage and fails SaveGroupState while fail is set. SaveGroupState is
// the only write of persistGroup, which ConfirmPendingCommit, DiscardPendingCommit and ProcessCommit use.
type failingGroupStorage struct {
	group.GroupStorage
	fail atomic.Bool
}

func (s *failingGroupStorage) SaveGroupState(ctx context.Context, groupID *group.ID, state []byte) error {
	if s.fail.Load() {
		return errInjectedSave
	}
	return s.GroupStorage.SaveGroupState(ctx, groupID, state)
}

// newClientWithStagedAdd creates alice with a storage that can fail and a group with a pending Add for bob, and
// returns the handle of CommitPendingProposalsStaged, which is already counted in the pending handles that
// Close waits for. alice uses the given cache strategy.
func newClientWithStagedAdd(t *testing.T, strategy CacheStrategy) (*Client, *failingGroupStorage, *PendingCommitHandle) {
	t.Helper()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	mem := memorystore.NewStore()
	fgs := &failingGroupStorage{GroupStorage: mem}
	alice, err := NewClient([]byte("alice"), cs, WithStorage(fgs, mem), WithCacheStrategy(strategy))
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	if _, err := alice.ProposeAddMember(ctx, groupID, bobKP); err != nil {
		t.Fatalf("ProposeAddMember: %v", err)
	}
	handle, err := alice.CommitPendingProposalsStaged(ctx, groupID)
	if err != nil {
		t.Fatalf("CommitPendingProposalsStaged: %v", err)
	}
	return alice, fgs, handle
}

// closeReturns calls Close in a goroutine and reports whether it returns within d.
func closeReturns(c *Client, d time.Duration) bool {
	done := make(chan struct{})
	go func() {
		_ = c.Close()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// storedGroup loads the group from the store, without the cache of the client.
func storedGroup(t *testing.T, store group.GroupStorage, groupID []byte) *group.Group {
	t.Helper()
	raw, err := store.LoadGroupState(context.Background(), group.NewGroupID(groupID))
	if err != nil {
		t.Fatalf("LoadGroupState: %v", err)
	}
	g, err := group.UnmarshalGroupState(raw)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	return g
}

// TestPendingCommitResolutionReleasesHandle checks that ConfirmPendingCommit and DiscardPendingCommit resolve
// the handle on every path. A failure used to return before the handle was released, so Close waited for it
// forever.
func TestPendingCommitResolutionReleasesHandle(t *testing.T) {
	ctx := context.Background()

	t.Run("confirm that saves", func(t *testing.T) {
		alice, _, handle := newClientWithStagedAdd(t, CacheNone)
		if _, err := alice.ConfirmPendingCommit(ctx, handle); err != nil {
			t.Fatalf("ConfirmPendingCommit: %v", err)
		}
		if !closeReturns(alice, 2*time.Second) {
			t.Fatal("Close did not return after ConfirmPendingCommit succeeded")
		}
	})

	t.Run("confirm whose save fails", func(t *testing.T) {
		alice, fgs, handle := newClientWithStagedAdd(t, CacheNone)
		fgs.fail.Store(true)
		if _, err := alice.ConfirmPendingCommit(ctx, handle); !errors.Is(err, errInjectedSave) {
			t.Fatalf("ConfirmPendingCommit = %v, want the injected storage failure", err)
		}
		fgs.fail.Store(false)
		if !closeReturns(alice, 2*time.Second) {
			t.Fatal("Close did not return after ConfirmPendingCommit failed to save")
		}
	})

	t.Run("confirm whose welcome fails", func(t *testing.T) {
		alice, _, handle := newClientWithStagedAdd(t, CacheNone)
		if len(handle.newMemberKPs) == 0 {
			t.Fatal("the handle has no new KeyPackages, so there is no Welcome to create")
		}
		// A KeyPackage with an invalid HPKE init key: CreateWelcome encrypts to it. Applications validate the
		// KeyPackage when they propose the Add, so this only happens by changing the handle.
		kp := *handle.newMemberKPs[0]
		kp.InitKey = []byte{0x01}
		handle.newMemberKPs = []*keypackages.KeyPackage{&kp}

		if _, err := alice.ConfirmPendingCommit(ctx, handle); err == nil || !strings.Contains(err.Error(), "creating welcome") {
			t.Fatalf("ConfirmPendingCommit = %v, want a \"creating welcome\" error", err)
		}
		if !closeReturns(alice, 2*time.Second) {
			t.Fatal("Close did not return after CreateWelcome failed in ConfirmPendingCommit")
		}
	})

	t.Run("discard that saves", func(t *testing.T) {
		alice, _, handle := newClientWithStagedAdd(t, CacheNone)
		if err := alice.DiscardPendingCommit(ctx, handle); err != nil {
			t.Fatalf("DiscardPendingCommit: %v", err)
		}
		if !closeReturns(alice, 2*time.Second) {
			t.Fatal("Close did not return after DiscardPendingCommit succeeded")
		}
	})

	// Under CacheAlways, DiscardPendingCommit saves the group back in StateOperational. Under CacheNone it
	// writes nothing, so only CacheAlways can fail to save here.
	t.Run("discard whose save fails", func(t *testing.T) {
		alice, fgs, handle := newClientWithStagedAdd(t, CacheAlways)
		fgs.fail.Store(true)
		if err := alice.DiscardPendingCommit(ctx, handle); !errors.Is(err, errInjectedSave) {
			t.Fatalf("DiscardPendingCommit = %v, want the injected storage failure", err)
		}
		fgs.fail.Store(false)
		if !closeReturns(alice, 2*time.Second) {
			t.Fatal("Close did not return after DiscardPendingCommit failed to save")
		}
	})
}

// TestFailedConfirmUnderCacheAlwaysNeverWritesMergedState checks that when ConfirmPendingCommit fails to save under
// CacheAlways, the handle is already merged in memory, and neither retrying Confirm nor calling Discard writes that
// state to the store. The cache is reloaded from the store.
func TestFailedConfirmUnderCacheAlwaysNeverWritesMergedState(t *testing.T) {
	ctx := context.Background()
	alice, fgs, handle := newClientWithStagedAdd(t, CacheAlways)
	groupID := handle.g.ID().AsSlice()

	fgs.fail.Store(true)
	if _, err := alice.ConfirmPendingCommit(ctx, handle); !errors.Is(err, errInjectedSave) {
		t.Fatalf("ConfirmPendingCommit = %v, want the injected storage failure", err)
	}
	fgs.fail.Store(false)

	if _, err := alice.ConfirmPendingCommit(ctx, handle); err == nil {
		t.Fatal("retrying ConfirmPendingCommit on the merged handle succeeded, want an error")
	}
	if err := alice.DiscardPendingCommit(ctx, handle); err == nil {
		t.Fatal("DiscardPendingCommit on the merged handle succeeded, want an error")
	}
	// The group starts in epoch 0 and the staged commit was never applied to the store, so the stored epoch is
	// the one before the commit. If the merged state (epoch 1) reached the store, this check sees it.
	const epochBeforeCommit = 0
	if got := storedGroup(t, fgs, groupID).Epoch().AsUint64(); got != epochBeforeCommit {
		t.Fatalf("stored epoch = %d, want %d: the merged state was written after the failure", got, epochBeforeCommit)
	}
	cacheEpoch, err := alice.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}
	if cacheEpoch != epochBeforeCommit {
		t.Fatalf("cached epoch = %d, want %d: the cache must be reloaded from the store", cacheEpoch, epochBeforeCommit)
	}
	if !closeReturns(alice, 2*time.Second) {
		t.Fatal("Close did not return after the failed ConfirmPendingCommit")
	}
}

// TestFailedSaveKeepsGroupOfPendingHandleCached checks that under CacheAlways with a staged commit, a failed save of
// another operation does not separate the group from its handle: the group stays in StatePendingCommit, refuses new
// proposals, and Discard neither loses nor rolls back the stored state.
func TestFailedSaveKeepsGroupOfPendingHandleCached(t *testing.T) {
	ctx := context.Background()
	alice, fgs, handle := newClientWithStagedAdd(t, CacheAlways)
	groupID := handle.g.ID().AsSlice()
	before := len(storedGroup(t, fgs, groupID).StoredProposals())

	fgs.fail.Store(true)
	_ = alice.RevokeProposals(ctx, groupID, nil)
	fgs.fail.Store(false)

	carol, err := NewClient([]byte("carol"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient(carol): %v", err)
	}
	carolKP, err := carol.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(carol): %v", err)
	}
	if _, err := alice.ProposeAddMember(ctx, groupID, carolKP); err == nil {
		t.Fatal("ProposeAddMember with a staged commit succeeded: the group was separated from its handle")
	}

	if err := alice.DiscardPendingCommit(ctx, handle); err != nil {
		t.Fatalf("DiscardPendingCommit: %v", err)
	}
	if got := len(storedGroup(t, fgs, groupID).StoredProposals()); got != before {
		t.Fatalf("stored proposals after Discard = %d, want %d", got, before)
	}
	if !closeReturns(alice, 2*time.Second) {
		t.Fatal("Close did not return after DiscardPendingCommit")
	}
}

// TestFailedWelcomeUnderCacheAlwaysDropsMergedGroup checks that when CreateWelcome fails after the commit was
// merged, the merged group is not saved, so the cache is reloaded from the store and holds the stored epoch.
func TestFailedWelcomeUnderCacheAlwaysDropsMergedGroup(t *testing.T) {
	ctx := context.Background()
	alice, fgs, handle := newClientWithStagedAdd(t, CacheAlways)
	groupID := handle.g.ID().AsSlice()

	if len(handle.newMemberKPs) == 0 {
		t.Fatal("the handle has no new KeyPackages, so there is no Welcome to create")
	}
	// An invalid HPKE init key makes CreateWelcome fail after MergeCommit.
	kp := *handle.newMemberKPs[0]
	kp.InitKey = []byte{0x01}
	handle.newMemberKPs = []*keypackages.KeyPackage{&kp}

	if _, err := alice.ConfirmPendingCommit(ctx, handle); err == nil || !strings.Contains(err.Error(), "creating welcome") {
		t.Fatalf("ConfirmPendingCommit = %v, want a \"creating welcome\" error", err)
	}

	storedEpoch := storedGroup(t, fgs, groupID).Epoch().AsUint64()
	cacheEpoch, err := alice.Epoch(ctx, groupID)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}
	if cacheEpoch != storedEpoch {
		t.Fatalf("cached epoch = %d, stored epoch = %d: the cache kept the merged state that was not saved", cacheEpoch, storedEpoch)
	}
	if !closeReturns(alice, 2*time.Second) {
		t.Fatal("Close did not return after CreateWelcome failed under CacheAlways")
	}
}

// newClientWithPendingCommitFromBob has alice join bob's group and returns bob's SelfUpdate commit, which alice
// has not processed yet (epoch 1 to 2). alice uses a storage that can fail and the given cache strategy.
func newClientWithPendingCommitFromBob(t *testing.T, strategy CacheStrategy) (alice *Client, fgs *failingGroupStorage, gid, bobCommit []byte) {
	t.Helper()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256
	mem := memorystore.NewStore()
	fgs = &failingGroupStorage{GroupStorage: mem}
	alice, err := NewClient([]byte("alice"), cs, WithStorage(fgs, mem), WithCacheStrategy(strategy))
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(bob): %v", err)
	}
	gid, err = alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, gid, bobKP)
	if err != nil {
		t.Fatalf("InviteMember(bob): %v", err)
	}
	bobGid, err := bob.JoinGroup(ctx, welcome)
	if err != nil {
		t.Fatalf("JoinGroup(bob): %v", err)
	}
	bobCommit, err = bob.SelfUpdate(ctx, bobGid)
	if err != nil {
		t.Fatalf("SelfUpdate(bob): %v", err)
	}
	return alice, fgs, gid, bobCommit
}

// TestProcessCommitWithFailedSave checks the cache after ProcessCommit fails to save. Under CacheAlways,
// ProcessCommit changes the cached group before it saves it, so the cache used to keep epoch 2 while the store
// stayed in epoch 1. The cache is now dropped, and the commit applies when it is processed again. Under
// CacheNone nothing is cached, and the same failure leaves both at epoch 1.
func TestProcessCommitWithFailedSave(t *testing.T) {
	ctx := context.Background()

	t.Run("CacheAlways drops the group that was not saved", func(t *testing.T) {
		alice, fgs, gid, commit := newClientWithPendingCommitFromBob(t, CacheAlways)
		if got := storedGroup(t, fgs, gid).Epoch().AsUint64(); got != 1 {
			t.Fatalf("stored epoch before the commit = %d, want 1", got)
		}

		fgs.fail.Store(true)
		if err := alice.ProcessCommit(ctx, gid, commit); !errors.Is(err, errInjectedSave) {
			t.Fatalf("ProcessCommit = %v, want the injected storage failure", err)
		}
		fgs.fail.Store(false)

		storedEpoch := storedGroup(t, fgs, gid).Epoch().AsUint64()
		cacheEpoch, err := alice.Epoch(ctx, gid)
		if err != nil {
			t.Fatalf("Epoch: %v", err)
		}
		if cacheEpoch != storedEpoch {
			t.Fatalf("cached epoch = %d, stored epoch = %d: the cache and the store diverge", cacheEpoch, storedEpoch)
		}
		// The commit was never saved, so with a healthy store it applies.
		if err := alice.ProcessCommit(ctx, gid, commit); err != nil {
			t.Fatalf("ProcessCommit again with a healthy store: %v", err)
		}
	})

	t.Run("CacheAlways without a failure", func(t *testing.T) {
		alice, fgs, gid, commit := newClientWithPendingCommitFromBob(t, CacheAlways)
		if err := alice.ProcessCommit(ctx, gid, commit); err != nil {
			t.Fatalf("ProcessCommit: %v", err)
		}
		cacheEpoch, err := alice.Epoch(ctx, gid)
		if err != nil {
			t.Fatalf("Epoch: %v", err)
		}
		if storedEpoch := storedGroup(t, fgs, gid).Epoch().AsUint64(); cacheEpoch != 2 || storedEpoch != 2 {
			t.Fatalf("cached epoch = %d, stored epoch = %d, want 2 for both", cacheEpoch, storedEpoch)
		}
	})

	t.Run("CacheNone keeps the stored epoch", func(t *testing.T) {
		alice, fgs, gid, commit := newClientWithPendingCommitFromBob(t, CacheNone)
		fgs.fail.Store(true)
		if err := alice.ProcessCommit(ctx, gid, commit); !errors.Is(err, errInjectedSave) {
			t.Fatalf("ProcessCommit = %v, want the injected storage failure", err)
		}
		fgs.fail.Store(false)

		cacheEpoch, err := alice.Epoch(ctx, gid)
		if err != nil {
			t.Fatalf("Epoch: %v", err)
		}
		if storedEpoch := storedGroup(t, fgs, gid).Epoch().AsUint64(); cacheEpoch != 1 || storedEpoch != 1 {
			t.Fatalf("after the failed save: cached epoch = %d, stored epoch = %d, want 1 for both", cacheEpoch, storedEpoch)
		}
		if err := alice.ProcessCommit(ctx, gid, commit); err != nil {
			t.Fatalf("ProcessCommit again with a healthy store: %v", err)
		}
		cacheEpoch, err = alice.Epoch(ctx, gid)
		if err != nil {
			t.Fatalf("Epoch after the retry: %v", err)
		}
		if storedEpoch := storedGroup(t, fgs, gid).Epoch().AsUint64(); cacheEpoch != 2 || storedEpoch != 2 {
			t.Fatalf("after the retry: cached epoch = %d, stored epoch = %d, want 2 for both", cacheEpoch, storedEpoch)
		}
	})
}

// writeCountingStore is an in-memory store that counts the writes persistGroup makes.
type writeCountingStore struct {
	*memorystore.Store
	saveState int
	storeSig  int
	storeLeaf int
}

func (s *writeCountingStore) SaveGroupState(ctx context.Context, groupID *group.ID, state []byte) error {
	s.saveState++
	return s.Store.SaveGroupState(ctx, groupID, state)
}

func (s *writeCountingStore) StoreSignatureKey(ctx context.Context, groupID *group.ID, key *ciphersuite.SignaturePrivateKey) error {
	s.storeSig++
	return s.Store.StoreSignatureKey(ctx, groupID, key)
}

func (s *writeCountingStore) StoreLeafEncryptionKey(ctx context.Context, groupID *group.ID, leafIndex group.LeafNodeIndex, key []byte) error {
	s.storeLeaf++
	return s.Store.StoreLeafEncryptionKey(ctx, groupID, leafIndex, key)
}

// reset zeroes the write counters.
func (s *writeCountingStore) reset() {
	s.saveState, s.storeSig, s.storeLeaf = 0, 0, 0
}

// wantStoreWrites fails the test unless the writes counted since the last reset are the expected ones.
func wantStoreWrites(t *testing.T, store *writeCountingStore, op string, state, sig, leaf int) {
	t.Helper()
	if store.saveState != state || store.storeSig != sig || store.storeLeaf != leaf {
		t.Fatalf("%s: SaveGroupState=%d StoreSignatureKey=%d StoreLeafEncryptionKey=%d, want %d, %d, %d",
			op, store.saveState, store.storeSig, store.storeLeaf, state, sig, leaf)
	}
}

// checkStoredLeafKey fails the test unless the leaf key in the store is the leaf key of the stored group state.
func checkStoredLeafKey(t *testing.T, store *writeCountingStore, groupID []byte) {
	t.Helper()
	ctx := context.Background()
	gid := group.NewGroupID(groupID)
	state, err := store.LoadGroupState(ctx, gid)
	if err != nil {
		t.Fatalf("LoadGroupState: %v", err)
	}
	g, err := group.UnmarshalGroupState(state)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	stored, err := store.LoadLeafEncryptionKey(ctx, gid, g.OwnLeafIndex())
	if err != nil {
		t.Fatalf("LoadLeafEncryptionKey: %v", err)
	}
	if !bytes.Equal(stored, g.MyLeafEncryptionKey()) {
		t.Fatalf("leaf key in the store differs from the leaf key of the stored group state")
	}
}

// expectDecryptedMessages fails the test unless receiver decrypts cts[i] to want[i] for every i.
func expectDecryptedMessages(ctx context.Context, t *testing.T, receiver *Client, groupID []byte, cts [][]byte, want []string) {
	t.Helper()
	for i, ct := range cts {
		rm, err := receiver.ReceiveMessage(ctx, groupID, ct)
		if err != nil {
			t.Fatalf("ReceiveMessage(%d): %v", i, err)
		}
		if string(rm.Plaintext) != want[i] {
			t.Fatalf("ReceiveMessage(%d) = %q, want %q", i, rm.Plaintext, want[i])
		}
	}
}

// TestPersistGroupWritesKeysOnlyWhenNeeded checks when persistGroup writes the signature key and the leaf key.
// The group state is saved by every operation, the signature key once per group entry, and the leaf key only
// when it changes or the entry has not written it yet. With the file store, each extra key write costs two
// fsyncs (file and directory).
func TestPersistGroupWritesKeysOnlyWhenNeeded(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	cases := []struct {
		name     string
		strategy CacheStrategy
	}{
		{"CacheNone", CacheNone},
		{"CacheAlways", CacheAlways},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			certDER, certKey := generateTestCertificate(t)
			store := &writeCountingStore{Store: memorystore.NewStore()}
			// The X.509 credential is part of the options so that a Client started over the same
			// store has the same signature key and can keep operating on the group.
			aliceOpts := []ClientOption{
				WithStorage(store, store),
				WithCacheStrategy(tc.strategy),
				WithX509Credential(certDER, certKey),
			}
			alice, err := NewClient([]byte("alice-persist"), cs, aliceOpts...)
			if err != nil {
				t.Fatalf("NewClient(alice): %v", err)
			}
			defer func() { _ = alice.Close() }()
			// bob also holds an X.509 credential. alice's LeafNode uses X.509, and RFC 9420 section 7.3 requires
			// every member to support the credential type of the LeafNode that a commit installs, so a Basic-only
			// bob would not support it.
			bobCertDER, bobCertKey := generateTestCertificate(t)
			bob, err := NewClient([]byte("bob-persist"), cs, WithCacheStrategy(tc.strategy), WithX509Credential(bobCertDER, bobCertKey))
			if err != nil {
				t.Fatalf("NewClient(bob): %v", err)
			}
			defer func() { _ = bob.Close() }()

			gid, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup: %v", err)
			}
			bobKP, err := bob.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			_, welcome, err := alice.InviteMember(ctx, gid, bobKP)
			if err != nil {
				t.Fatalf("InviteMember: %v", err)
			}
			if _, err := bob.JoinGroup(ctx, welcome); err != nil {
				t.Fatalf("JoinGroup: %v", err)
			}

			// Ten messages rewrite the group state and nothing else.
			store.reset()
			const msgs = 10
			cts := make([][]byte, 0, msgs)
			want := make([]string, 0, msgs)
			for i := 0; i < msgs; i++ {
				want = append(want, fmt.Sprintf("msg-%d", i))
				ct, err := alice.SendMessage(ctx, gid, []byte(want[i]))
				if err != nil {
					t.Fatalf("SendMessage(%d): %v", i, err)
				}
				cts = append(cts, ct)
			}
			wantStoreWrites(t, store, "10 SendMessage", msgs, 0, 0)
			expectDecryptedMessages(ctx, t, bob, gid, cts, want)

			// A commit rotates the leaf key, so the new key is written once, with the new state.
			store.reset()
			commit, err := alice.SelfUpdate(ctx, gid)
			if err != nil {
				t.Fatalf("SelfUpdate: %v", err)
			}
			wantStoreWrites(t, store, "SelfUpdate", 1, 0, 1)
			checkStoredLeafKey(t, store, gid)
			if err := bob.ProcessCommit(ctx, gid, commit); err != nil {
				t.Fatalf("bob.ProcessCommit(SelfUpdate): %v", err)
			}

			// A Client started over on the same store has no entries. Its first operation writes the
			// signature key and the leaf key once, the next ones do not, and the state stays correct.
			restarted, err := NewClient([]byte("alice-persist"), cs, aliceOpts...)
			if err != nil {
				t.Fatalf("NewClient(restarted): %v", err)
			}
			defer func() { _ = restarted.Close() }()
			store.reset()
			ct1, err := restarted.SendMessage(ctx, gid, []byte("after restart 1"))
			if err != nil {
				t.Fatalf("SendMessage after restart: %v", err)
			}
			wantStoreWrites(t, store, "first SendMessage after restart", 1, 1, 1)
			store.reset()
			ct2, err := restarted.SendMessage(ctx, gid, []byte("after restart 2"))
			if err != nil {
				t.Fatalf("second SendMessage after restart: %v", err)
			}
			wantStoreWrites(t, store, "second SendMessage after restart", 1, 0, 0)
			expectDecryptedMessages(ctx, t, bob, gid, [][]byte{ct1, ct2}, []string{"after restart 1", "after restart 2"})

			store.reset()
			commit2, err := restarted.SelfUpdate(ctx, gid)
			if err != nil {
				t.Fatalf("SelfUpdate after restart: %v", err)
			}
			wantStoreWrites(t, store, "SelfUpdate after restart", 1, 0, 1)
			checkStoredLeafKey(t, store, gid)
			if err := bob.ProcessCommit(ctx, gid, commit2); err != nil {
				t.Fatalf("bob.ProcessCommit(SelfUpdate after restart): %v", err)
			}
		})
	}
}

// persistGroup writes the keys first and the group state last. The state is the commit point of the epoch: a
// write that fails, or a context that is cancelled, before the state is saved leaves the stored epoch where it
// was, and the state is never saved ahead of the keys it needs. It used to save the state first, so SelfUpdate
// returned an error with no commit while the stored epoch had already advanced.
//
// The signature key is written once per entry, so the subtests that fail it first mark the entry as "signature
// key not stored", as the entry of a reloaded group is. A cancellation after the state is saved cannot turn into
// an error: the commit is durable and SelfUpdate returns it.

var errInjectedWrite = errors.New("injected store write failure")

// faultyStore is the in-memory store with minimal injection. It can fail StoreSignatureKey, fail
// StoreLeafEncryptionKey, cancel the context right after the first write that completes (cancelAfterFirst), or
// right after SaveGroupState (cancelAfterCommit). Each cancellation fires once. Everything else delegates.
type faultyStore struct {
	*memorystore.Store
	failSig           error
	failLeaf          error
	cancelAfterFirst  context.CancelFunc
	cancelAfterCommit context.CancelFunc
	saved             int
}

func (s *faultyStore) wrote() {
	if s.cancelAfterFirst != nil {
		cancel := s.cancelAfterFirst
		s.cancelAfterFirst = nil
		cancel()
	}
}

func (s *faultyStore) SaveGroupState(ctx context.Context, id *group.ID, state []byte) error {
	if err := s.Store.SaveGroupState(ctx, id, state); err != nil {
		return err
	}
	s.saved++
	if s.cancelAfterCommit != nil {
		cancel := s.cancelAfterCommit
		s.cancelAfterCommit = nil
		cancel()
	}
	s.wrote()
	return nil
}

func (s *faultyStore) StoreSignatureKey(ctx context.Context, id *group.ID, key *ciphersuite.SignaturePrivateKey) error {
	if s.failSig != nil {
		return s.failSig
	}
	if err := s.Store.StoreSignatureKey(ctx, id, key); err != nil {
		return err
	}
	s.wrote()
	return nil
}

func (s *faultyStore) StoreLeafEncryptionKey(ctx context.Context, id *group.ID, leaf group.LeafNodeIndex, key []byte) error {
	if s.failLeaf != nil {
		return s.failLeaf
	}
	if err := s.Store.StoreLeafEncryptionKey(ctx, id, leaf, key); err != nil {
		return err
	}
	s.wrote()
	return nil
}

// newFaultyPair has alice (with a store that can fail) and bob in a two-member group, in the same epoch.
func newFaultyPair(t *testing.T) (alice, bob *Client, st *faultyStore, gid []byte) {
	t.Helper()
	ctx := context.Background()
	st = &faultyStore{Store: memorystore.NewStore()}
	var err error
	if alice, err = NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, WithStorage(st, st)); err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	if bob, err = NewClient([]byte("bob"), ciphersuite.MLS128DHKEMP256); err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	if gid, err = alice.CreateGroup(ctx); err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	kp, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, gid, kp)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("JoinGroup: %v", err)
	}
	return alice, bob, st, gid
}

// forgetSignatureKeyWritten clears the mark that the signature key was written, as it is for the entry of a
// reloaded group, so the next persistGroup writes the signature key.
func forgetSignatureKeyWritten(t *testing.T, c *Client, gid []byte) {
	t.Helper()
	c.mu.Lock()
	entry := c.groupEntries[groupCacheKeyBytes(gid)]
	c.mu.Unlock()
	if entry == nil {
		t.Fatal("the group has no registered entry")
	}
	entry.mu.Lock()
	entry.sigKeyStored = false
	entry.mu.Unlock()
}

// storedEpochOf reads the stored epoch straight from the store, without the cache of the Client.
func storedEpochOf(t *testing.T, st *faultyStore, gid []byte) uint64 {
	t.Helper()
	raw, err := st.LoadGroupState(context.Background(), group.NewGroupID(gid))
	if err != nil {
		t.Fatalf("LoadGroupState: %v", err)
	}
	g, err := group.UnmarshalGroupState(raw)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	return g.Epoch().AsUint64()
}

// bobFollowsAlice has alice send a message in her current epoch and bob read it.
func bobFollowsAlice(ctx context.Context, alice, bob *Client, gid []byte) error {
	msg, err := alice.SendMessage(ctx, gid, []byte("follow-up"))
	if err != nil {
		return fmt.Errorf("alice SendMessage: %w", err)
	}
	if _, err := bob.ReceiveMessage(ctx, gid, msg); err != nil {
		return fmt.Errorf("bob ReceiveMessage: %w", err)
	}
	return nil
}

// TestSelfUpdateWithFailedWriteKeepsStoredEpoch checks that when SelfUpdate fails because a write failed, or
// the context was cancelled, before the state was saved, the stored epoch does not advance and bob can still
// follow alice. A cancellation after the state was saved does not fail SelfUpdate.
func TestSelfUpdateWithFailedWriteKeepsStoredEpoch(t *testing.T) {
	ctx := context.Background()

	requireRefused := func(t *testing.T, alice, bob *Client, st *faultyStore, gid []byte, pre uint64, err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("SelfUpdate = %v, want %v", err, want)
		}
		if post := storedEpochOf(t, st, gid); post != pre {
			t.Errorf("SelfUpdate failed without a commit, but the stored epoch moved from %d to %d", pre, post)
		}
		if ferr := bobFollowsAlice(ctx, alice, bob, gid); ferr != nil {
			t.Errorf("bob cannot follow alice after the failure: %v", ferr)
		}
	}

	t.Run("no failure", func(t *testing.T) {
		alice, bob, st, gid := newFaultyPair(t)
		pre := storedEpochOf(t, st, gid)
		commit, err := alice.SelfUpdate(ctx, gid)
		if err != nil {
			t.Fatalf("SelfUpdate: %v", err)
		}
		if post := storedEpochOf(t, st, gid); post != pre+1 {
			t.Fatalf("stored epoch after SelfUpdate = %d, want %d", post, pre+1)
		}
		if err := bob.ProcessCommit(ctx, gid, commit); err != nil {
			t.Fatalf("bob ProcessCommit: %v", err)
		}
		if err := bobFollowsAlice(ctx, alice, bob, gid); err != nil {
			t.Fatalf("bob cannot follow alice: %v", err)
		}
	})

	t.Run("StoreSignatureKey fails", func(t *testing.T) {
		alice, bob, st, gid := newFaultyPair(t)
		pre := storedEpochOf(t, st, gid)
		forgetSignatureKeyWritten(t, alice, gid)
		st.failSig = errInjectedWrite
		_, err := alice.SelfUpdate(ctx, gid)
		st.failSig = nil
		requireRefused(t, alice, bob, st, gid, pre, err, errInjectedWrite)
	})

	t.Run("StoreLeafEncryptionKey fails", func(t *testing.T) {
		alice, bob, st, gid := newFaultyPair(t)
		pre := storedEpochOf(t, st, gid)
		st.failLeaf = errInjectedWrite
		_, err := alice.SelfUpdate(ctx, gid)
		st.failLeaf = nil
		requireRefused(t, alice, bob, st, gid, pre, err, errInjectedWrite)
	})

	t.Run("context cancelled after the first write", func(t *testing.T) {
		alice, bob, st, gid := newFaultyPair(t)
		pre := storedEpochOf(t, st, gid)
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		st.cancelAfterFirst = cancel
		_, err := alice.SelfUpdate(cctx, gid)
		st.cancelAfterFirst = nil
		requireRefused(t, alice, bob, st, gid, pre, err, context.Canceled)
	})

	t.Run("context cancelled after the commit is saved", func(t *testing.T) {
		alice, bob, st, gid := newFaultyPair(t)
		pre := storedEpochOf(t, st, gid)
		cctx, cancel := context.WithCancel(ctx)
		defer cancel()
		st.cancelAfterCommit = cancel
		commit, err := alice.SelfUpdate(cctx, gid)
		st.cancelAfterCommit = nil
		if err != nil {
			t.Fatalf("SelfUpdate with the cancellation after the durable commit = %v, want the commit", err)
		}
		if post := storedEpochOf(t, st, gid); post != pre+1 {
			t.Fatalf("stored epoch = %d, want %d", post, pre+1)
		}
		if err := bob.ProcessCommit(ctx, gid, commit); err != nil {
			t.Fatalf("bob ProcessCommit: %v", err)
		}
		if err := bobFollowsAlice(ctx, alice, bob, gid); err != nil {
			t.Fatalf("bob cannot follow alice: %v", err)
		}
	})
}

// TestFailedCreateGroupLeavesNoEntry checks that when the save of a new group fails, CreateGroup returns the
// error, the Client keeps no entry for the group, and no state was saved: the keys are written first.
func TestFailedCreateGroupLeavesNoEntry(t *testing.T) {
	ctx := context.Background()
	st := &faultyStore{Store: memorystore.NewStore()}
	alice, err := NewClient([]byte("alice"), ciphersuite.MLS128DHKEMP256, WithStorage(st, st))
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	st.failSig = errInjectedWrite
	_, err = alice.CreateGroup(ctx)
	st.failSig = nil
	if !errors.Is(err, errInjectedWrite) {
		t.Fatalf("CreateGroup = %v, want the injected failure", err)
	}
	alice.mu.Lock()
	n := len(alice.groupEntries)
	alice.mu.Unlock()
	if n != 0 {
		t.Fatalf("len(groupEntries) = %d after a failed CreateGroup, want 0", n)
	}
	if st.saved != 0 {
		t.Fatalf("group states saved after a failed CreateGroup = %d, want 0", st.saved)
	}
}

// stalledStoreProbeLimit is how long the tests wait for Epoch to answer while a store write is stalled. When
// nothing holds a lock across the write, the answer comes in microseconds.
const stalledStoreProbeLimit = time.Second

// stallingStore wraps the in-memory store. While armed, the next SaveGroupState stops until unblock is called.
// The wait happens before the call is delegated to the store, so it holds no lock of the store or of the Client.
type stallingStore struct {
	*memorystore.Store
	armed     atomic.Bool
	entered   chan struct{}
	release   chan struct{}
	enterOnce sync.Once
	relOnce   sync.Once
}

func newStallingStore() *stallingStore {
	return &stallingStore{
		Store:   memorystore.NewStore(),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (s *stallingStore) SaveGroupState(ctx context.Context, id *group.ID, state []byte) error {
	if s.armed.Load() {
		s.enterOnce.Do(func() { close(s.entered) })
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.Store.SaveGroupState(ctx, id, state)
}

func (s *stallingStore) unblock() {
	s.relOnce.Do(func() { close(s.release) })
}

func newStalledStoreClient(t *testing.T, name string, st *stallingStore) *Client {
	t.Helper()
	c, err := NewClient([]byte(name), ciphersuite.MLS128DHKEMP256, WithStorage(st, st))
	if err != nil {
		t.Fatalf("NewClient(%s): %v", name, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// probeWhileWriteStalls arms the store, runs op (an operation of c that writes to the store) and, with that write
// stalled, calls Epoch on probeGID, a different group of the same client. It reports whether Epoch stayed
// blocked until the store was released, and the error of Epoch. It fails the test when op fails or its write
// never reaches the store.
func probeWhileWriteStalls(t *testing.T, st *stallingStore, c *Client, probeGID []byte, op func() error) (blocked bool, probeErr error) {
	t.Helper()
	ctx := context.Background()
	st.armed.Store(true)
	opDone := make(chan error, 1)
	go func() { opDone <- op() }()
	select {
	case <-st.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the write never reached the stalled store")
	}

	probe := make(chan error, 1)
	go func() {
		_, err := c.Epoch(ctx, probeGID)
		probe <- err
	}()
	select {
	case probeErr = <-probe:
	case <-time.After(stalledStoreProbeLimit):
		blocked = true
	}
	st.unblock()
	if blocked {
		select {
		case probeErr = <-probe:
		case <-time.After(5 * time.Second):
			t.Fatal("Epoch is still blocked after the store was released")
		}
	}
	select {
	case err := <-opDone:
		if err != nil {
			t.Fatalf("the stalled operation failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the stalled operation did not finish after the store was released")
	}
	return blocked, probeErr
}

// TestStalledStoreWriteDoesNotBlockOtherGroups checks that a store write of an operation that creates or joins a
// group does not hold the lock of the Client, so Epoch of an unrelated group still answers while the write is
// stalled, as the per-group locks promise. CreateGroup, CreateGroupWithExtensions, JoinGroup and ExternalJoin
// used to save the group with the lock of the Client held. SendMessage, which saves under the lock of its own
// group, is the control.
func TestStalledStoreWriteDoesNotBlockOtherGroups(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		// run prepares the client and returns the unrelated group and the stalled operation.
		run func(t *testing.T, st *stallingStore) (c *Client, probeGID []byte, op func() error)
	}{
		{"CreateGroup", func(t *testing.T, st *stallingStore) (*Client, []byte, func() error) {
			alice := newStalledStoreClient(t, "alice", st)
			g1, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup(g1): %v", err)
			}
			return alice, g1, func() error { _, err := alice.CreateGroup(ctx); return err }
		}},
		{"CreateGroupWithExtensions", func(t *testing.T, st *stallingStore) (*Client, []byte, func() error) {
			alice := newStalledStoreClient(t, "alice", st)
			g1, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup(g1): %v", err)
			}
			kp, err := alice.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("FreshKeyPackageBytes: %v", err)
			}
			return alice, g1, func() error {
				_, err := alice.CreateGroupWithExtensions(ctx, []byte("group-with-extensions"), kp, nil)
				return err
			}
		}},
		{"JoinGroup", func(t *testing.T, st *stallingStore) (*Client, []byte, func() error) {
			alice := newStalledStoreClient(t, "alice", newStallingStore())
			gid, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("alice CreateGroup: %v", err)
			}
			bob := newStalledStoreClient(t, "bob", st)
			g1, err := bob.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("bob CreateGroup(g1): %v", err)
			}
			kp, err := bob.FreshKeyPackageBytes(ctx)
			if err != nil {
				t.Fatalf("bob FreshKeyPackageBytes: %v", err)
			}
			_, welcome, err := alice.InviteMember(ctx, gid, kp)
			if err != nil {
				t.Fatalf("alice InviteMember: %v", err)
			}
			return bob, g1, func() error { _, err := bob.JoinGroup(ctx, welcome); return err }
		}},
		{"ExternalJoin", func(t *testing.T, st *stallingStore) (*Client, []byte, func() error) {
			alice := newStalledStoreClient(t, "alice", newStallingStore())
			gid, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("alice CreateGroup: %v", err)
			}
			gi, err := alice.GroupInfo(ctx, gid)
			if err != nil {
				t.Fatalf("alice GroupInfo: %v", err)
			}
			bob := newStalledStoreClient(t, "bob", st)
			g1, err := bob.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("bob CreateGroup(g1): %v", err)
			}
			return bob, g1, func() error { _, _, err := bob.ExternalJoin(ctx, gi); return err }
		}},
		{"SendMessage in another group (control)", func(t *testing.T, st *stallingStore) (*Client, []byte, func() error) {
			alice := newStalledStoreClient(t, "alice", st)
			g1, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup(g1): %v", err)
			}
			g2, err := alice.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup(g2): %v", err)
			}
			return alice, g1, func() error { _, err := alice.SendMessage(ctx, g2, []byte("control")); return err }
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newStallingStore()
			defer st.unblock()
			c, probeGID, op := tc.run(t, st)
			blocked, probeErr := probeWhileWriteStalls(t, st, c, probeGID, op)
			if probeErr != nil {
				t.Fatalf("Epoch of the other group: %v", probeErr)
			}
			if blocked {
				t.Fatalf("Epoch of another group did not answer within %v while the write was stalled", stalledStoreProbeLimit)
			}
		})
	}
}

// TestCloseWaitsForStalledCreate checks that Close waits for the store write of a CreateGroup that is stalled, and
// does not return before it. When the write is released, the creation completes, the group is stored, and only
// then does Close return nil.
func TestCloseWaitsForStalledCreate(t *testing.T) {
	ctx := context.Background()
	st := newStallingStore()
	defer st.unblock()
	alice := newStalledStoreClient(t, "alice", st)

	st.armed.Store(true)
	type created struct {
		gid []byte
		err error
	}
	createDone := make(chan created, 1)
	go func() {
		gid, err := alice.CreateGroup(ctx)
		createDone <- created{gid, err}
	}()
	select {
	case <-st.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the write of CreateGroup never reached the stalled store")
	}

	closeDone := make(chan error, 1)
	go func() { closeDone <- alice.Close() }()
	select {
	case err := <-closeDone:
		t.Fatalf("Close returned with the write of CreateGroup in progress (err=%v)", err)
	case <-time.After(300 * time.Millisecond):
	}

	st.unblock()
	res := <-createDone
	if res.err != nil {
		t.Fatalf("CreateGroup with Close waiting: %v", res.err)
	}
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("Close: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return after the write finished")
	}
	if _, err := st.LoadGroupState(ctx, group.NewGroupID(res.gid)); err != nil {
		t.Fatalf("the created group was not stored: %v", err)
	}
}

// TestStoreNotFoundErrorsMatchGroupSentinel checks that the not-found errors of the memory and file stores
// match group.ErrGroupStateNotFound, which the Client uses to tell a free group ID from a store failure.
// The mlstest store is checked in its own package.
func TestStoreNotFoundErrorsMatchGroupSentinel(t *testing.T) {
	ctx := context.Background()
	fs, err := filestore.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("filestore.NewStore: %v", err)
	}
	stores := []struct {
		name  string
		store group.GroupStorage
	}{
		{"memory", memorystore.NewStore()},
		{"file", fs},
	}
	missing := group.NewGroupID([]byte("missing-group"))
	for _, s := range stores {
		_, err := s.store.LoadGroupState(ctx, missing)
		if !errors.Is(err, group.ErrGroupStateNotFound) {
			t.Errorf("%s: LoadGroupState(missing group) = %v, want an error matching group.ErrGroupStateNotFound", s.name, err)
		}
	}
}

// opaqueNotFoundStore reports a missing group with its own error instead of group.ErrGroupStateNotFound.
type opaqueNotFoundStore struct {
	*memorystore.Store
}

func (s opaqueNotFoundStore) LoadGroupState(ctx context.Context, groupID *group.ID) ([]byte, error) {
	state, err := s.Store.LoadGroupState(ctx, groupID)
	if errors.Is(err, group.ErrGroupStateNotFound) {
		return nil, errors.New("opaque store: nothing here")
	}
	return state, err
}

// emptyStateStore reports a missing group as no state and no error.
type emptyStateStore struct {
	*memorystore.Store
}

func (s emptyStateStore) LoadGroupState(ctx context.Context, groupID *group.ID) ([]byte, error) {
	state, err := s.Store.LoadGroupState(ctx, groupID)
	if errors.Is(err, group.ErrGroupStateNotFound) {
		return nil, nil
	}
	return state, err
}

// TestStoreWithoutNotFoundContractFailsClosed checks that a store that does not report a missing group with
// group.ErrGroupStateNotFound cannot show that a group ID is free, so CreateGroup fails with the store-contract
// error instead of risking an overwrite, and not with a misleading ErrGroupExists.
func TestStoreWithoutNotFoundContractFailsClosed(t *testing.T) {
	cases := []struct {
		name  string
		store group.GroupStorage
		keys  group.KeyStore
	}{
		{"other error", opaqueNotFoundStore{memorystore.NewStore()}, memorystore.NewStore()},
		{"no state and no error", emptyStateStore{memorystore.NewStore()}, memorystore.NewStore()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newGroupIDTestClient(t, "alice", WithStorage(tc.store, tc.keys))
			_, err := c.CreateGroup(context.Background())
			if err == nil {
				t.Fatal("CreateGroup succeeded with a store that does not follow the not-found contract")
			}
			if errors.Is(err, ErrGroupExists) || !strings.Contains(err.Error(), "group.ErrGroupStateNotFound") {
				t.Fatalf("CreateGroup = %v, want the store-contract error", err)
			}
		})
	}
}

// joinTwoGroups makes bob a member, on the given storage, of two groups created by alice1 and
// alice2. It returns bob and the IDs of both groups.
func joinTwoGroups(t *testing.T, gs group.GroupStorage, ks group.KeyStore) (bob *Client, gid1, gid2 []byte) {
	t.Helper()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMX25519
	var err error
	bob, err = NewClient([]byte("bob"), cs, WithStorage(gs, ks))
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
	gid1 = join("alice1")
	gid2 = join("alice2")
	return bob, gid1, gid2
}

// hasIdentity reports whether one of the members has the given identity.
func hasIdentity(members []MemberInfo, identity string) bool {
	for _, m := range members {
		if string(m.Identity) == identity {
			return true
		}
	}
	return false
}

// identitiesOf returns the identities of the members, for error messages.
func identitiesOf(members []MemberInfo) []string {
	ids := make([]string, 0, len(members))
	for _, m := range members {
		ids = append(ids, string(m.Identity))
	}
	return ids
}

// sealLegacyBlob seals state in the layout that EncryptedStore wrote before blobs named their group: nonce ||
// AES-GCM(state) with no AAD. Such a blob names no group, so nothing binds it to the group whose key holds it.
func sealLegacyBlob(t *testing.T, key, state []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return append(nonce, gcm.Seal(nil, nonce, state, nil)...)
}

// TestClientRefusesLegacyBlobOfAnotherGroup checks that the Client refuses the state of another group.
// EncryptedStore decrypts a legacy blob under any group ID, so the state of gid2 copied under the key of gid1 is
// returned as if it were gid1's. The Client refuses it, because the state names gid2. Control: gid2 still loads
// from its own state.
func TestClientRefusesLegacyBlobOfAnotherGroup(t *testing.T) {
	ctx := context.Background()
	key := bytes.Repeat([]byte{0x5A}, 32)
	inner := memorystore.NewStore()
	enc, err := storage.NewEncryptedStore(inner, key)
	if err != nil {
		t.Fatalf("NewEncryptedStore: %v", err)
	}
	bob, gid1, gid2 := joinTwoGroups(t, enc, inner)

	state2, err := enc.LoadGroupState(ctx, group.NewGroupID(gid2))
	if err != nil {
		t.Fatalf("LoadGroupState(gid2): %v", err)
	}
	if err := inner.SaveGroupState(ctx, group.NewGroupID(gid1), sealLegacyBlob(t, key, state2)); err != nil {
		t.Fatalf("SaveGroupState(legacy copy): %v", err)
	}
	if _, err := bob.ListMembers(ctx, gid1); !errors.Is(err, errStateGroupMismatch) {
		t.Errorf("ListMembers(gid1) with a legacy blob of gid2 = %v, want errStateGroupMismatch", err)
	}
	if _, err := bob.Epoch(ctx, gid1); !errors.Is(err, errStateGroupMismatch) {
		t.Errorf("Epoch(gid1) with a legacy blob of gid2 = %v, want errStateGroupMismatch", err)
	}
	members, err := bob.ListMembers(ctx, gid2)
	if err != nil {
		t.Fatalf("ListMembers(gid2) = %v, want nil", err)
	}
	if !hasIdentity(members, "alice2") {
		t.Errorf("ListMembers(gid2) = %v, want alice2 among the members", identitiesOf(members))
	}
}

// TestRefusedStateIsNotCached checks that a refused state does not stay in the cache. A Client without
// entries, as after a restart, uses CacheAlways. It refuses the state of gid2 stored under gid1 on every attempt,
// and once gid1's own state is stored again it serves gid1 from that state. Control: gid2 loads normally in the
// same Client.
func TestRefusedStateIsNotCached(t *testing.T) {
	ctx := context.Background()
	store := memorystore.NewStore()
	_, gid1, gid2 := joinTwoGroups(t, store, store)

	own1, err := store.LoadGroupState(ctx, group.NewGroupID(gid1))
	if err != nil {
		t.Fatalf("LoadGroupState(gid1): %v", err)
	}
	own1 = cloneBytes(own1)
	state2, err := store.LoadGroupState(ctx, group.NewGroupID(gid2))
	if err != nil {
		t.Fatalf("LoadGroupState(gid2): %v", err)
	}
	if err := store.SaveGroupState(ctx, group.NewGroupID(gid1), cloneBytes(state2)); err != nil {
		t.Fatalf("SaveGroupState(swap): %v", err)
	}

	cold, err := NewClient([]byte("bob"), ciphersuite.MLS128DHKEMX25519, WithStorage(store, store), WithCacheStrategy(CacheAlways))
	if err != nil {
		t.Fatalf("NewClient(cold): %v", err)
	}
	t.Cleanup(func() { _ = cold.Close() })

	if _, err := cold.ListMembers(ctx, gid2); err != nil {
		t.Fatalf("ListMembers(gid2) = %v, want nil", err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		if _, err := cold.ListMembers(ctx, gid1); !errors.Is(err, errStateGroupMismatch) {
			t.Fatalf("attempt %d: ListMembers(gid1) = %v, want errStateGroupMismatch", attempt, err)
		}
	}
	if err := store.SaveGroupState(ctx, group.NewGroupID(gid1), own1); err != nil {
		t.Fatalf("SaveGroupState(restore): %v", err)
	}
	members, err := cold.ListMembers(ctx, gid1)
	if err != nil {
		t.Fatalf("ListMembers(gid1) after restoring its state = %v, want nil", err)
	}
	if !hasIdentity(members, "alice1") || hasIdentity(members, "alice2") {
		t.Errorf("ListMembers(gid1) = %v, want the members of gid1 (alice1, not alice2)", identitiesOf(members))
	}
}
