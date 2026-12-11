//go:build diagnostics

package mls

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/group"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

// Additional diagnostics for valid Client flows: leaving, removal, rejoining and
// message delivery.

// newValidClientPair creates a two-member group of alice and bob, with bob on an in-memory store and the given
// cache strategy.
func newValidClientPair(t *testing.T, strategy CacheStrategy) (alice, bob *Client, gid []byte) {
	t.Helper()
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMX25519
	var err error
	alice, err = NewClient([]byte("alice"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bobStore := memorystore.NewStore()
	bob, err = NewClient([]byte("bob"), cs, WithStorage(bobStore, bobStore), WithCacheStrategy(strategy))
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	t.Cleanup(func() {
		_ = alice.Close()
		_ = bob.Close()
	})
	gid, err = alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	kp, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, w, err := alice.InviteMember(ctx, gid, kp)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err := bob.JoinGroup(ctx, w); err != nil {
		t.Fatalf("JoinGroup: %v", err)
	}
	return alice, bob, gid
}

// TestInOrderDeliveryWithCacheNone checks that legitimate messages delivered in order with CacheNone are each
// accepted once.
func TestInOrderDeliveryWithCacheNone(t *testing.T) {
	ctx := context.Background()
	alice, bob, gid := newValidClientPair(t, CacheNone)
	for i := 0; i < 20; i++ {
		ct, err := alice.SendMessage(ctx, gid, []byte{byte(i)})
		if err != nil {
			t.Fatalf("SendMessage(%d): %v", i, err)
		}
		msg, err := bob.ReceiveMessage(ctx, gid, ct)
		if err != nil {
			t.Fatalf("ReceiveMessage(%d): %v", i, err)
		}
		if len(msg.Plaintext) != 1 || msg.Plaintext[0] != byte(i) {
			t.Fatalf("ReceiveMessage(%d) plaintext = %v", i, msg.Plaintext)
		}
	}
}

// TestOutOfOrderDeliveryWithCacheAlways checks that legitimate messages delivered out of order with
// CacheAlways, the last one first, are each accepted once.
func TestOutOfOrderDeliveryWithCacheAlways(t *testing.T) {
	ctx := context.Background()
	alice, bob, gid := newValidClientPair(t, CacheAlways)
	const n = 20
	cts := make([][]byte, n)
	for i := range cts {
		ct, err := alice.SendMessage(ctx, gid, []byte{byte(i)})
		if err != nil {
			t.Fatalf("SendMessage(%d): %v", i, err)
		}
		cts[i] = ct
	}
	order := append([]int{n - 1}, make([]int, 0, n-1)...)
	for i := 0; i < n-1; i++ {
		order = append(order, i)
	}
	for _, i := range order {
		msg, err := bob.ReceiveMessage(ctx, gid, cts[i])
		if err != nil {
			t.Fatalf("out-of-order ReceiveMessage(%d): %v", i, err)
		}
		if len(msg.Plaintext) != 1 || msg.Plaintext[0] != byte(i) {
			t.Fatalf("out-of-order ReceiveMessage(%d) plaintext = %v", i, msg.Plaintext)
		}
	}
}

// TestOtherMembersProcessLeaveProposal checks that alice processes the leave proposal of bob and commits it.
func TestOtherMembersProcessLeaveProposal(t *testing.T) {
	ctx := context.Background()
	alice, bob, gid := newValidClientPair(t, CacheNone)
	proposal, err := bob.LeaveGroup(ctx, gid)
	if err != nil {
		t.Fatalf("LeaveGroup: %v", err)
	}
	if err := alice.ProcessPublicMessage(ctx, gid, proposal); err != nil {
		t.Fatalf("alice.ProcessPublicMessage(bob leave proposal): %v", err)
	}
	if _, _, err := alice.CommitPendingProposals(ctx, gid); err != nil {
		t.Fatalf("alice.CommitPendingProposals(bob leave): %v", err)
	}
}

// TestRejoinAfterLeave checks that bob can join again with a new Welcome after leaving the group and alice
// committing his leave proposal.
func TestRejoinAfterLeave(t *testing.T) {
	ctx := context.Background()
	alice, bob, gid := newValidClientPair(t, CacheNone)
	proposal, err := bob.LeaveGroup(ctx, gid)
	if err != nil {
		t.Fatalf("LeaveGroup: %v", err)
	}
	if err := alice.ProcessPublicMessage(ctx, gid, proposal); err != nil {
		t.Fatalf("alice.ProcessPublicMessage(bob leave proposal): %v", err)
	}
	if _, _, err := alice.CommitPendingProposals(ctx, gid); err != nil {
		t.Fatalf("alice.CommitPendingProposals(bob leave): %v", err)
	}
	kp, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, w, err := alice.InviteMember(ctx, gid, kp)
	if err != nil {
		t.Fatalf("InviteMember(rejoin): %v", err)
	}
	if _, err := bob.JoinGroup(ctx, w); err != nil {
		t.Fatalf("JoinGroup(rejoin): %v", err)
	}
	ct, err := alice.SendMessage(ctx, gid, []byte("welcome back"))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if _, err := bob.ReceiveMessage(ctx, gid, ct); err != nil {
		t.Fatalf("ReceiveMessage after rejoin: %v", err)
	}
}

// TestRejoinAfterRemoval checks that bob can join again with a new Welcome after being removed.
func TestRejoinAfterRemoval(t *testing.T) {
	ctx := context.Background()
	alice, bob, gid := newValidClientPair(t, CacheNone)
	commit, err := alice.RemoveMember(ctx, gid, []byte("bob"))
	if err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if err := bob.ProcessCommit(ctx, gid, commit); err == nil {
		t.Fatalf("bob.ProcessCommit(remove bob) returned nil; want a removal result")
	}
	kp, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	_, w, err := alice.InviteMember(ctx, gid, kp)
	if err != nil {
		t.Fatalf("InviteMember(rejoin): %v", err)
	}
	if _, err := bob.JoinGroup(ctx, w); err != nil {
		t.Fatalf("JoinGroup(rejoin after removal): %v", err)
	}
}

// Additional diagnostics for the local group state of the Client.

// keyWriteCountingStore counts the signature key and leaf key writes of the wrapped memory store. With failLeaf
// set, the next StoreLeafEncryptionKey fails once.
type keyWriteCountingStore struct {
	*memorystore.Store
	mu         sync.Mutex
	sigWrites  int
	leafWrites int
	failLeaf   bool
}

func (s *keyWriteCountingStore) StoreSignatureKey(ctx context.Context, groupID *group.ID, key *ciphersuite.SignaturePrivateKey) error {
	s.mu.Lock()
	s.sigWrites++
	s.mu.Unlock()
	return s.Store.StoreSignatureKey(ctx, groupID, key)
}

func (s *keyWriteCountingStore) StoreLeafEncryptionKey(ctx context.Context, groupID *group.ID, leafIndex group.LeafNodeIndex, key []byte) error {
	s.mu.Lock()
	s.leafWrites++
	fail := s.failLeaf
	s.failLeaf = false
	s.mu.Unlock()
	if fail {
		return errors.New("test: injected leaf key write failure")
	}
	return s.Store.StoreLeafEncryptionKey(ctx, groupID, leafIndex, key)
}

func (s *keyWriteCountingStore) counts() (sig, leaf int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sigWrites, s.leafWrites
}

// stateDeleteFailingStore fails DeleteGroupState and leaves the rest of the store unchanged.
type stateDeleteFailingStore struct {
	*memorystore.Store
}

func (stateDeleteFailingStore) DeleteGroupState(context.Context, *group.ID) error {
	return errors.New("test: injected group state delete failure")
}

// newThreeMemberClientGroup creates alice (leaf 0), bob (leaf 1, with bobStore) and carol (leaf 2) in one group.
func newThreeMemberClientGroup(t *testing.T, bobStore clientTestStore) (alice, bob, carol *Client, gid []byte) {
	t.Helper()
	ctx := context.Background()
	alice, bob, gid = newTwoMemberClientGroup(t, bobStore, CacheNone)
	var err error
	carol, err = NewClient([]byte("carol"), ciphersuite.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("NewClient(carol): %v", err)
	}
	t.Cleanup(func() { _ = carol.Close() })
	carolKP, err := carol.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(carol): %v", err)
	}
	commit, welcome, err := alice.InviteMember(ctx, gid, carolKP)
	if err != nil {
		t.Fatalf("InviteMember(carol): %v", err)
	}
	if err := bob.ProcessCommit(ctx, gid, commit); err != nil {
		t.Fatalf("bob ProcessCommit(invite carol): %v", err)
	}
	if _, err := carol.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("carol JoinGroup: %v", err)
	}
	return alice, bob, carol, gid
}

// TestRemovalWithPathReportsRemovedFromGroup checks that a commit that only removes bob, with a path, reports
// ErrRemovedFromGroup to bob.
func TestRemovalWithPathReportsRemovedFromGroup(t *testing.T) {
	ctx := context.Background()
	alice, bob, carol, gid := newThreeMemberClientGroup(t, memorystore.NewStore())
	_ = carol
	commit, err := alice.RemoveMember(ctx, gid, []byte("bob"))
	if err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	if err := bob.ProcessCommit(ctx, gid, commit); !errors.Is(err, ErrRemovedFromGroup) {
		t.Fatalf("ProcessCommit(remove only) = %v, want ErrRemovedFromGroup", err)
	}
	if _, err := bob.Epoch(ctx, gid); !errors.Is(err, ErrGroupNotFound) {
		t.Fatalf("bob keeps group state after removal: Epoch err = %v", err)
	}
}

// TestRemovalWithRefilledLeafReportsRemovedFromGroup checks that bob is reported as removed when the same
// commit removes him and adds dave into his blanked leaf, so his leaf is no longer the blank one.
func TestRemovalWithRefilledLeafReportsRemovedFromGroup(t *testing.T) {
	ctx := context.Background()
	alice, bob, _, gid := newThreeMemberClientGroup(t, memorystore.NewStore())
	dave, err := NewClient([]byte("dave"), ciphersuite.MLS128DHKEMX25519)
	if err != nil {
		t.Fatalf("NewClient(dave): %v", err)
	}
	t.Cleanup(func() { _ = dave.Close() })
	daveKP, err := dave.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(dave): %v", err)
	}
	if _, err := alice.ProposeRemoveMember(ctx, gid, []byte("bob")); err != nil {
		t.Fatalf("ProposeRemoveMember(bob): %v", err)
	}
	if _, err := alice.ProposeAddMember(ctx, gid, daveKP); err != nil {
		t.Fatalf("ProposeAddMember(dave): %v", err)
	}
	commit, _, err := alice.CommitPendingProposals(ctx, gid)
	if err != nil {
		t.Fatalf("CommitPendingProposals(remove bob + add dave): %v", err)
	}
	err = bob.ProcessCommit(ctx, gid, commit)
	if !errors.Is(err, ErrRemovedFromGroup) {
		t.Errorf("ProcessCommit(remove bob + add dave in one commit) = %v; want ErrRemovedFromGroup (bob's leaf was refilled)", err)
	}
	if _, e := bob.Epoch(ctx, gid); !errors.Is(e, ErrGroupNotFound) {
		t.Errorf("bob still holds the group after being removed (Epoch err = %v); its state and leaf keys were not forgotten", e)
	}
}

// TestRemovedMemberCannotSendWhenStateDeletionFails checks that a removed member cannot keep sending when its
// group state cannot be deleted.
func TestRemovedMemberCannotSendWhenStateDeletionFails(t *testing.T) {
	ctx := context.Background()
	bobStore := stateDeleteFailingStore{Store: memorystore.NewStore()}
	alice, bob, gid := newTwoMemberClientGroup(t, bobStore, CacheNone)
	commit, err := alice.RemoveMember(ctx, gid, []byte("bob"))
	if err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}
	err = bob.ProcessCommit(ctx, gid, commit)
	if !errors.Is(err, ErrRemovedFromGroup) {
		t.Fatalf("ProcessCommit(remove bob) = %v, want an error wrapping ErrRemovedFromGroup", err)
	}
	if _, sendErr := bob.SendMessage(ctx, gid, []byte("after removal")); sendErr == nil {
		t.Errorf("SendMessage succeeded after removal whose state deletion failed; the removed member keeps operating the group")
	}
}

// TestLeaveProposalIsKeptWhenLeafKeyDeletionFails checks that the leave proposal is not lost when the leaf keys
// cannot be deleted after the group state is gone.
func TestLeaveProposalIsKeptWhenLeafKeyDeletionFails(t *testing.T) {
	ctx := context.Background()
	bobStore := failingLeafKeyDeleteStore{Store: memorystore.NewStore(), err: errors.New("test: injected leaf delete failure")}
	_, bob, gid := newTwoMemberClientGroup(t, bobStore, CacheNone)
	proposal, err := bob.LeaveGroup(ctx, gid)
	t.Logf("LeaveGroup: err=%v proposalLen=%d", err, len(proposal))
	if len(proposal) == 0 {
		_, e := bob.Epoch(ctx, gid)
		t.Errorf("LeaveGroup returned no proposal (err=%v); local group state is already gone (Epoch err=%v), so the leave proposal is lost and cannot be retried", err, e)
	}
}

// TestClientPlainStoreDoesNotLoadStateOfAnotherGroup checks that, with a plain store, the state of another
// group copied under a group's key is not loaded as that group.
func TestClientPlainStoreDoesNotLoadStateOfAnotherGroup(t *testing.T) {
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
	members, err := bob.ListMembers(ctx, gid1)
	if err != nil {
		t.Logf("ListMembers(gid1) after swap: err=%v (refused as expected)", err)
		return
	}
	for _, m := range members {
		if string(m.Identity) == "alice2" {
			t.Errorf("ListMembers(gid1) returned alice2, a member of gid2: the state of gid2 was loaded under gid1 without error")
		}
	}
}

// TestSendingMemberWritesKeysOncePerEntry checks that a member that only sends does not rewrite the signature
// key or the leaf key.
func TestSendingMemberWritesKeysOncePerEntry(t *testing.T) {
	ctx := context.Background()
	st := &keyWriteCountingStore{Store: memorystore.NewStore()}
	_, bob, gid := newTwoMemberClientGroup(t, st, CacheNone)
	if sig, leaf := st.counts(); sig != 1 || leaf != 1 {
		t.Fatalf("after join: sig writes=%d leaf writes=%d, want 1 and 1", sig, leaf)
	}
	for i := 0; i < 5; i++ {
		if _, err := bob.SendMessage(ctx, gid, []byte("m")); err != nil {
			t.Fatalf("SendMessage %d: %v", i, err)
		}
	}
	if sig, leaf := st.counts(); sig != 1 || leaf != 1 {
		t.Errorf("after 5 sends: sig writes=%d leaf writes=%d, want 1 and 1", sig, leaf)
	}
}

// TestLeafKeyRewrittenAfterFailedWrite checks that a failed leaf key write does not advance the record of what
// was persisted, so the next operation writes the new leaf key again.
func TestLeafKeyRewrittenAfterFailedWrite(t *testing.T) {
	ctx := context.Background()
	st := &keyWriteCountingStore{Store: memorystore.NewStore()}
	alice, bob, gid := newTwoMemberClientGroup(t, st, CacheNone)
	_ = alice

	st.mu.Lock()
	st.failLeaf = true
	st.mu.Unlock()
	if _, err := bob.SelfUpdate(ctx, gid); err == nil {
		t.Fatalf("SelfUpdate did not hit the injected leaf key write failure; test is not exercising the failed write")
	}
	if _, err := bob.SendMessage(ctx, gid, []byte("after failure")); err != nil {
		t.Fatalf("SendMessage after failed write: %v", err)
	}

	gidObj := group.NewGroupID(gid)
	stateBytes, err := st.LoadGroupState(ctx, gidObj)
	if err != nil {
		t.Fatalf("LoadGroupState: %v", err)
	}
	g, err := group.UnmarshalGroupState(stateBytes)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	stored, err := st.LoadLeafEncryptionKey(ctx, gidObj, g.OwnLeafIndex())
	if err != nil {
		t.Fatalf("LoadLeafEncryptionKey: %v", err)
	}
	if !bytes.Equal(stored, g.MyLeafEncryptionKey()) {
		t.Errorf("stored leaf key is stale after a failed write: the persisted record was advanced without a successful write")
	}
}

// TestConcurrentSendsWriteKeysOnce checks that concurrent sends of one Client still write the keys once per
// entry and return no errors. Run it with -race too.
func TestConcurrentSendsWriteKeysOnce(t *testing.T) {
	ctx := context.Background()
	st := &keyWriteCountingStore{Store: memorystore.NewStore()}
	_, bob, gid := newTwoMemberClientGroup(t, st, CacheNone)

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := bob.SendMessage(ctx, gid, []byte("m")); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent SendMessage: %v", err)
	}
	if sig, leaf := st.counts(); sig != 1 || leaf != 1 {
		t.Errorf("after concurrent sends: sig writes=%d leaf writes=%d, want 1 and 1", sig, leaf)
	}
}

// TestClientRefusesReplayOfLatestMessageAfterReload checks that the last application message delivered twice is
// refused with CacheAlways, where the mark stays in memory, and with CacheNone, where the group is reloaded from
// the store before each operation.
func TestClientRefusesReplayOfLatestMessageAfterReload(t *testing.T) {
	strategies := []struct {
		name string
		s    CacheStrategy
	}{
		{"CacheAlways", CacheAlways},
		{"CacheNone", CacheNone},
	}
	for _, tc := range strategies {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			alice, bob, gid := newTwoMemberClientGroup(t, memorystore.NewStore(), tc.s)
			ct, err := alice.SendMessage(ctx, gid, []byte("pay 10"))
			if err != nil {
				t.Fatalf("SendMessage: %v", err)
			}
			if _, err := bob.ReceiveMessage(ctx, gid, ct); err != nil {
				t.Fatalf("ReceiveMessage(first): %v", err)
			}
			if msg, err := bob.ReceiveMessage(ctx, gid, ct); err == nil {
				t.Errorf("replay of the last application message accepted with %s: plaintext %q delivered again", tc.name, msg.Plaintext)
			}
		})
	}
}

// Additional diagnostics for client commit policy enforcement.

// TestClientPublicCommitEnforcesProposalPolicy checks that both client commit entry points apply the configured proposal policy.
func TestClientPublicCommitEnforcesProposalPolicy(t *testing.T) {
	ctx := t.Context()
	alice, bob, groupID := newCommitPolicyTestPair(t, WithProposalPolicy(identityBlockingPolicy{blocked: "mallory"}))
	commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "mallory"))

	// Control: ProcessCommit refuses the commit, and a refusal leaves the state unchanged.
	if err := alice.ProcessCommit(ctx, groupID, commit); err == nil || !strings.Contains(err.Error(), "blocked by policy") {
		t.Fatalf("control ProcessCommit(add mallory): err = %v, want policy rejection", err)
	}
	epochBefore, membersBefore := commitPolicyTestState(t, alice, groupID)
	err := alice.ProcessPublicMessage(ctx, groupID, commit)
	epochAfter, membersAfter := commitPolicyTestState(t, alice, groupID)
	if err == nil || !strings.Contains(err.Error(), "blocked by policy") {
		t.Errorf("ProcessPublicMessage(same commit adding mallory): err = %v, want policy rejection; epoch %d -> %d, members %v -> %v",
			err, epochBefore, epochAfter, membersBefore, membersAfter)
	}
}

// TestClientPublicCommitEnforcesCredentialValidator checks that both client commit entry points apply the configured credential validator.
func TestClientPublicCommitEnforcesCredentialValidator(t *testing.T) {
	ctx := t.Context()
	alice, bob, groupID := newCommitPolicyTestPair(t, WithCredentialValidator(rejectingValidator{rejectIdentity: "mallory"}))
	commit := newInlineAddCommit(t, bob, groupID, newCommitPolicyTestClient(t, "mallory"))

	// Control: the same bytes through ProcessCommit are refused.
	if err := alice.ProcessCommit(ctx, groupID, commit); err == nil || !strings.Contains(err.Error(), `identity "mallory" rejected`) {
		t.Fatalf("control ProcessCommit(add mallory): err = %v, want credential rejection", err)
	}
	epochBefore, membersBefore := commitPolicyTestState(t, alice, groupID)
	err := alice.ProcessPublicMessage(ctx, groupID, commit)
	epochAfter, membersAfter := commitPolicyTestState(t, alice, groupID)
	if err == nil || !strings.Contains(err.Error(), `identity "mallory" rejected`) {
		t.Errorf("ProcessPublicMessage(same commit adding mallory) with validator: err = %v, want credential rejection; epoch %d -> %d, members %v -> %v",
			err, epochBefore, epochAfter, membersBefore, membersAfter)
	}
}

// TestCICoversNestedModules checks that every nested Go module is listed
// in the CI matrix and that the workflow includes vet and race-enabled tests.
func TestCICoversNestedModules(t *testing.T) {
	raw, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatalf("reading ci.yml: %v", err)
	}
	ci := string(raw)
	if !strings.Contains(ci, "nested:") {
		t.Fatalf("ci.yml has no nested job")
	}
	var modules []string
	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" && path != "." {
			return filepath.SkipDir
		}
		if !d.IsDir() && d.Name() == "go.mod" {
			dir := filepath.ToSlash(filepath.Dir(path))
			if dir != "." {
				modules = append(modules, dir)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking tree: %v", err)
	}
	if len(modules) == 0 {
		t.Fatalf("no nested go.mod found; the test is not checking anything")
	}
	matrixLine := ""
	for _, line := range strings.Split(ci, "\n") {
		if strings.Contains(line, "module: [") {
			matrixLine = line
		}
	}
	if matrixLine == "" {
		t.Fatalf("ci.yml has no 'module: [...]' matrix line")
	}
	for _, m := range modules {
		if !strings.Contains(matrixLine, m) {
			t.Errorf("nested module %q is not in the nested CI matrix line %q", m, strings.TrimSpace(matrixLine))
		}
	}
	// Each nested module must run vet and uncached tests with the race detector, including the
	// tests behind the diagnostics tag.
	for _, step := range []string{"go vet ./...", "go test -race -count=1 -tags diagnostics ./..."} {
		if !strings.Contains(ci, step) {
			t.Errorf("ci.yml does not run %q for the nested modules", step)
		}
	}
}
