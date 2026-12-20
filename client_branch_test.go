package mls

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/group"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

// TestClientBranch_EndToEnd exercises RFC 9420 §11.3 subgroup branching
// entirely through the Client API: alice branches a subgroup off her group
// with bob, inviting charlie; charlie joins using ResumptionPSK (which
// supplies the value JoinGroupWithPSKs needs, since it's never transmitted
// in the Welcome) and lands in the new group at the committer's epoch.
func TestClientBranch_EndToEnd(t *testing.T) {
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice-client-branch"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	bob, err := NewClient([]byte("bob-client-branch"), cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	charlie, err := NewClient([]byte("charlie-client-branch"), cs)
	if err != nil {
		t.Fatalf("NewClient(charlie): %v", err)
	}

	bobKPBytes, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(bob): %v", err)
	}
	charlieOldKPBytes, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(charlie, old group): %v", err)
	}
	oldGroupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if _, _, err := alice.InviteMember(ctx, oldGroupID, bobKPBytes); err != nil {
		t.Fatalf("InviteMember(bob): %v", err)
	}
	// RFC §11.3: subgroup members MUST be current members of the old group —
	// charlie must actually join oldGroupID before being branched into a
	// subgroup, so his Client holds oldGroupID's resumption secret locally.
	_, oldWelcome, err := alice.InviteMember(ctx, oldGroupID, charlieOldKPBytes)
	if err != nil {
		t.Fatalf("InviteMember(charlie): %v", err)
	}
	if _, err := charlie.JoinGroup(ctx, oldWelcome); err != nil {
		t.Fatalf("charlie JoinGroup(old group): %v", err)
	}

	// RFC §11.3 step 1: fetch a fresh KeyPackage per subgroup member.
	charlieKPBytes, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(charlie, branch): %v", err)
	}

	newGroupID, _, welcome, err := alice.Branch(ctx, oldGroupID, [][]byte{charlieKPBytes})
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	if welcome == nil {
		t.Fatal("expected a Welcome for charlie")
	}

	aliceEpoch, err := alice.Epoch(ctx, newGroupID)
	if err != nil {
		t.Fatalf("Epoch(alice, new group): %v", err)
	}
	if aliceEpoch != 1 {
		t.Fatalf("alice's branch epoch = %d, want 1 (RFC §11.3)", aliceEpoch)
	}

	// Plain JoinGroup must fail: it has no way to supply the branch PSK.
	if _, err := charlie.JoinGroup(ctx, welcome); err == nil {
		t.Fatal("JoinGroup should fail on a branch Welcome (no PSK support), but succeeded")
	}

	// Charlie retrieves the resumption secret from the OLD group he was
	// already a member of — never transmitted in the Welcome.
	pskKey, pskSecret, err := charlie.ResumptionPSK(ctx, oldGroupID)
	if err != nil {
		t.Fatalf("ResumptionPSK: %v", err)
	}

	joinedGroupID, err := charlie.JoinGroupWithPSKs(ctx, welcome, map[string][]byte{pskKey: pskSecret})
	if err != nil {
		t.Fatalf("JoinGroupWithPSKs: %v", err)
	}
	charlieEpoch, err := charlie.Epoch(ctx, joinedGroupID)
	if err != nil {
		t.Fatalf("Epoch(charlie): %v", err)
	}
	if charlieEpoch != aliceEpoch {
		t.Fatalf("charlie epoch = %d, want %d (alice's)", charlieEpoch, aliceEpoch)
	}

	// The branch group is fully operational: alice can message charlie.
	msg, err := alice.SendMessage(ctx, newGroupID, []byte("hello from the branch"))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	received, err := charlie.ReceiveMessage(ctx, joinedGroupID, msg)
	if err != nil {
		t.Fatalf("ReceiveMessage: %v", err)
	}
	if string(received.Plaintext) != "hello from the branch" {
		t.Fatalf("plaintext = %q", received.Plaintext)
	}
}

// TestClientBranch_InvalidMemberKeyPackage verifies a malformed member
// KeyPackage is rejected with a clear unmarshal error, not silently dropped.
func TestClientBranch_InvalidMemberKeyPackage(t *testing.T) {
	ctx := context.Background()
	alice, err := NewClient([]byte("alice-branch-invalid-kp"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	_, _, _, err = alice.Branch(ctx, groupID, [][]byte{[]byte("not a key package")})
	if err == nil {
		t.Fatal("expected error for malformed member key package")
	}
}

// TestClientBranch_DuplicateMemberFailsCommit verifies that a duplicate
// member KeyPackage (accepted by group.Branch's per-item validation, since
// uniqueness is only enforced at commit time) surfaces as a wrapped
// "committing branch" error rather than silently producing a broken group.
func TestClientBranch_DuplicateMemberFailsCommit(t *testing.T) {
	ctx := context.Background()
	alice, err := NewClient([]byte("alice-branch-dup"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	charlie, err := NewClient([]byte("charlie-branch-dup"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	charlieKPBytes, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}

	_, _, _, err = alice.Branch(ctx, groupID, [][]byte{charlieKPBytes, charlieKPBytes})
	if err == nil {
		t.Fatal("expected error for duplicate member key package")
	}
}

// TestClientBranch_RejectedMemberCredential verifies a member rejected by
// the configured CredentialValidator surfaces a wrapped "member %d" error.
func TestClientBranch_RejectedMemberCredential(t *testing.T) {
	ctx := context.Background()
	alice, err := NewClient([]byte("alice-branch-reject"), ciphersuite.MLS128DHKEMP256,
		WithCredentialValidator(rejectingValidator{rejectIdentity: "charlie-branch-reject"}))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	charlie, err := NewClient([]byte("charlie-branch-reject"), ciphersuite.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	charlieKPBytes, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}

	_, _, _, err = alice.Branch(ctx, groupID, [][]byte{charlieKPBytes})
	if err == nil {
		t.Fatal("expected error for member rejected by credential validator")
	}
}

// TestClientBranch_NoOtherMembers verifies branching with only the caller
// (no Welcome needed) works and doesn't require the joiner-side PSK dance.
func TestClientBranch_NoOtherMembers(t *testing.T) {
	ctx := context.Background()
	cs := ciphersuite.MLS128DHKEMP256

	alice, err := NewClient([]byte("alice-solo-branch"), cs)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	newGroupID, commit, welcome, err := alice.Branch(ctx, groupID, nil)
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	if commit == nil {
		t.Fatal("expected commit bytes")
	}
	if welcome != nil {
		t.Fatal("expected nil welcome (no other members)")
	}
	epoch, err := alice.Epoch(ctx, newGroupID)
	if err != nil {
		t.Fatalf("Epoch: %v", err)
	}
	if epoch != 1 {
		t.Fatalf("epoch = %d, want 1", epoch)
	}
}

func TestClientBranchConcurrentClose(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256

	// Close is terminal, so each round needs a new client.
	const rounds = 300
	for round := 0; round < rounds; round++ {
		c, err := NewClient([]byte(fmt.Sprintf("alice-%d", round)), cs)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		groupID, err := c.CreateGroup(ctx)
		if err != nil {
			t.Fatalf("CreateGroup: %v", err)
		}

		start := make(chan struct{})
		errs := make(chan error, 2)

		var wg sync.WaitGroup
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					errs <- fmt.Errorf("Branch panicked: %v", r)
				}
			}()
			<-start
			if _, _, _, err := c.Branch(ctx, groupID, nil); err != nil && !errors.Is(err, ErrClientClosed) {
				errs <- fmt.Errorf("Branch: %w", err)
			}
		})
		wg.Go(func() {
			<-start
			if err := c.Close(); err != nil {
				errs <- fmt.Errorf("Close: %w", err)
			}
		})

		close(start)
		wg.Wait()
		close(errs)

		for err := range errs {
			t.Fatalf("round %d: %v", round, err)
		}
		if _, _, _, err := c.Branch(ctx, groupID, nil); !errors.Is(err, ErrClientClosed) {
			t.Fatalf("round %d: Branch after Close: err = %v, want ErrClientClosed", round, err)
		}
	}
}

// branchSaveHookStore runs a one-time hook before saving group state.
type branchSaveHookStore struct {
	*memorystore.Store
	onSave func()
}

func (s *branchSaveHookStore) SaveGroupState(ctx context.Context, groupID *group.ID, state []byte) error {
	if hook := s.onSave; hook != nil {
		s.onSave = nil
		hook()
	}
	return s.Store.SaveGroupState(ctx, groupID, state)
}

func TestClientBranchCloseDuringCommit(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256

	store := &branchSaveHookStore{Store: memorystore.NewStore()}
	c, err := NewClient([]byte("alice"), cs, WithStorage(store, store))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})

	groupID, err := c.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}

	// Close runs in its own goroutine, started from inside Branch's commit. Close waits for the store write in
	// progress, and that write is the one that runs the hook, so Close cannot run on the same goroutine. The hook
	// returns once Close has set closed, the write then completes, and Close finishes. The window is the same as
	// before: Close runs while Branch is committing and before it registers.
	closeDone := make(chan error, 1)
	store.onSave = func() {
		go func() { closeDone <- c.Close() }()
		for !c.isClosed() {
			runtime.Gosched()
		}
	}

	var branchErr error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("Branch panicked: %v", r)
			}
		}()
		_, _, _, branchErr = c.Branch(ctx, groupID, nil)
	}()

	closeErr := <-closeDone
	if closeErr != nil {
		t.Fatalf("Close: %v", closeErr)
	}
	if !errors.Is(branchErr, ErrClientClosed) {
		t.Fatalf("Branch: err = %v, want ErrClientClosed", branchErr)
	}
}

// TestBranchUsesFreshGroupIDAndKeepsParent checks that Branch gives the subgroup a new group ID, so the member
// who joins it accepts its Welcome (RFC 9420 §12.4.3), and that the parent group keeps its epoch and keeps
// working for the brancher and for that member.
func TestBranchUsesFreshGroupIDAndKeepsParent(t *testing.T) {
	ctx := context.Background()
	alice := newGroupIDTestClient(t, "alice")
	charlie := newGroupIDTestClient(t, "charlie")

	kp, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(parent): %v", err)
	}
	parentID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	_, welcome, err := alice.InviteMember(ctx, parentID, kp)
	if err != nil {
		t.Fatalf("InviteMember: %v", err)
	}
	if _, err := charlie.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("JoinGroup(parent): %v", err)
	}
	parentEpoch := mustEpoch(t, alice, parentID)

	kpBranch, err := charlie.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes(branch): %v", err)
	}
	branchID, _, branchWelcome, err := alice.Branch(ctx, parentID, [][]byte{kpBranch})
	if err != nil {
		t.Fatalf("Branch: %v", err)
	}
	if bytes.Equal(branchID, parentID) {
		t.Fatalf("Branch reused the parent group ID %x", parentID)
	}
	if got := mustEpoch(t, alice, parentID); got != parentEpoch {
		t.Fatalf("alice's parent epoch after Branch = %d, want %d", got, parentEpoch)
	}

	pskKey, pskSecret, err := charlie.ResumptionPSK(ctx, parentID)
	if err != nil {
		t.Fatalf("ResumptionPSK: %v", err)
	}
	joined, err := charlie.JoinGroupWithPSKs(ctx, branchWelcome, map[string][]byte{pskKey: pskSecret})
	if err != nil {
		t.Fatalf("JoinGroupWithPSKs(branch): %v", err)
	}
	if !bytes.Equal(joined, branchID) {
		t.Fatalf("charlie joined %x, want the branch %x", joined, branchID)
	}
	if got := mustEpoch(t, charlie, parentID); got != parentEpoch {
		t.Fatalf("charlie's parent epoch after joining the branch = %d, want %d", got, parentEpoch)
	}

	msg, err := alice.SendMessage(ctx, parentID, []byte("parent still works"))
	if err != nil {
		t.Fatalf("SendMessage(parent): %v", err)
	}
	got, err := charlie.ReceiveMessage(ctx, parentID, msg)
	if err != nil {
		t.Fatalf("ReceiveMessage(parent): %v", err)
	}
	if !bytes.Equal(got.Plaintext, []byte("parent still works")) {
		t.Fatalf("ReceiveMessage(parent) = %q", got.Plaintext)
	}
}

// branchLockProbe records whether the source entry lock is free when the other member's KeyPackage
// is validated.
type branchLockProbe struct {
	entry         *groupEntry
	identity      []byte
	calls         int
	firstUnlocked bool
}

func (p *branchLockProbe) ValidateCredential(_ context.Context, cred *credentials.Credential) error {
	if !bytes.Equal(cred.Identity, p.identity) {
		return nil
	}
	p.calls++
	// The first call checks the KeyPackage while the branch is derived from the source group. The new
	// group checks the Add again when it commits, after the source entry is unlocked, so later calls
	// are not checked here.
	if p.calls == 1 && p.entry.mu.TryLock() {
		p.firstUnlocked = true
		p.entry.mu.Unlock()
	}
	return nil
}

func TestClientBranchHoldsSourceLock(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	cs := ciphersuite.MLS128DHKEMP256
	bobIdentity := []byte("bob")
	probe := &branchLockProbe{identity: bobIdentity}

	alice, err := NewClient(
		[]byte("alice"),
		cs,
		WithCacheStrategy(CacheAlways),
		WithCredentialValidator(probe),
	)
	if err != nil {
		t.Fatalf("NewClient(alice): %v", err)
	}
	t.Cleanup(func() {
		if err := alice.Close(); err != nil {
			t.Errorf("Close(alice): %v", err)
		}
	})

	groupID, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	alice.mu.Lock()
	probe.entry = alice.groupEntries[groupCacheKeyBytes(groupID)]
	alice.mu.Unlock()
	if probe.entry == nil {
		t.Fatal("CreateGroup did not register an entry")
	}

	bob, err := NewClient(bobIdentity, cs)
	if err != nil {
		t.Fatalf("NewClient(bob): %v", err)
	}
	t.Cleanup(func() {
		if err := bob.Close(); err != nil {
			t.Errorf("Close(bob): %v", err)
		}
	})

	bobKP, err := bob.FreshKeyPackageBytes(ctx)
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}

	if _, _, _, err := alice.Branch(ctx, groupID, [][]byte{bobKP}); err != nil {
		t.Fatalf("Branch: %v", err)
	}
	if probe.calls == 0 {
		t.Fatal("validator was not called for the other member's KeyPackage")
	}
	if probe.firstUnlocked {
		t.Fatal("the other member's KeyPackage was validated without the source entry lock")
	}
}
