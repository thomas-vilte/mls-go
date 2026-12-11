package mls

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

// TestPendingCommitHandleExportsTheNextEpoch checks that a pending commit handle exports the secret of the
// epoch its commit creates: the value differs from the current epoch's, is stable, and is the one that the
// committer exports after ConfirmPendingCommit and the other member exports after processing the commit. Both
// cache strategies are covered. Once the handle is confirmed, its Export returns ErrNoPendingCommit.
func TestPendingCommitHandleExportsTheNextEpoch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		backend  clientStoreBackend
		strategy CacheStrategy
	}{
		{"file/CacheNone", fileStoreBackend, CacheNone},
		{"memory/CacheAlways", memoryStoreBackend, CacheAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			store, _ := tc.backend(t)
			alice, bob, gid := newTwoMemberClientGroup(t, store, tc.strategy)
			current := groupExportOf(t, bob, gid)

			handle := stageCommitForExport(t, bob, gid)
			next, err := handle.Export("pending-commit-test", []byte("probe"), 32)
			if err != nil {
				t.Fatalf("PendingCommitHandle.Export: %v", err)
			}
			if bytes.Equal(next, current) {
				t.Fatal("the handle exported the secret of the current epoch")
			}
			again, err := handle.Export("pending-commit-test", []byte("probe"), 32)
			if err != nil || !bytes.Equal(again, next) {
				t.Fatalf("second PendingCommitHandle.Export = %x, %v; want %x", again, err, next)
			}

			if _, err := bob.ConfirmPendingCommit(ctx, handle); err != nil {
				t.Fatalf("ConfirmPendingCommit: %v", err)
			}
			if got := groupExportOf(t, bob, gid); !bytes.Equal(got, next) {
				t.Fatalf("bob Export after ConfirmPendingCommit = %x, want the handle's value %x", got, next)
			}
			if err := alice.ProcessCommit(ctx, gid, handle.CommitBytes()); err != nil {
				t.Fatalf("alice ProcessCommit: %v", err)
			}
			if got := groupExportOf(t, alice, gid); !bytes.Equal(got, next) {
				t.Fatalf("alice Export after the commit = %x, want the handle's value %x", got, next)
			}

			if _, err := handle.Export("pending-commit-test", []byte("probe"), 32); !errors.Is(err, ErrNoPendingCommit) {
				t.Fatalf("PendingCommitHandle.Export after ConfirmPendingCommit = %v, want ErrNoPendingCommit", err)
			}
		})
	}
}

// TestPendingCommitHandleDoesNotExportAnEpochThatWillNotExist checks that a pending commit handle refuses to
// export once it knows that its commit will not be confirmed: after DiscardPendingCommit or a failed
// ConfirmPendingCommit (ErrNoPendingCommit), after another commit was applied to the cached group
// (ErrNoPendingCommit), and after the local member was removed (ErrGroupNotFound).
func TestPendingCommitHandleDoesNotExportAnEpochThatWillNotExist(t *testing.T) {
	ctx := context.Background()

	t.Run("nil handle", func(t *testing.T) {
		var handle *PendingCommitHandle
		if _, err := handle.Export("pending-commit-test", nil, 32); err == nil {
			t.Fatal("Export on a nil handle succeeded, want an error")
		}
	})

	t.Run("discarded", func(t *testing.T) {
		store, _ := memoryStoreBackend(t)
		_, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)
		handle := stageCommitForExport(t, bob, gid)
		if err := bob.DiscardPendingCommit(ctx, handle); err != nil {
			t.Fatalf("DiscardPendingCommit: %v", err)
		}
		if _, err := handle.Export("pending-commit-test", nil, 32); !errors.Is(err, ErrNoPendingCommit) {
			t.Fatalf("PendingCommitHandle.Export after DiscardPendingCommit = %v, want ErrNoPendingCommit", err)
		}
	})

	// Under CacheAlways the commit applied in the meantime supersedes the staged one in the cached group.
	t.Run("another commit applied/CacheAlways", func(t *testing.T) {
		store, _ := memoryStoreBackend(t)
		alice, bob, gid := newTwoMemberClientGroup(t, store, CacheAlways)
		handle := stageCommitForExport(t, bob, gid)
		applyWinningCommit(t, alice, bob, gid)
		if _, err := handle.Export("pending-commit-test", nil, 32); !errors.Is(err, ErrNoPendingCommit) {
			t.Fatalf("PendingCommitHandle.Export after another commit = %v, want ErrNoPendingCommit", err)
		}
		// The group no longer has a pending commit, so Discard reports ErrNoPendingCommit; it still
		// resolves the handle.
		if err := bob.DiscardPendingCommit(ctx, handle); !errors.Is(err, ErrNoPendingCommit) {
			t.Fatalf("DiscardPendingCommit after another commit = %v, want ErrNoPendingCommit", err)
		}
	})

	// Under CacheNone the handle keeps its own snapshot, so Export still answers, and ConfirmPendingCommit is
	// what reports that the epoch will not exist.
	t.Run("another commit applied/CacheNone", func(t *testing.T) {
		store, _ := memoryStoreBackend(t)
		alice, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)
		handle := stageCommitForExport(t, bob, gid)
		applyWinningCommit(t, alice, bob, gid)
		if _, err := handle.Export("pending-commit-test", nil, 32); err != nil {
			t.Fatalf("PendingCommitHandle.Export of a stale handle: %v", err)
		}
		if _, err := bob.ConfirmPendingCommit(ctx, handle); !errors.Is(err, ErrStalePendingCommit) {
			t.Fatalf("ConfirmPendingCommit of a stale handle = %v, want ErrStalePendingCommit", err)
		}
		if _, err := handle.Export("pending-commit-test", nil, 32); !errors.Is(err, ErrNoPendingCommit) {
			t.Fatalf("PendingCommitHandle.Export after the failed ConfirmPendingCommit = %v, want ErrNoPendingCommit", err)
		}
	})

	t.Run("removed from the group", func(t *testing.T) {
		store, _ := memoryStoreBackend(t)
		alice, bob, gid := newTwoMemberClientGroup(t, store, CacheNone)
		handle := stageCommitForExport(t, bob, gid)
		removeCommit, err := alice.RemoveMember(ctx, gid, []byte("bob"))
		if err != nil {
			t.Fatalf("RemoveMember: %v", err)
		}
		if err := bob.ProcessCommit(ctx, gid, removeCommit); !errors.Is(err, ErrRemovedFromGroup) {
			t.Fatalf("ProcessCommit(removal of bob) = %v, want ErrRemovedFromGroup", err)
		}
		if _, err := handle.Export("pending-commit-test", nil, 32); !errors.Is(err, ErrGroupNotFound) {
			t.Fatalf("PendingCommitHandle.Export after removal = %v, want ErrGroupNotFound", err)
		}
		if err := bob.DiscardPendingCommit(ctx, handle); !errors.Is(err, ErrGroupNotFound) {
			t.Fatalf("DiscardPendingCommit after removal = %v, want ErrGroupNotFound", err)
		}
	})
}

// applyWinningCommit has alice commit an update that bob applies while his own commit is still staged.
func applyWinningCommit(t *testing.T, alice, bob *Client, gid []byte) {
	t.Helper()
	ctx := context.Background()
	winner, err := alice.SelfUpdate(ctx, gid)
	if err != nil {
		t.Fatalf("alice SelfUpdate: %v", err)
	}
	if err := bob.ProcessCommit(ctx, gid, winner); err != nil {
		t.Fatalf("bob ProcessCommit(winning commit): %v", err)
	}
}

// stageCommitForExport has c stage a commit in gid. A cleanup discards the handle if the test did not resolve
// it, so a failed check does not leave Close waiting for it.
func stageCommitForExport(t *testing.T, c *Client, gid []byte) *PendingCommitHandle {
	t.Helper()
	ctx := context.Background()
	handle, err := c.CommitPendingProposalsStaged(ctx, gid)
	if err != nil {
		t.Fatalf("CommitPendingProposalsStaged: %v", err)
	}
	t.Cleanup(func() { _ = c.DiscardPendingCommit(ctx, handle) })
	return handle
}
