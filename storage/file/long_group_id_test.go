package file

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/thomas-vilte/mls-go/group"
)

// TestStorePersistsGroupsWithLongIDs checks that the store saves the state and the leaf keys of a group
// whatever the length of its ID (group_id is opaque<V>, RFC 9420 §8.1), and that DeleteLeafEncryptionKeys
// still removes them.
func TestStorePersistsGroupsWithLongIDs(t *testing.T) {
	ctx := context.Background()
	s, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 32, 110, 111, 119, 200, 255, 1000} {
		id := group.NewGroupID(bytes.Repeat([]byte{0x41}, n))
		state := []byte{byte(n), 1, 2, 3}
		if err := s.SaveGroupState(ctx, id, state); err != nil {
			t.Errorf("group id len %d: SaveGroupState: %v", n, err)
			continue
		}
		if got, err := s.LoadGroupState(ctx, id); err != nil || !bytes.Equal(got, state) {
			t.Errorf("group id len %d: LoadGroupState = %x, %v", n, got, err)
		}
		const leaf = group.LeafNodeIndex(4294967295)
		if err := s.StoreLeafEncryptionKey(ctx, id, leaf, []byte("key")); err != nil {
			t.Errorf("group id len %d: StoreLeafEncryptionKey: %v", n, err)
			continue
		}
		if err := s.DeleteLeafEncryptionKeys(ctx, id); err != nil {
			t.Errorf("group id len %d: DeleteLeafEncryptionKeys: %v", n, err)
		}
		if _, err := s.LoadLeafEncryptionKey(ctx, id, leaf); !errors.Is(err, ErrLeafKeyNotFound) {
			t.Errorf("group id len %d: leaf key after delete: %v", n, err)
		}
	}
	// Two long IDs that share their first bytes get different files.
	a := group.NewGroupID(append(bytes.Repeat([]byte{0x41}, 300), 1))
	b := group.NewGroupID(append(bytes.Repeat([]byte{0x41}, 300), 2))
	if err := s.SaveGroupState(ctx, a, []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadGroupState(ctx, b); !errors.Is(err, ErrGroupStateNotFound) {
		t.Errorf("state of another long group ID found: %v", err)
	}
}

// TestStoreReadsAndDeletesLegacyFilesOfLongIDs checks that the store reads and deletes the hex-named files
// of a long group ID that an earlier version wrote through a short temporary name, even when the longest
// temporary name would not fit in a file name.
func TestStoreReadsAndDeletesLegacyFilesOfLongIDs(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	stateID := group.NewGroupID(bytes.Repeat([]byte{0x42}, 119))
	leafID := group.NewGroupID(bytes.Repeat([]byte{0x42}, 115))
	legacyState := filepath.Join(dir, hex.EncodeToString(stateID.AsSlice())+".bin")
	legacyLeaf := filepath.Join(dir, hex.EncodeToString(leafID.AsSlice())+".leaf.3.bin")
	files := []struct {
		path       string
		tempDigits string
		data       string
	}{
		{legacyState, "12345678", "old state"},
		{legacyLeaf, "123456789", "old key"},
	}
	for _, file := range files {
		tempPath := file.path + ".tmp-" + file.tempDigits
		if err := os.WriteFile(tempPath, []byte(file.data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tempPath, file.path); err != nil {
			t.Fatal(err)
		}
	}

	if got, err := s.LoadGroupState(ctx, stateID); err != nil || string(got) != "old state" {
		t.Errorf("LoadGroupState(legacy) = %q, %v", got, err)
	}
	if got, err := s.LoadLeafEncryptionKey(ctx, leafID, 3); err != nil || string(got) != "old key" {
		t.Errorf("LoadLeafEncryptionKey(legacy) = %q, %v", got, err)
	}
	if err := s.DeleteLeafEncryptionKeys(ctx, leafID); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(legacyLeaf); !os.IsNotExist(err) {
		t.Errorf("legacy leaf key file not deleted: %v", err)
	}
	if err := s.DeleteGroupState(ctx, stateID); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(legacyState); !os.IsNotExist(err) {
		t.Errorf("legacy state file not deleted: %v", err)
	}
}
