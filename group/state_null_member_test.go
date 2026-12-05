package group

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// TestUnmarshalGroupStateRejectsNullMember checks that a saved state with a null entry in its members is
// refused with ErrInvalidGroupState instead of panicking, whether the entry replaces a member or adds a
// leaf index that the group does not have.
func TestUnmarshalGroupStateRejectsNullMember(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	g := newRestoreGroup(t, newRestoreMember(t, "alice", cs), cs)
	data, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	if _, err := UnmarshalGroupState(data); err != nil {
		t.Fatalf("restoring the original state: %v", err)
	}

	for _, leaf := range []uint32{0, 4242} {
		var state StateData
		if err := json.Unmarshal(data, &state); err != nil {
			t.Fatalf("decoding the saved group: %v", err)
		}
		state.Members[leaf] = nil
		tampered, err := json.Marshal(&state)
		if err != nil {
			t.Fatalf("encoding the group state: %v", err)
		}

		var restoreErr error
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("member %d is null: UnmarshalGroupState panicked: %v", leaf, r)
				}
			}()
			_, restoreErr = UnmarshalGroupState(tampered)
		}()
		if !errors.Is(restoreErr, ErrInvalidGroupState) {
			t.Fatalf("member %d is null: UnmarshalGroupState error = %v, want ErrInvalidGroupState", leaf, restoreErr)
		}
	}
}
