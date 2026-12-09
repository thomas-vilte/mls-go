package group

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

// TestRestoredReInitGroupCommitsResumptionPSK checks that a saved successor group
// keeps the resumption PSK and its permitted usage for its first Commit.
func TestRestoredReInitGroupCommitsResumptionPSK(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	oldGIDv := NewGroupID([]byte{0xff, 0x00, 0xfe})
	old, err := NewGroup(oldGIDv, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	reinitProp := NewReInitProposal([]byte("new"), keypackages.MLS10, keypackages.MLS128DHKEMP256, nil)
	old.Proposals().AddProposal(reinitProp, old.OwnLeafIndex())
	sc, err := old.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.MergeCommit(sc); err != nil {
		t.Fatal(err)
	}
	aNew := newTestUser(t, "alice-new")
	ng, err := NewGroupFromReInit(reinitProp.ReInit, old.EpochSecrets().ResumptionSecret.Clone(), old.ID().AsSlice(), old.Epoch().AsUint64(), aNew.kp, aNew.priv)
	if err != nil {
		t.Fatal(err)
	}
	data, err := ng.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("restored epoch=%d stored proposals=%d", restored.Epoch().AsUint64(), len(restored.Proposals().Proposals))
	if _, err := restored.AddMember(bob.kp); err != nil {
		t.Fatal(err)
	}
	staged, err := restored.Commit(aNew.sigPriv, aNew.sigPub, nil)
	if err != nil {
		t.Fatalf("first commit of restored reinit group: %v", err)
	}
	ids := staged.PskIDs()
	if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageReinit) ||
		!bytes.Equal(ids[0].PskGroupID, old.ID().AsSlice()) || ids[0].PskEpoch != old.Epoch().AsUint64() {
		t.Fatalf("PSK IDs = %+v, want one reinit PSK for the old group", ids)
	}
}

// TestRestoredBranchGroupCommitsResumptionPSK checks that restoring a subgroup
// before its first Commit preserves its branch PSK.
func TestRestoredBranchGroupCommitsResumptionPSK(t *testing.T) {
	alice := newTestUser(t, "alice")
	bob := newTestUser(t, "bob")
	gid := NewGroupID([]byte{0xfe, 0x00, 0xff})
	old, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatal(err)
	}
	aNew := newTestUser(t, "alice-new")
	bg, err := Branch(old, aNew.kp, aNew.priv, []*keypackages.KeyPackage{bob.kp})
	if err != nil {
		t.Fatal(err)
	}
	data, err := bg.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := UnmarshalGroupState(data)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("restored epoch=%d stored proposals=%d", restored.Epoch().AsUint64(), len(restored.Proposals().Proposals))
	staged, err := restored.Commit(aNew.sigPriv, aNew.sigPub, nil)
	if err != nil {
		t.Fatalf("first commit of restored branch group: %v", err)
	}
	ids := staged.PskIDs()
	if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageBranch) ||
		!bytes.Equal(ids[0].PskGroupID, old.ID().AsSlice()) || ids[0].PskEpoch != old.Epoch().AsUint64() {
		t.Fatalf("PSK IDs = %+v, want one branch PSK for the old group", ids)
	}
}

// TestLegacyGroupStateRestoresCachedPSKs checks that older state versions still
// restore text-keyed PSKs and write them in the current format on the next save.
func TestLegacyGroupStateRestoresCachedPSKs(t *testing.T) {
	g, _ := createTestGroup(t)
	data, err := g.MarshalState()
	if err != nil {
		t.Fatal(err)
	}
	var state StateData
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	id := []byte("external-psk")
	value := bytes.Repeat([]byte{0x42}, 32)
	state.CachedPsks = map[string][]byte{string(id): value}
	state.CachedPsksHex = nil

	for _, tc := range []struct {
		name    string
		version int
	}{{"absent version", 0}, {"version one", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			state.StateVersion = tc.version
			legacy, err := json.Marshal(&state)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := UnmarshalGroupState(legacy)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := restored.cachedPsk(string(id))
			if !ok || !bytes.Equal(got, value) {
				t.Fatal("restored cache lost the PSK")
			}
			saved, err := restored.MarshalState()
			if err != nil {
				t.Fatal(err)
			}
			var current StateData
			if err := json.Unmarshal(saved, &current); err != nil {
				t.Fatal(err)
			}
			if current.StateVersion != stateVersion || len(current.CachedPsksHex) != 1 {
				t.Fatalf("saved state version = %d, hex PSK count = %d; want %d and 1",
					current.StateVersion, len(current.CachedPsksHex), stateVersion)
			}
		})
	}
}

// TestLegacyBranchStateRequiresResumptionPSK checks that a saved branch can
// resume before its first Commit only when its cached PSK survived JSON encoding.
func TestLegacyBranchStateRequiresResumptionPSK(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version int
		groupID []byte
		wantErr bool
	}{
		{name: "absent version", groupID: []byte("parent")},
		{name: "version one", version: 1, groupID: []byte("parent")},
		{name: "lost binary key", version: 1, groupID: []byte{0xff, 0x00}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			alice := newTestUser(t, "alice")
			bob := newTestUser(t, "bob")
			old, err := NewGroup(NewGroupID(tc.groupID), ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
			if err != nil {
				t.Fatal(err)
			}
			branch, err := Branch(old, alice.kp, alice.priv, []*keypackages.KeyPackage{bob.kp})
			if err != nil {
				t.Fatal(err)
			}
			data, err := branch.MarshalState()
			if err != nil {
				t.Fatal(err)
			}
			var state StateData
			if err := json.Unmarshal(data, &state); err != nil {
				t.Fatal(err)
			}
			state.StateVersion = tc.version
			state.InitialPSKUsage = 0
			// A state before version 3 kept the resumption PSKs among the cached PSKs.
			state.CachedPsksHex = nil
			state.ResumptionPsksHex = nil
			state.CachedPsks = branch.CachedPsks()
			data, err = json.Marshal(&state)
			if err != nil {
				t.Fatal(err)
			}
			restored, err := UnmarshalGroupState(data)
			if tc.wantErr {
				if !errors.Is(err, ErrInvalidGroupState) {
					t.Fatalf("restoring state with lost PSK key = %v, want ErrInvalidGroupState", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			staged, err := restored.Commit(alice.sigPriv, alice.sigPub, nil)
			if err != nil {
				t.Fatalf("first Commit of restored legacy branch: %v", err)
			}
			ids := staged.PskIDs()
			if len(ids) != 1 || ids[0].Usage != uint8(schedule.ResumptionUsageBranch) ||
				!bytes.Equal(ids[0].PskGroupID, tc.groupID) || ids[0].PskEpoch != old.Epoch().AsUint64() {
				t.Fatalf("PSK IDs = %+v, want one branch PSK for the parent group", ids)
			}
		})
	}
}
