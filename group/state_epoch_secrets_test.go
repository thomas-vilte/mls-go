package group

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
)

// TestUnmarshalGroupStateRejectsInvalidEpochSecrets checks that each saved epoch secret has the
// suite's hash length and contains a nonzero byte before the group is restored.
func TestUnmarshalGroupStateRejectsInvalidEpochSecrets(t *testing.T) {
	for _, tc := range restoreSuites {
		t.Run(tc.name, func(t *testing.T) {
			g := newRestoreGroup(t, newRestoreMember(t, "alice", tc.cs), tc.cs)
			valid, err := g.MarshalState()
			if err != nil {
				t.Fatalf("MarshalState: %v", err)
			}
			if _, err := UnmarshalGroupState(valid); err != nil {
				t.Fatalf("restoring the original state: %v", err)
			}

			var state map[string]json.RawMessage
			if err := json.Unmarshal(valid, &state); err != nil {
				t.Fatalf("decoding the saved group: %v", err)
			}
			var secrets map[string][]byte
			if err := json.Unmarshal(state["epoch_secrets"], &secrets); err != nil {
				t.Fatalf("decoding epoch secrets: %v", err)
			}
			if len(secrets) != 9 {
				t.Fatalf("saved epoch secret fields = %d, want 9", len(secrets))
			}

			nh := tc.cs.HashLength()
			cases := []struct {
				name  string
				value []byte
				want  string
			}{
				{name: "null", value: nil, want: fmt.Sprintf("is 0 bytes, want %d", nh)},
				{name: "empty", value: []byte{}, want: fmt.Sprintf("is 0 bytes, want %d", nh)},
				{name: "short", value: bytes.Repeat([]byte{1}, nh-1), want: fmt.Sprintf("is %d bytes, want %d", nh-1, nh)},
				{name: "long", value: bytes.Repeat([]byte{1}, nh+1), want: fmt.Sprintf("is %d bytes, want %d", nh+1, nh)},
				{name: "zero", value: make([]byte, nh), want: "is all zeros"},
			}
			for name := range secrets {
				for _, invalid := range cases {
					t.Run(name+"/"+invalid.name, func(t *testing.T) {
						changedSecrets := maps.Clone(secrets)
						changedSecrets[name] = invalid.value
						encoded, err := json.Marshal(changedSecrets)
						if err != nil {
							t.Fatalf("encoding epoch secrets: %v", err)
						}
						changedState := maps.Clone(state)
						changedState["epoch_secrets"] = encoded
						data, err := json.Marshal(changedState)
						if err != nil {
							t.Fatalf("encoding the group state: %v", err)
						}
						_, err = UnmarshalGroupState(data)
						want := "epoch secret " + name + " " + invalid.want
						if !errors.Is(err, ErrInvalidGroupState) || !strings.Contains(err.Error(), want) {
							t.Fatalf("UnmarshalGroupState error = %v, want ErrInvalidGroupState with %q", err, want)
						}
					})
				}
			}
		})
	}
}
