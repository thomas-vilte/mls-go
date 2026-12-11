package mls

import (
	"errors"
	"reflect"
	"testing"

	"github.com/thomas-vilte/mls-go/credentials"
)

// TestClientAppliesExternalResyncPolicyWhenLoadingGroups checks that the Client gives its resync policy and
// padding size to the group every time it loads it, from storage or from the in-memory cache, even after the
// policy was removed from the loaded group.
func TestClientAppliesExternalResyncPolicyWhenLoadingGroups(t *testing.T) {
	refused := errors.New("resync refused by application policy")
	policy := func(_, _ *credentials.Credential) error { return refused }
	const padding = 128

	for _, tc := range []struct {
		name  string
		cache CacheStrategy
	}{
		{name: "storage", cache: CacheNone},
		{name: "cache", cache: CacheAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newGroupIDTestClient(t, "alice",
				WithExternalResyncPolicy(policy), WithCacheStrategy(tc.cache), WithPaddingSize(padding))
			if c.resyncPolicy == nil || !errors.Is(c.resyncPolicy(nil, nil), refused) {
				t.Fatal("client did not retain the configured policy")
			}

			ctx := t.Context()
			id, err := c.CreateGroup(ctx)
			if err != nil {
				t.Fatalf("CreateGroup: %v", err)
			}

			checkAndClearPolicy := func() {
				entry, g, err := c.lockGroup(ctx, id)
				if err != nil {
					t.Fatalf("lockGroup: %v", err)
				}
				defer entry.mu.Unlock()

				// Inspect the group configuration without adding a public accessor for the policy.
				field := reflect.ValueOf(g).Elem().FieldByName("externalResyncPolicy")
				if !field.IsValid() || field.IsNil() {
					t.Fatal("loaded group has no external resync policy")
				}
				if got := g.PaddingSize(); got != padding {
					t.Errorf("PaddingSize = %d, want %d", got, padding)
				}

				g.SetExternalResyncPolicy(nil)
			}

			checkAndClearPolicy()
			checkAndClearPolicy()
		})
	}
}
