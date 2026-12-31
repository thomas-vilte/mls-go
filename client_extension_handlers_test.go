package mls

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/internal/tls"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
)

// clientAppExtType is an application extension type that the library does not know.
const clientAppExtType = mlsext.ExtensionType(0xF0AB)

var errClientAppExtForbidden = errors.New("application extension value is forbidden")

// clientAppExtHandler handles clientAppExtType and refuses a GroupContext whose clientAppExtType extension
// carries "forbidden".
type clientAppExtHandler struct{}

func (clientAppExtHandler) Type() mlsext.ExtensionType { return clientAppExtType }
func (clientAppExtHandler) Marshal() []byte            { return nil }
func (clientAppExtHandler) Unmarshal(_ []byte) error   { return nil }
func (clientAppExtHandler) Validate(_ context.Context, gc *group.GroupContext) error {
	for _, ext := range gc.Extensions {
		if ext.Type == clientAppExtType && string(ext.Data) == "forbidden" {
			return errClientAppExtForbidden
		}
	}
	return nil
}

func clientAppExt(value string) []group.Extension {
	return []group.Extension{{Type: clientAppExtType, Data: []byte(value)}}
}

func randomGroupID(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return b
}

func newHandlerTestClient(t *testing.T, name string, opts ...ClientOption) *Client {
	t.Helper()
	c, err := NewClient([]byte(name), ciphersuite.MLS128DHKEMP256, opts...)
	if err != nil {
		t.Fatalf("NewClient(%s): %v", name, err)
	}
	return c
}

// createAppExtGroup makes c create a group whose GroupContext has clientAppExtType set to value.
func createAppExtGroup(t *testing.T, c *Client, value string) ([]byte, error) {
	t.Helper()
	kp, err := c.FreshKeyPackageBytes(context.Background())
	if err != nil {
		t.Fatalf("FreshKeyPackageBytes: %v", err)
	}
	gid := randomGroupID(t)
	_, err = c.CreateGroupWithExtensions(context.Background(), gid, kp, clientAppExt(value))
	return gid, err
}

func assertClientExtensionRejected(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrExtensionRejected) || !errors.Is(err, errClientAppExtForbidden) {
		t.Fatalf("%s: err = %v, want ErrExtensionRejected wrapping the handler's error", what, err)
	}
}

// TestClientExtensionHandlersRefuseCreatingAGroup checks that a Client does not create, or store, a group whose
// GroupContext its handlers refuse.
func TestClientExtensionHandlersRefuseCreatingAGroup(t *testing.T) {
	c := newHandlerTestClient(t, "alice", WithExtensionHandler(clientAppExtHandler{}))
	gid, err := createAppExtGroup(t, c, "forbidden")
	assertClientExtensionRejected(t, "CreateGroupWithExtensions", err)
	if _, err := c.Epoch(context.Background(), gid); err == nil {
		t.Fatal("the refused group was stored")
	}
	if _, err := createAppExtGroup(t, c, "ok"); err != nil {
		t.Fatalf("CreateGroupWithExtensions with a value the handler accepts: %v", err)
	}
}

// TestClientDoesNotLoadAStateItsHandlersRefuse checks that the handlers validate a stored state when the Client
// loads it: a group stored by a Client without handlers is not used by one whose handlers refuse its
// GroupContext.
func TestClientDoesNotLoadAStateItsHandlersRefuse(t *testing.T) {
	store := memorystore.NewStore()
	plain := newHandlerTestClient(t, "alice", WithStorage(store, store))
	gid, err := createAppExtGroup(t, plain, "forbidden")
	if err != nil {
		t.Fatalf("CreateGroupWithExtensions without handlers: %v", err)
	}
	guarded := newHandlerTestClient(t, "alice", WithStorage(store, store), WithExtensionHandler(clientAppExtHandler{}))
	_, err = guarded.Epoch(context.Background(), gid)
	assertClientExtensionRejected(t, "loading the stored group", err)
}

// TestClientHandlersRefuseALaterGroupContext checks that the handlers stay registered on the groups the Client
// loads: a GroupContextExtensions commit to a value they refuse fails and the epoch does not change.
func TestClientHandlersRefuseALaterGroupContext(t *testing.T) {
	ctx := context.Background()
	c := newHandlerTestClient(t, "alice", WithExtensionHandler(clientAppExtHandler{}))
	gid, err := createAppExtGroup(t, c, "ok")
	if err != nil {
		t.Fatalf("CreateGroupWithExtensions: %v", err)
	}
	w := tls.NewWriter()
	w.WriteUint16(uint16(clientAppExtType))
	w.WriteVLBytes([]byte("forbidden"))
	if _, err := c.ProposeGroupContextExtensions(ctx, gid, w.Bytes()); err != nil {
		t.Fatalf("ProposeGroupContextExtensions: %v", err)
	}
	_, _, err = c.CommitPendingProposals(ctx, gid)
	assertClientExtensionRejected(t, "CommitPendingProposals", err)
	if epoch, err := c.Epoch(ctx, gid); err != nil || epoch != 0 {
		t.Fatalf("epoch after the refused commit = %d (err %v), want 0", epoch, err)
	}
}

// TestClientJoinsOnlyAGroupContextItSupportsAndAccepts checks the joiner side: a Client with a handler for the
// extension type joins, one without a handler is refused as RFC 9420 §13.4 requires, and one whose handler
// refuses the value is refused with the handler's error instead of ErrNoPendingKeyPackage.
func TestClientJoinsOnlyAGroupContextItSupportsAndAccepts(t *testing.T) {
	ctx := context.Background()
	alice := newHandlerTestClient(t, "alice")
	join := func(t *testing.T, value string, joiner *Client) error {
		t.Helper()
		gid, err := createAppExtGroup(t, alice, value)
		if err != nil {
			t.Fatalf("CreateGroupWithExtensions: %v", err)
		}
		kp, err := joiner.FreshKeyPackageBytes(ctx)
		if err != nil {
			t.Fatalf("FreshKeyPackageBytes: %v", err)
		}
		_, welcome, err := alice.InviteMember(ctx, gid, kp)
		if err != nil {
			t.Fatalf("InviteMember: %v", err)
		}
		_, err = joiner.JoinGroup(ctx, welcome)
		return err
	}

	t.Run("handler accepts the value", func(t *testing.T) {
		if err := join(t, "ok", newHandlerTestClient(t, "bob", WithExtensionHandler(clientAppExtHandler{}))); err != nil {
			t.Fatalf("JoinGroup: %v", err)
		}
	})
	t.Run("no handler for the type", func(t *testing.T) {
		if err := join(t, "ok", newHandlerTestClient(t, "carol")); !errors.Is(err, ErrRequiredExtensionMissing) {
			t.Fatalf("JoinGroup: err = %v, want ErrRequiredExtensionMissing", err)
		}
	})
	t.Run("handler refuses the value", func(t *testing.T) {
		err := join(t, "forbidden", newHandlerTestClient(t, "dave", WithExtensionHandler(clientAppExtHandler{})))
		assertClientExtensionRejected(t, "JoinGroup", err)
	})
}

// TestClientExternalJoinUsesItsHandlers checks that ExternalJoin treats the GroupContext as JoinGroup does: a
// Client with a handler for the extension type joins and the member accepts its Commit, one without a handler is
// refused as RFC 9420 §13.4 requires, and one whose handler refuses the value is refused with the handler's error.
func TestClientExternalJoinUsesItsHandlers(t *testing.T) {
	ctx := context.Background()
	alice := newHandlerTestClient(t, "alice")
	join := func(t *testing.T, value string, joiner *Client) (gid, commit []byte, err error) {
		t.Helper()
		gid, err = createAppExtGroup(t, alice, value)
		if err != nil {
			t.Fatalf("CreateGroupWithExtensions: %v", err)
		}
		gi, err := alice.GroupInfo(ctx, gid)
		if err != nil {
			t.Fatalf("GroupInfo: %v", err)
		}
		_, commit, err = joiner.ExternalJoin(ctx, gi)
		return gid, commit, err
	}

	t.Run("handler accepts the value", func(t *testing.T) {
		gid, commit, err := join(t, "ok", newHandlerTestClient(t, "bob", WithExtensionHandler(clientAppExtHandler{})))
		if err != nil {
			t.Fatalf("ExternalJoin: %v", err)
		}
		if err := alice.ProcessCommit(ctx, gid, commit); err != nil {
			t.Fatalf("member processing the external commit: %v", err)
		}
	})
	t.Run("no handler for the type", func(t *testing.T) {
		if _, _, err := join(t, "ok", newHandlerTestClient(t, "carol")); !errors.Is(err, ErrRequiredExtensionMissing) {
			t.Fatalf("ExternalJoin: err = %v, want ErrRequiredExtensionMissing", err)
		}
	})
	t.Run("handler refuses the value", func(t *testing.T) {
		_, _, err := join(t, "forbidden", newHandlerTestClient(t, "dave", WithExtensionHandler(clientAppExtHandler{})))
		assertClientExtensionRejected(t, "ExternalJoin", err)
	})
}

// TestLateApplicationMessageDependsOnTheCacheStrategy checks the documented behavior of a message of a past epoch
// that arrives after the commit that ended it: with CacheNone it fails with group.ErrUnknownEpoch, with
// CacheAlways it is decrypted from the history kept in memory.
func TestLateApplicationMessageDependsOnTheCacheStrategy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cache CacheStrategy
	}{
		{"CacheNone", CacheNone},
		{"CacheAlways", CacheAlways},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			alice := newHandlerTestClient(t, "alice")
			bob := newHandlerTestClient(t, "bob", WithCacheStrategy(tc.cache))
			gid, err := alice.CreateGroup(ctx)
			if err != nil {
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
			late, err := alice.SendMessage(ctx, gid, []byte("late"))
			if err != nil {
				t.Fatalf("SendMessage: %v", err)
			}
			commit, err := alice.SelfUpdate(ctx, gid)
			if err != nil {
				t.Fatalf("SelfUpdate: %v", err)
			}
			if err := bob.ProcessCommit(ctx, gid, commit); err != nil {
				t.Fatalf("ProcessCommit: %v", err)
			}

			msg, err := bob.ReceiveMessage(ctx, gid, late)
			if tc.cache == CacheNone {
				if !errors.Is(err, group.ErrUnknownEpoch) {
					t.Fatalf("late message with CacheNone: err = %v, want group.ErrUnknownEpoch", err)
				}
				return
			}
			if err != nil || string(msg.Plaintext) != "late" {
				t.Fatalf("late message with CacheAlways: msg = %v, err = %v, want the plaintext", msg, err)
			}
		})
	}
}

// TestLateMessageNamesItsSender checks that a late message is attributed to the member that sent it when that member
// was removed and another one has its leaf now. The Client looked for the sender among the current members, so the
// message of carol was attributed to dave.
func TestLateMessageNamesItsSender(t *testing.T) {
	ctx := context.Background()
	alice := newHandlerTestClient(t, "alice")
	events := make(chan GroupEvent, 16)
	bob := newHandlerTestClient(t, "bob", WithCacheStrategy(CacheAlways), WithEventHandler(func(e GroupEvent) { events <- e }))
	gid, err := alice.CreateGroup(ctx)
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	keyPackage := func(c *Client) []byte {
		t.Helper()
		kp, err := c.FreshKeyPackageBytes(ctx)
		if err != nil {
			t.Fatalf("FreshKeyPackageBytes: %v", err)
		}
		return kp
	}
	_, welcome, err := alice.InviteMember(ctx, gid, keyPackage(bob))
	if err != nil {
		t.Fatalf("InviteMember(bob): %v", err)
	}
	if _, err := bob.JoinGroup(ctx, welcome); err != nil {
		t.Fatalf("JoinGroup(bob): %v", err)
	}
	// Each commit of alice ends an epoch for bob.
	deliver := func(commit []byte, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("commit of alice: %v", err)
		}
		if err := bob.ProcessCommit(ctx, gid, commit); err != nil {
			t.Fatalf("ProcessCommit(bob): %v", err)
		}
	}
	invite := func(c *Client) {
		t.Helper()
		commit, welcome, err := alice.InviteMember(ctx, gid, keyPackage(c))
		deliver(commit, err)
		if _, err := c.JoinGroup(ctx, welcome); err != nil {
			t.Fatalf("JoinGroup: %v", err)
		}
	}

	carol, dave := newHandlerTestClient(t, "carol"), newHandlerTestClient(t, "dave")
	invite(carol)
	first, err := carol.SendMessage(ctx, gid, []byte("first"))
	if err != nil {
		t.Fatalf("SendMessage(carol): %v", err)
	}
	const firstEpoch = 2
	deliver(alice.SelfUpdate(ctx, gid))
	deliver(alice.RemoveMember(ctx, gid, []byte("carol")))
	invite(dave)
	second, err := dave.SendMessage(ctx, gid, []byte("second"))
	if err != nil {
		t.Fatalf("SendMessage(dave): %v", err)
	}

	for _, want := range []struct {
		msg            []byte
		text, identity string
		epoch          uint64
	}{
		{first, "first", "carol", firstEpoch},
		{second, "second", "dave", firstEpoch + 3},
	} {
		got, err := bob.ReceiveMessage(ctx, gid, want.msg)
		if err != nil {
			t.Fatalf("ReceiveMessage(%s): %v", want.text, err)
		}
		if string(got.Plaintext) != want.text || string(got.SenderIdentity) != want.identity || got.Epoch != want.epoch {
			t.Errorf("got %q from %s in epoch %d, want %q from %s in epoch %d",
				got.Plaintext, got.SenderIdentity, got.Epoch, want.text, want.identity, want.epoch)
		}
		if got.SenderLeafIdx != 2 {
			t.Errorf("%s: sender leaf = %d, want 2, which carol and dave had", want.text, got.SenderLeafIdx)
		}
		if e := awaitEventType(t, events, EventMessageReceived); string(e.MemberIdentity) != want.identity || e.Epoch != want.epoch {
			t.Errorf("%s: event from %s in epoch %d, want %s in epoch %d", want.text, e.MemberIdentity, e.Epoch, want.identity, want.epoch)
		}
	}
}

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

				if err := resyncAsAlice(t, g, c.sigKey); !errors.Is(err, refused) {
					t.Fatalf("external resync on the loaded group: err = %v, want the policy's refusal", err)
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

// resyncAsAlice has g process an external commit in which a new leaf for alice replaces her leaf 0, and
// returns the error. The policy of g is the only thing that refuses it.
func resyncAsAlice(t *testing.T, g *group.Group, sigKey *ciphersuite.SignaturePrivateKey) error {
	t.Helper()
	info, err := g.GetGroupInfo(sigKey)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	joinerKey, err := ciphersuite.GenerateSignaturePrivateKeyForCS(g.CipherSuite())
	if err != nil {
		t.Fatalf("GenerateSignaturePrivateKeyForCS: %v", err)
	}
	prior := group.LeafNodeIndex(0)
	_, staged, err := group.ExternalCommit(info, g.CipherSuite(), joinerKey, joinerKey.PublicKey(), &prior,
		credentials.NewBasicCredential([]byte("alice")))
	if err != nil {
		t.Fatalf("ExternalCommit: %v", err)
	}
	return g.ProcessReceivedCommit(staged.AuthenticatedContent(), 0, g.MyLeafEncryptionKey())
}
