package group

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/keypackages"
)

// appExtType is an application extension type that the library does not know.
const appExtType = mlsext.ExtensionType(0xF0AA)

var errAppExtForbidden = errors.New("application extension value is forbidden")

// appExtHandler handles appExtType and refuses a GroupContext whose appExtType extension carries "forbidden".
type appExtHandler struct{}

func (appExtHandler) Type() mlsext.ExtensionType { return appExtType }
func (appExtHandler) Marshal() []byte            { return nil }
func (appExtHandler) Unmarshal(_ []byte) error   { return nil }
func (appExtHandler) Validate(_ context.Context, gc *GroupContext) error {
	for _, ext := range gc.Extensions {
		if ext.Type == appExtType && string(ext.Data) == "forbidden" {
			return errAppExtForbidden
		}
	}
	return nil
}

// otherExtHandler handles another application extension type and accepts every value.
type otherExtHandler struct{ appExtHandler }

func (otherExtHandler) Type() mlsext.ExtensionType                    { return appExtType + 1 }
func (otherExtHandler) Validate(context.Context, *GroupContext) error { return nil }

func appExt(value string) []Extension {
	return []Extension{{Type: appExtType, Data: []byte(value)}}
}

// commitAppExt makes g commit a GroupContextExtensions proposal that sets appExtType to value, and merges it.
func commitAppExt(t *testing.T, g *Group, sigPriv *ciphersuite.SignaturePrivateKey, value string) error {
	t.Helper()
	g.proposals.AddProposal(NewGroupContextExtensionsProposal(appExt(value)), g.ownLeafIndex)
	staged, err := g.Commit(sigPriv, sigPriv.PublicKey(), nil)
	if err != nil {
		return err
	}
	return g.MergeCommit(staged)
}

func assertExtensionRejected(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrExtensionRejected) || !errors.Is(err, errAppExtForbidden) {
		t.Fatalf("%s: err = %v, want ErrExtensionRejected wrapping the handler's error", what, err)
	}
}

// TestExtensionHandlersValidateTheGroupContextANewGroupStartsWith checks that NewGroup and NewGroupFromReInit
// refuse a starting GroupContext that a handler given with WithExtensionHandler refuses, as later GroupContexts
// are refused.
func TestExtensionHandlersValidateTheGroupContextANewGroupStartsWith(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", uint16(appExtType))
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	_, err = NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv,
		WithExtensions(appExt("forbidden")), WithExtensionHandler(appExtHandler{}))
	assertExtensionRejected(t, "NewGroup", err)

	reInit := makeReInitProposal([]byte("reinit-group-id"))
	reInit.Extensions = appExt("forbidden")
	resumptionSecret := ciphersuite.NewSecret(bytes.Repeat([]byte{0xAB}, 32))
	_, err = NewGroupFromReInit(reInit, resumptionSecret, []byte("old-group-id"), 0, alice.kp, alice.priv,
		WithExtensionHandler(appExtHandler{}))
	assertExtensionRejected(t, "NewGroupFromReInit", err)

	if _, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv,
		WithExtensions(appExt("ok")), WithExtensionHandler(appExtHandler{})); err != nil {
		t.Fatalf("NewGroup with a value the handler accepts: %v", err)
	}
}

// TestSetExtensionHandlersRefusesTheCurrentGroupContext checks that SetExtensionHandlers validates the group's
// current GroupContext, and that handlers that refuse it are not registered.
func TestSetExtensionHandlersRefusesTheCurrentGroupContext(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", uint16(appExtType))
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv, WithExtensions(appExt("forbidden")))
	if err != nil {
		t.Fatalf("NewGroup without handlers: %v", err)
	}
	if err := g.SetExtensionHandlers(context.Background()); err != nil {
		t.Fatalf("SetExtensionHandlers without handlers: %v", err)
	}
	assertExtensionRejected(t, "SetExtensionHandlers", g.SetExtensionHandlers(context.Background(), appExtHandler{}))
	if g.extensionHandlers != nil {
		t.Fatal("handlers were registered although they refused the GroupContext")
	}
}

// TestRestoredGroupRefusesAGroupContextItsHandlersRefuse checks that handlers registered again on a restored
// group with SetExtensionHandlers refuse a GroupContext change, as they did on the live group. Handlers are not
// part of the saved state.
func TestRestoredGroupRefusesAGroupContextItsHandlersRefuse(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", uint16(appExtType))
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv,
		WithExtensions(appExt("ok")), WithExtensionHandler(appExtHandler{}))
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	state, err := g.MarshalState()
	if err != nil {
		t.Fatalf("MarshalState: %v", err)
	}
	restored, err := UnmarshalGroupState(state)
	if err != nil {
		t.Fatalf("UnmarshalGroupState: %v", err)
	}
	if err := restored.SetExtensionHandlers(context.Background(), appExtHandler{}); err != nil {
		t.Fatalf("SetExtensionHandlers: %v", err)
	}
	assertExtensionRejected(t, "commit on the restored group", commitAppExt(t, restored, alice.sigPriv, "forbidden"))
}

// welcomeToAppExtGroup returns a Welcome for bob to a group whose GroupContext has appExtType set to value.
func welcomeToAppExtGroup(t *testing.T, value string) (*Welcome, *testUser) {
	t.Helper()
	alice := newTestUserWithExtension(t, "alice", uint16(appExtType))
	bob := newTestUserWithExtension(t, "bob", uint16(appExtType))
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv, WithExtensions(appExt(value)))
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	if _, err := g.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	staged, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	joinerSecret := staged.JoinerSecret()
	if err := g.MergeCommit(staged); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}
	welcome, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sigPriv,
		WithJoinerSecret(joinerSecret), WithStagedCommit(staged))
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	return welcome, bob
}

// TestJoinRefusesAGroupContextTheHandlersRefuse checks that a joiner with WithJoinExtensionHandlers does not join
// a group whose GroupContext its handlers refuse, and that the Welcome is left as it was.
func TestJoinRefusesAGroupContextTheHandlersRefuse(t *testing.T) {
	welcome, bob := welcomeToAppExtGroup(t, "forbidden")
	before := welcome.GroupInfo
	_, err := JoinFromWelcomeWithOptions(context.Background(), welcome, bob.kp, bob.priv, nil,
		WithJoinExtensionHandlers(appExtHandler{}))
	assertExtensionRejected(t, "join", err)
	if welcome.GroupInfo != before {
		t.Fatal("a refused join changed the Welcome")
	}
}

// TestJoinNeedsAHandlerForAnUnknownExtensionType checks RFC 9420 §13.4: a joiner refuses a GroupContext
// extension of a type it does not support, and a handler for the type makes it supported.
func TestJoinNeedsAHandlerForAnUnknownExtensionType(t *testing.T) {
	welcome, bob := welcomeToAppExtGroup(t, "ok")
	if _, err := JoinFromWelcomeWithOptions(context.Background(), welcome, bob.kp, bob.priv, nil); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Fatalf("join without a handler for the type: err = %v, want ErrRequiredExtensionMissing", err)
	}
	if _, err := JoinFromWelcomeWithOptions(context.Background(), welcome, bob.kp, bob.priv, nil,
		WithJoinExtensionHandlers(otherExtHandler{})); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Fatalf("join with a handler for another type only: err = %v, want ErrRequiredExtensionMissing", err)
	}
	if _, err := JoinFromWelcomeWithOptions(context.Background(), welcome, bob.kp, bob.priv, nil,
		WithJoinExtensionHandlers(otherExtHandler{}, appExtHandler{})); err != nil {
		t.Fatalf("join with a handler for the type: %v", err)
	}
}

// TestJoinedGroupKeepsTheJoinHandlers checks that the handlers given to the join are registered on the joined
// group, so that it refuses a later GroupContext they refuse.
func TestJoinedGroupKeepsTheJoinHandlers(t *testing.T) {
	welcome, bob := welcomeToAppExtGroup(t, "ok")
	g, err := JoinFromWelcomeWithOptions(context.Background(), welcome, bob.kp, bob.priv, nil,
		WithJoinExtensionHandlers(appExtHandler{}))
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	assertExtensionRejected(t, "commit on the joined group", commitAppExt(t, g, bob.sigPriv, "forbidden"))
}

// TestExternalCommitStillRefusesAnUnknownExtensionType checks that the joiner of an external commit, which takes
// no handlers, still refuses a GroupContext extension of a type the library does not support.
func TestExternalCommitStillRefusesAnUnknownExtensionType(t *testing.T) {
	alice := newTestUserWithExtension(t, "alice", uint16(appExtType))
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv, WithExtensions(appExt("ok")))
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	gi, err := g.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	joiner := newTestUser(t, "carol")
	if _, _, err := ExternalCommit(gi, ciphersuite.MLS128DHKEMP256, joiner.sigPriv, joiner.sigPub, nil, joiner.kp.LeafNode.Credential); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Fatalf("ExternalCommit into a group with an unknown extension type: err = %v, want ErrRequiredExtensionMissing", err)
	}
}
