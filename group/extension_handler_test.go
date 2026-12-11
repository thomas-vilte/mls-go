package group

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
)

// stubHandler is a minimal ExtensionHandler for testing.
type stubHandler struct {
	typ        mlsext.ExtensionType
	validateFn func(ctx context.Context, gc *GroupContext) error
}

func (h *stubHandler) Type() mlsext.ExtensionType { return h.typ }
func (h *stubHandler) Marshal() []byte            { return nil }
func (h *stubHandler) Unmarshal(_ []byte) error   { return nil }
func (h *stubHandler) Validate(ctx context.Context, gc *GroupContext) error {
	if h.validateFn != nil {
		return h.validateFn(ctx, gc)
	}
	return nil
}

func TestValidateAll_SkipsUnknownExtensions(t *testing.T) {
	t.Parallel()
	reg := NewExtensionHandlerRegistry()
	// Register handler for type 0xFF01 only.
	reg.Register(&stubHandler{typ: 0xFF01})

	gc := &GroupContext{
		Extensions: []Extension{
			{Type: 0xFF01, Data: []byte("known")},
			{Type: 0xFF02, Data: []byte("unknown")},
		},
	}
	// ValidateAll should NOT return ErrUnknownExtension for unregistered types.
	if err := reg.ValidateAll(context.Background(), gc); err != nil {
		t.Fatalf("ValidateAll should skip unknown extensions, got: %v", err)
	}
}

func TestValidateAll_CallsRegisteredHandler(t *testing.T) {
	t.Parallel()
	called := false
	reg := NewExtensionHandlerRegistry()
	reg.Register(&stubHandler{
		typ: 0xFF01,
		validateFn: func(_ context.Context, _ *GroupContext) error {
			called = true
			return nil
		},
	})

	gc := &GroupContext{
		Extensions: []Extension{
			{Type: 0xFF01, Data: []byte("data")},
		},
	}
	if err := reg.ValidateAll(context.Background(), gc); err != nil {
		t.Fatalf("ValidateAll: %v", err)
	}
	if !called {
		t.Fatal("expected registered handler to be called")
	}
}

func TestValidateAllStrict_ReturnsErrUnknownExtension(t *testing.T) {
	t.Parallel()
	reg := NewExtensionHandlerRegistry()
	// No handlers registered.

	gc := &GroupContext{
		Extensions: []Extension{
			{Type: 0xFF02, Data: []byte("unknown")},
		},
	}
	err := reg.ValidateAllStrict(context.Background(), gc)
	if !errors.Is(err, ErrUnknownExtension) {
		t.Fatalf("expected ErrUnknownExtension, got: %v", err)
	}
}

func TestValidateAllStrict_PassesKnownExtensions(t *testing.T) {
	t.Parallel()
	reg := NewExtensionHandlerRegistry()
	reg.Register(&stubHandler{typ: 0xFF01})

	gc := &GroupContext{
		Extensions: []Extension{
			{Type: 0xFF01, Data: []byte("known")},
		},
	}
	if err := reg.ValidateAllStrict(context.Background(), gc); err != nil {
		t.Fatalf("ValidateAllStrict should pass for registered extensions, got: %v", err)
	}
}

func TestValidateAllStrict_PropagatesHandlerError(t *testing.T) {
	t.Parallel()
	handlerErr := errors.New("validation failed")
	reg := NewExtensionHandlerRegistry()
	reg.Register(&stubHandler{
		typ: 0xFF01,
		validateFn: func(_ context.Context, _ *GroupContext) error {
			return handlerErr
		},
	})

	gc := &GroupContext{
		Extensions: []Extension{
			{Type: 0xFF01, Data: []byte("data")},
		},
	}
	err := reg.ValidateAllStrict(context.Background(), gc)
	if !errors.Is(err, handlerErr) {
		t.Fatalf("expected handler error, got: %v", err)
	}
}

func TestValidateAll_NilRegistry(t *testing.T) {
	t.Parallel()
	var reg *ExtensionHandlerRegistry
	gc := &GroupContext{Extensions: []Extension{{Type: 0xFF01}}}
	if err := reg.ValidateAll(context.Background(), gc); err != nil {
		t.Fatalf("nil ValidateAll should return nil, got: %v", err)
	}
	if err := reg.ValidateAllStrict(context.Background(), gc); err != nil {
		t.Fatalf("nil ValidateAllStrict should return nil, got: %v", err)
	}
}

func TestValidateAll_NilGroupContext(t *testing.T) {
	t.Parallel()
	reg := NewExtensionHandlerRegistry()
	if err := reg.ValidateAll(context.Background(), nil); err != nil {
		t.Fatalf("nil GroupContext should return nil, got: %v", err)
	}
	if err := reg.ValidateAllStrict(context.Background(), nil); err != nil {
		t.Fatalf("nil GroupContext should return nil, got: %v", err)
	}
}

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

// appExtGroupInfo returns a new group of alice whose GroupContext sets appExtType to value and requires it in
// required_capabilities, with its GroupInfo.
func appExtGroupInfo(t *testing.T, value string) (*Group, *Info) {
	t.Helper()
	alice := newTestUserWithExtension(t, "alice", uint16(appExtType))
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	required := (&mlsext.RequiredCapabilitiesExtension{Extensions: []mlsext.ExtensionType{appExtType}}).Marshal()
	exts := append(appExt(value), Extension{Type: mlsext.ExtensionTypeRequiredCapabilities, Data: required})
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv, WithExtensions(exts))
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	gi, err := g.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	return g, gi
}

// TestExternalCommitWithHandlersJoinsAGroupWithTheirExtension checks that a handler given to
// ExternalCommitWithOptions makes its extension type supported, as for a Welcome: the joiner's LeafNode lists
// the type that required_capabilities asks for, the member accepts the Commit, and the new group keeps the
// handler.
func TestExternalCommitWithHandlersJoinsAGroupWithTheirExtension(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	g, gi := appExtGroupInfo(t, "ok")
	joiner := newTestUser(t, "carol")
	cred := joiner.kp.LeafNode.Credential

	if _, _, err := ExternalCommit(gi, cs, joiner.sigPriv, joiner.sigPub, nil, cred); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Fatalf("control: ExternalCommit without handlers: err = %v, want ErrRequiredExtensionMissing", err)
	}

	joined, staged, err := ExternalCommitWithOptions(context.Background(), gi, cs, joiner.sigPriv, joiner.sigPub, nil, cred,
		WithJoinExtensionHandlers(appExtHandler{}))
	if err != nil {
		t.Fatalf("ExternalCommitWithOptions with a handler for the type: %v", err)
	}
	if caps := staged.commit.Path.LeafNode.Capabilities; !slices.Contains(caps.Extensions, uint16(appExtType)) {
		t.Errorf("joiner capabilities list extensions %v, want them to include 0x%04x", caps.Extensions, uint16(appExtType))
	}
	if err := g.ProcessReceivedCommit(staged.authenticatedContent, 0, g.myLeafEncryptionKey); err != nil {
		t.Fatalf("member processing the external commit: %v", err)
	}
	if g.Epoch() != joined.Epoch() {
		t.Fatalf("member at epoch %d, joiner at epoch %d", g.Epoch(), joined.Epoch())
	}
	assertExtensionRejected(t, "commit on the joined group", commitAppExt(t, joined, joiner.sigPriv, "forbidden"))
}

// TestExternalJoinerListsTheExtensionTypesItsHandlersSupport checks that the joiner's LeafNode lists a
// GroupContext extension type that only a handler supports, even when required_capabilities does not ask for it.
func TestExternalJoinerListsTheExtensionTypesItsHandlersSupport(t *testing.T) {
	g, _ := appExtGroupInfo(t, "ok")
	cred := credentials.NewBasicCredentialFromString("carol")
	cfg := &joinConfig{}
	WithJoinExtensionHandlers(appExtHandler{})(cfg)
	caps, err := externalJoinerCapabilities(g.cipherSuite, cred, g.ratchetTree, appExt("ok"), cfg)
	if err != nil {
		t.Fatalf("externalJoinerCapabilities: %v", err)
	}
	if !slices.Contains(caps.Extensions, uint16(appExtType)) {
		t.Errorf("capabilities list extensions %v, want them to include 0x%04x", caps.Extensions, uint16(appExtType))
	}
}

// TestExternalCommitHandlersRefuseTheGroupContext checks that the joiner does not build a Commit for a
// GroupContext its handlers refuse.
func TestExternalCommitHandlersRefuseTheGroupContext(t *testing.T) {
	_, gi := appExtGroupInfo(t, "forbidden")
	joiner := newTestUser(t, "carol")
	_, _, err := ExternalCommitWithOptions(context.Background(), gi, ciphersuite.MLS128DHKEMP256, joiner.sigPriv,
		joiner.sigPub, nil, joiner.kp.LeafNode.Credential, WithJoinExtensionHandlers(appExtHandler{}))
	assertExtensionRejected(t, "ExternalCommitWithOptions", err)
}

// TestExternalCommitRefusesWelcomeOnlyOptions checks that the join options that only apply to a Welcome are
// refused instead of being ignored.
func TestExternalCommitRefusesWelcomeOnlyOptions(t *testing.T) {
	_, gi := appExtGroupInfo(t, "ok")
	joiner := newTestUser(t, "carol")
	for name, opt := range map[string]JoinOption{
		"WithExternalRatchetTree": WithExternalRatchetTree([]byte{0x01}),
		"WithIdentityEquivalence": WithIdentityEquivalence(sameCredentialIdentity),
		"WithResumptionContext": WithResumptionContext(func([]byte, uint64, schedule.ResumptionPSKUsage) (*ResumptionContext, error) {
			return nil, nil
		}),
	} {
		_, _, err := ExternalCommitWithOptions(context.Background(), gi, ciphersuite.MLS128DHKEMP256, joiner.sigPriv,
			joiner.sigPub, nil, joiner.kp.LeafNode.Credential, WithJoinExtensionHandlers(appExtHandler{}), opt)
		if !errors.Is(err, errJoinOptionNotForExternalCommit) {
			t.Errorf("%s: err = %v, want errJoinOptionNotForExternalCommit", name, err)
		}
	}
}

// newExternalSendersPayload encodes an external_senders payload with one sender whose signature key is key,
// followed by trailing.
func newExternalSendersPayload(key, trailing []byte) []byte {
	entry := tls.NewWriter()
	entry.WriteVLBytes(key)
	entry.WriteRaw(credentials.NewBasicCredentialFromString("ext").Marshal())
	w := tls.NewWriter()
	w.WriteVLBytes(entry.Bytes())
	w.WriteRaw(trailing)
	return w.Bytes()
}

// TestExternalSendersParserRejectsTrailingBytesAndEmptyKeys checks that parseExternalSenders accepts exactly the
// vector of RFC 9420 §12.1.8.1: bytes after it or a sender with an empty signature_key make the payload invalid.
func TestExternalSendersParserRejectsTrailingBytesAndEmptyKeys(t *testing.T) {
	key := newTestUser(t, "external sender").sigPub.AsSlice()

	if _, err := parseExternalSenders(newExternalSendersPayload(key, nil)); err != nil {
		t.Fatalf("well-formed external_senders: %v", err)
	}
	if _, err := parseExternalSenders(newExternalSendersPayload(key, []byte{0xde, 0xad})); err == nil {
		t.Error("external_senders with trailing bytes was accepted")
	}
	if _, err := parseExternalSenders(newExternalSendersPayload(nil, nil)); err == nil {
		t.Error("external sender with an empty signature_key was accepted")
	}
}

// TestGroupContextExtensionPayloadsMustParse checks that the payload of the GroupContext extensions this
// library knows is validated when a group is created, when a GroupContextExtensions proposal is received or
// filtered for a commit, and when a Welcome is joined. The ApplicationID control checks that another extension
// type is still accepted in each of them.
func TestGroupContextExtensionPayloadsMustParse(t *testing.T) {
	tests := []struct {
		name string
		exts []Extension
		bad  bool
	}{
		{"external_senders that does not parse", []Extension{{Type: mlsext.ExtensionTypeExternalSenders, Data: []byte{0xff, 0xff, 0xff}}}, true},
		{"required_capabilities that does not parse", []Extension{{Type: mlsext.ExtensionTypeRequiredCapabilities, Data: []byte{0xff}}}, true},
		{"application ID extension", []Extension{{Type: mlsext.ExtensionTypeApplicationID, Data: mlsext.NewApplicationIDExtension([]byte("app")).Marshal()}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name+"/group creation", func(t *testing.T) {
			alice := newTestUser(t, "alice")
			gid, err := NewGroupIDRandom()
			if err != nil {
				t.Fatal(err)
			}
			_, err = NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv, WithExtensions(tt.exts))
			if tt.bad && err == nil {
				t.Error("NewGroup accepted the payload")
			}
			if !tt.bad && err != nil {
				t.Errorf("NewGroup: %v", err)
			}
		})

		t.Run(tt.name+"/GroupContextExtensions proposal", func(t *testing.T) {
			alice := newTestUser(t, "alice")
			groups := newGroupWithMembers(t, alice, newTestUser(t, "bob"))
			aliceGroup, bobGroup := groups[0], groups[1]

			_, err := newGroupProposalFilter(bobGroup).FilterAndValidateProposals(
				[]FilteredProposal{{Proposal: NewGroupContextExtensionsProposal(tt.exts), Sender: 0}}, nil)
			if tt.bad && !errors.Is(err, ErrInvalidProposal) {
				t.Errorf("receiver: err=%v, want ErrInvalidProposal", err)
			}
			if !tt.bad && err != nil {
				t.Errorf("receiver: %v", err)
			}

			aliceGroup.proposals.AddProposal(NewGroupContextExtensionsProposal(tt.exts), aliceGroup.ownLeafIndex)
			_, err = aliceGroup.FilterProposalsForCommit(nil)
			if tt.bad && !errors.Is(err, ErrInvalidProposal) {
				t.Errorf("committer: err=%v, want ErrInvalidProposal", err)
			}
			if !tt.bad && err != nil {
				t.Errorf("committer: %v", err)
			}
		})

		t.Run(tt.name+"/Welcome", func(t *testing.T) {
			alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
			gid, err := NewGroupIDRandom()
			if err != nil {
				t.Fatal(err)
			}
			g, err := NewGroup(gid, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
			if err != nil {
				t.Fatalf("NewGroup: %v", err)
			}
			// Set the extensions after creation, as a committer that skipped the check would have them.
			g.groupContext.Extensions = tt.exts
			if _, err := g.AddMember(bob.kp); err != nil {
				t.Fatalf("AddMember: %v", err)
			}
			sc, err := g.Commit(alice.sigPriv, alice.sigPub, nil)
			if err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if err := g.MergeCommit(sc); err != nil {
				t.Fatalf("MergeCommit: %v", err)
			}
			w, err := g.CreateWelcomeWithOpts([]*keypackages.KeyPackage{bob.kp}, alice.sigPriv,
				WithJoinerSecret(sc.JoinerSecret()), WithStagedCommit(sc))
			if err != nil {
				t.Fatalf("CreateWelcome: %v", err)
			}
			_, err = JoinFromWelcome(w, bob.kp, bob.priv, nil)
			if tt.bad && !errors.Is(err, ErrGroupInfoUnmarshal) {
				t.Errorf("JoinFromWelcome: err=%v, want ErrGroupInfoUnmarshal", err)
			}
			if !tt.bad && err != nil {
				t.Errorf("JoinFromWelcome: %v", err)
			}
		})
	}
}
