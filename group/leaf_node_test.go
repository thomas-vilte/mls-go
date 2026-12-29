package group

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/secrettree"
	"github.com/thomas-vilte/mls-go/treesync"
)

const (
	basicCredentialType = uint16(credentials.BasicCredential)
	x509CredentialType  = uint16(credentials.X509Credential)
)

// newTestUserWithCredentialTypes returns a user with a Basic credential whose KeyPackage capabilities
// list credTypes.
func newTestUserWithCredentialTypes(t *testing.T, name string, credTypes ...uint16) *testUser {
	t.Helper()
	u := newTestUser(t, name)
	u.kp.LeafNode.Capabilities.Credentials = credTypes
	resignKeyPackage(t, u.kp, u.sigPriv)
	return u
}

// newMixedCredentialGroups returns the groups of alice, who holds an X.509 credential, and of bob,
// who holds a Basic one. Both leaves list the two credential types.
func newMixedCredentialGroups(t *testing.T) (aliceGroup, bobGroup *Group, alice, bob *testUser) {
	t.Helper()
	key := newCredentialBindingTestKey(t)
	alice = newCredentialBindingTestUser(t, key, key)
	bob = newTestUserWithCredentialTypes(t, "bob", basicCredentialType, x509CredentialType)
	groups := newGroupWithMembers(t, alice, bob)
	return groups[0], groups[1], alice, bob
}

// TestLeafNodeMustListItsOwnCredentialType checks that a LeafNode whose capabilities do not list the
// type of its own credential is refused, in a KeyPackage and in an Update (RFC 9420 §7.2). It was
// accepted.
func TestLeafNodeMustListItsOwnCredentialType(t *testing.T) {
	g, _ := createTestGroup(t)
	bob := newTestUserWithCredentialTypes(t, "bob", x509CredentialType)
	if err := bob.kp.Validate(); err == nil {
		t.Errorf("KeyPackage.Validate accepted a Basic credential with capabilities.credentials [X.509]")
	}
	if err := treesync.ValidateLeafNode(keyPackageLeafToTreeSync(bob.kp.LeafNode), g.cipherSuite); err == nil {
		t.Errorf("treesync.ValidateLeafNode accepted a Basic credential with capabilities.credentials [X.509]")
	}
	if _, err := g.AddMember(bob.kp); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("AddMember: got %v, want ErrInvalidProposal", err)
	}

	aliceGroup, bobGroup, _, bobUser := newMixedCredentialGroups(t)
	validate := func(p *Proposal) error {
		return treesync.ValidateLeafNodeWithContext(keyPackageLeafToTreeSync(p.Update.LeafNode), bobGroup.cipherSuite,
			bobGroup.groupContext.GroupID.AsSlice(), uint32(bobGroup.ownLeafIndex))
	}
	listed := newSignedUpdateWithLeaf(t, bobGroup, bobUser, func(*treesync.LeafNodeData) {})
	if err := validate(listed); err != nil {
		t.Fatalf("control: Update that lists its credential type: %v", err)
	}
	unlisted := newSignedUpdateWithLeaf(t, bobGroup, bobUser, func(leaf *treesync.LeafNodeData) {
		leaf.Capabilities.Credentials = []uint16{x509CredentialType}
	})
	if err := validate(unlisted); err == nil {
		t.Errorf("treesync.ValidateLeafNodeWithContext accepted an Update that does not list its Basic credential")
	}
	list := []FilteredProposal{{Proposal: unlisted, Sender: bobGroup.ownLeafIndex}}
	if _, err := newGroupProposalFilter(aliceGroup).FilterAndValidateProposals(list, nil); err == nil {
		t.Errorf("received Update that does not list its credential type: got nil, want an error")
	}
}

// TestKeyPackageExtensionsMustBeListedInCapabilities checks that an extension of a KeyPackage must be
// listed in the capabilities of its LeafNode, unless it is a default extension type (RFC 9420 §7.2,
// §10) or a GREASE value (§13.5). It was not checked.
func TestKeyPackageExtensionsMustBeListedInCapabilities(t *testing.T) {
	cases := []struct {
		name    string
		ext     uint16
		listed  bool
		wantErr bool
	}{
		{"unlisted private extension", 0xFF00, false, true},
		{"listed private extension", 0xFF00, true, false},
		{"reserved type 0x0000", 0x0000, false, true},
		{"default extension type 0x0005", 0x0005, false, false},
		{"first non-default type 0x0006", 0x0006, false, true},
		{"GREASE 0x0A0A", 0x0A0A, false, false},
		{"GREASE 0x8A8A", 0x8A8A, false, false},
		{"GREASE 0xEAEA", 0xEAEA, false, false},
		{"0xFAFA is not GREASE", 0xFAFA, false, true},
		{"0x0A1A is not GREASE", 0x0A1A, false, true},
		{"0x8B8B is not GREASE", 0x8B8B, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g, _ := createTestGroup(t)
			bob := newTestUser(t, "bob")
			bob.kp.Extensions = []keypackages.Extension{{Type: extensions.ExtensionType(tc.ext), Data: []byte{1}}}
			if tc.listed {
				bob.kp.LeafNode.Capabilities.Extensions = append(bob.kp.LeafNode.Capabilities.Extensions, tc.ext)
			}
			resignKeyPackage(t, bob.kp, bob.sigPriv)
			err := bob.kp.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("KeyPackage.Validate: got %v, want error %v", err, tc.wantErr)
			}
			_, err = g.AddMember(bob.kp)
			if tc.wantErr && !errors.Is(err, ErrInvalidProposal) {
				t.Errorf("AddMember: got %v, want ErrInvalidProposal", err)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("AddMember: %v", err)
			}
		})
	}
}

// TestLeafNodeGREASEExtensionsNeedNotBeListed checks that a LeafNode extension of a GREASE type is
// accepted when its capabilities do not list it, since a receiver ignores GREASE values (RFC 9420
// §13.5), and that another unlisted extension is still refused (§7.2).
func TestLeafNodeGREASEExtensionsNeedNotBeListed(t *testing.T) {
	for _, tc := range []struct {
		ext     uint16
		wantErr bool
	}{{0x5A5A, false}, {0x5A5B, true}} {
		g, _ := createTestGroup(t)
		bob := newTestUser(t, "bob")
		bob.kp.LeafNode.Extensions = []keypackages.Extension{{Type: extensions.ExtensionType(tc.ext), Data: []byte{1}}}
		resignKeyPackage(t, bob.kp, bob.sigPriv)
		if err := bob.kp.LeafNode.Validate(); (err != nil) != tc.wantErr {
			t.Errorf("LeafNode.Validate with unlisted extension 0x%04x: got %v, want error %v", tc.ext, err, tc.wantErr)
		}
		if err := treesync.ValidateLeafNode(keyPackageLeafToTreeSync(bob.kp.LeafNode), g.cipherSuite); (err != nil) != tc.wantErr {
			t.Errorf("treesync.ValidateLeafNode with unlisted extension 0x%04x: got %v, want error %v", tc.ext, err, tc.wantErr)
		}
	}
}

// TestLeafNodeExtensionsAreKept checks that a member keeps the extensions of its LeafNode when it creates a group,
// when another member commits its Update, and when it sends a commit with an UpdatePath. NewGroup dropped them but
// kept the signature that covers them, so nobody could join, and the other two replaced the leaf with one without
// extensions.
func TestLeafNodeExtensionsAreKept(t *testing.T) {
	newUser := func(name string) *testUser {
		u := newTestUser(t, name)
		ln := u.kp.LeafNode
		ln.Capabilities.Extensions = append(ln.Capabilities.Extensions, requiredTestExtension)
		ln.Extensions = []keypackages.Extension{
			{Type: requiredTestExtension, Data: []byte("data of " + name)},
			{Type: 0x5A5A, Data: nil}, // GREASE
		}
		resignKeyPackage(t, u.kp, u.sigPriv)
		return u
	}
	alice, bob := newUser("alice"), newUser("bob")
	want := [][][]byte{
		keyPackageExtensionsToTreeSync(alice.kp.LeafNode.Extensions),
		keyPackageExtensionsToTreeSync(bob.kp.LeafNode.Extensions),
	}

	// Bob joins with a Welcome of a commit without a path, so alice's leaf is still the one of NewGroup.
	groups := newGroupWithMembers(t, alice, bob)
	aliceGroup, bobGroup := groups[0], groups[1]
	check := func(when string, sources ...uint8) {
		t.Helper()
		for name, g := range map[string]*Group{"alice": aliceGroup, "bob": bobGroup} {
			for i, wantExts := range want {
				leaf := g.ratchetTree.GetLeaf(treesync.LeafIndex(i)).LeafData
				if leaf.LeafNodeSource != sources[i] {
					t.Fatalf("%s: leaf %d in the tree of %s has source %d, want %d", when, i, name, leaf.LeafNodeSource, sources[i])
				}
				if !slices.EqualFunc(leaf.Extensions, wantExts, bytes.Equal) {
					t.Errorf("%s: leaf %d in the tree of %s has extensions %x, want %x", when, i, name, leaf.Extensions, wantExts)
				}
				if err := treesync.ValidateLeafNodeWithContext(leaf, g.cipherSuite, g.groupContext.GroupID.AsSlice(), uint32(i)); err != nil {
					t.Errorf("%s: leaf %d in the tree of %s: %v", when, i, name, err)
				}
			}
		}
		if !bytes.Equal(aliceGroup.ratchetTree.TreeHash(), bobGroup.ratchetTree.TreeHash()) {
			t.Errorf("%s: the trees of alice and bob differ", when)
		}
	}
	const keyPackage, update, commit = 1, 2, 3
	check("after joining", keyPackage, keyPackage)

	_, pm := newSignedUpdateMessage(t, bobGroup, bob.sigPriv)
	if err := aliceGroup.ProcessPublicMessage(pm); err != nil {
		t.Fatalf("ProcessPublicMessage: %v", err)
	}
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(alice): %v", err)
	}
	if err := bobGroup.ProcessReceivedCommit(sc.AuthenticatedContent(), 0, bobGroup.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("ProcessReceivedCommit(bob): %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(alice): %v", err)
	}
	check("after alice commits the Update of bob", commit, update)

	sc, err = bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(bob): %v", err)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.AuthenticatedContent(), 1, aliceGroup.MyLeafEncryptionKey()); err != nil {
		t.Fatalf("ProcessReceivedCommit(alice): %v", err)
	}
	if err := bobGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(bob): %v", err)
	}
	check("after a commit of bob with a path", commit, commit)
}

// TestSelfUpdateRefusesMalformedLeafNodeExtensions checks that SelfUpdate returns an error, and does not replace the
// pending key, when the own leaf has an extension that does not parse.
func TestSelfUpdateRefusesMalformedLeafNodeExtensions(t *testing.T) {
	tests := []struct {
		name string
		raw  []byte
		want string
	}{
		{"truncated type", []byte{0xF0}, "reading extension_type"},
		{"truncated data", []byte{0xF0, 0x01, 0x02, 0xAA}, "reading extension_data"},
		{"trailing bytes", []byte{0xF0, 0x01, 0x00, 0xAA}, "1 bytes after extension 0xf001"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alice := newTestUser(t, "alice")
			g := newGroupWithMembers(t, alice)[0]
			g.ratchetTree.GetLeaf(0).LeafData.Extensions = [][]byte{tt.raw}

			_, err := g.SelfUpdate(alice.sigPriv)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("SelfUpdate: got error %v, want one with %q", err, tt.want)
			}
			if g.pendingUpdatePrivKey != nil {
				t.Error("SelfUpdate stored a pending key")
			}
		})
	}
}

// TestAddedMemberMustSupportTheCredentialTypesInUse checks that an Add whose LeafNode does not list
// the credential type of a member is refused on receipt and when committing, and that a member that
// the same list removes is not counted (RFC 9420 §7.3). The Add was accepted.
func TestAddedMemberMustSupportTheCredentialTypesInUse(t *testing.T) {
	aliceGroup, bobGroup, _, bob := newMixedCredentialGroups(t)
	alice := aliceGroup.ownLeafIndex
	basicOnly := newTestUserWithCredentialTypes(t, "carol", basicCredentialType)
	both := newTestUserWithCredentialTypes(t, "dave", basicCredentialType, x509CredentialType)
	pf := newGroupProposalFilter(bobGroup)
	sender := bobGroup.ownLeafIndex

	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: NewAddProposal(both.kp), Sender: sender}}, nil); err != nil {
		t.Fatalf("control: Add of a member that supports X.509: %v", err)
	}
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: NewAddProposal(basicOnly.kp), Sender: sender}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("received Add of a member that does not support alice's X.509: got %v, want ErrInvalidProposal", err)
	}
	withRemove := []FilteredProposal{
		{Proposal: NewRemoveProposal(alice), Sender: sender},
		{Proposal: NewAddProposal(basicOnly.kp), Sender: sender},
	}
	if _, err := pf.FilterAndValidateProposals(withRemove, nil); err != nil {
		t.Errorf("Add of a Basic-only member in the list that removes the X.509 member: %v", err)
	}

	if _, err := bobGroup.AddMember(basicOnly.kp); err != nil {
		t.Fatalf("AddMember(carol): %v", err)
	}
	if _, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("Commit adding a member that does not support X.509: got %v, want ErrInvalidProposal", err)
	}
}

// TestUpdatedLeafMustSupportTheCredentialTypesInUse checks that an Update whose LeafNode stops listing
// the credential type of another member is refused (RFC 9420 §7.3). It was accepted.
func TestUpdatedLeafMustSupportTheCredentialTypesInUse(t *testing.T) {
	aliceGroup, bobGroup, _, bob := newMixedCredentialGroups(t)
	pf := newGroupProposalFilter(aliceGroup)
	sender := bobGroup.ownLeafIndex

	keep := newSignedUpdateWithLeaf(t, bobGroup, bob, func(*treesync.LeafNodeData) {})
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: keep, Sender: sender}}, nil); err != nil {
		t.Fatalf("control: Update that keeps both credential types: %v", err)
	}
	drop := newSignedUpdateWithLeaf(t, bobGroup, bob, func(leaf *treesync.LeafNodeData) {
		leaf.Capabilities.Credentials = []uint16{basicCredentialType}
	})
	if _, err := pf.FilterAndValidateProposals([]FilteredProposal{{Proposal: drop, Sender: sender}}, nil); !errors.Is(err, ErrInvalidProposal) {
		t.Errorf("Update that drops alice's X.509: got %v, want ErrInvalidProposal", err)
	}
}

// TestUpdatedLeafMayDropTheCredentialTypeOfTheLeafItReplaces checks that the leaf an Update replaces
// is not counted among the credential types in use (RFC 9420 §7.3), so a member may switch to a
// credential type and stop listing its old one, in an Update or in the UpdatePath of its Commit.
func TestUpdatedLeafMayDropTheCredentialTypeOfTheLeafItReplaces(t *testing.T) {
	// alice holds the X.509 credential, bob a Basic one, and both list the two types. alice switches
	// to a Basic credential and lists Basic only, which bob supports.
	aliceGroup, bobGroup, alice, _ := newMixedCredentialGroups(t)
	basic := credentials.NewBasicCredentialFromString("alice-basic")
	update := newSignedUpdateWithLeaf(t, aliceGroup, alice, func(leaf *treesync.LeafNodeData) {
		leaf.Credential = basic
		leaf.Capabilities.Credentials = []uint16{basicCredentialType}
	})
	list := []FilteredProposal{{Proposal: update, Sender: aliceGroup.ownLeafIndex}}
	if _, err := newGroupProposalFilter(bobGroup).FilterAndValidateProposals(list, nil); err != nil {
		t.Errorf("Update of alice switching to Basic only: %v", err)
	}

	switchToBasicCredential(t, aliceGroup)
	own := ownLeafData(t, aliceGroup)
	caps := copyLeafCapabilities(own.Capabilities)
	caps.Credentials = []uint16{basicCredentialType}
	own.Capabilities = caps
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(alice) switching to Basic only: %v", err)
	}
	if err := bobGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(aliceGroup.ownLeafIndex), bobGroup.myLeafEncryptionKey); err != nil {
		t.Errorf("Commit of alice whose UpdatePath switches to Basic only: %v", err)
	}
}

// TestCommitPathLeafMustSupportTheCredentialTypesInUse checks that a receiver refuses a Commit whose
// UpdatePath LeafNode does not list the credential type of another member (RFC 9420 §7.3). The leaf
// it replaces is not counted, so the committer may change its own credential type.
func TestCommitPathLeafMustSupportTheCredentialTypesInUse(t *testing.T) {
	aliceGroup, bobGroup, _, bob := newCredentialBindingTestGroups(t)
	switchToBasicCredential(t, bobGroup)
	own := ownLeafData(t, bobGroup)
	caps := copyLeafCapabilities(own.Capabilities)
	caps.Credentials = []uint16{basicCredentialType}
	own.Capabilities = caps
	sc, err := bobGroup.Commit(bob.sigPriv, bob.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(bob) with a leaf that does not list X.509: %v", err)
	}
	if slices.Contains(commitPathLeaf(t, sc).Capabilities.Credentials, x509CredentialType) {
		t.Fatalf("UpdatePath leaf still lists X.509")
	}
	expectCommitRefused(t, aliceGroup, bobGroup, sc, "UpdatePath leaf that does not support alice's X.509")
}

// TestExternalCommitLeafListsItsCredentialType checks that the LeafNode that ExternalCommit builds
// lists the type of the joiner's credential (RFC 9420 §7.2), so that members accept the join of an
// X.509 client. It listed Basic only.
func TestExternalCommitLeafListsItsCredentialType(t *testing.T) {
	aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
	key := newCredentialBindingTestKey(t)
	dave := newCredentialBindingTestUser(t, key, key)
	sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, dave)
	if got := commitPathLeaf(t, sc).Capabilities.Credentials; !slices.Contains(got, x509CredentialType) {
		t.Errorf("external commit leaf capabilities.credentials = %v, want X.509 listed", got)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit(external commit of an X.509 client): %v", err)
	}
}

// TestAddMemberChecksTheLeafEncryptionKeyBeforeStoringTheProposal checks that AddMember refuses a KeyPackage whose leaf
// encryption_key is not an HPKE public key, returns no proposal, and accepts the same KeyPackage with its original key.
func TestAddMemberChecksTheLeafEncryptionKeyBeforeStoringTheProposal(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	bob := newTestUser(t, "bob")
	leaf := keyPackageLeafToTreeSync(bob.kp.LeafNode)
	if err := treesync.ValidateLeafNode(leaf, g.cipherSuite); err != nil {
		t.Fatalf("ValidateLeafNode with the original key: %v", err)
	}

	originalKey := bob.kp.LeafNode.EncryptionKey
	bob.kp.LeafNode.EncryptionKey = []byte{1, 2, 3}
	proposal, err := g.AddMember(bob.kp)
	bob.kp.LeafNode.EncryptionKey = originalKey
	if proposal != nil || !errors.Is(err, ErrInvalidProposal) ||
		!strings.Contains(err.Error(), "encryption_key is not a valid HPKE public key") {
		t.Fatalf("AddMember with a malformed leaf encryption key: got %v, want the invalid HPKE key error", err)
	}

	if _, err := g.AddMember(bob.kp); err != nil {
		t.Fatalf("AddMember with the original KeyPackage: %v", err)
	}
}

func TestMyLeafEncryptionKey_NotZeroedAfterMergeCommit(t *testing.T) {
	t.Parallel()

	group, _, kpPrivKeys, _ := setupTwoMemberGroup(t)
	sigPriv := ciphersuite.NewSignaturePrivateKey(kpPrivKeys.SignatureKey)

	// A commit with no proposals refreshes the sender's leaf through its UpdatePath (RFC 9420
	// §12.4), which fills pendingLeafKey. An Update sent by value would be rejected.
	if _, err := group.Commit(sigPriv, sigPriv.PublicKey(), nil); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if len(group.pendingLeafKey) == 0 {
		t.Fatal("pendingLeafKey should be populated")
	}

	if err := group.MergeCommit(group.pendingCommit); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	if len(group.myLeafEncryptionKey) == 0 {
		t.Fatal("myLeafEncryptionKey should be set after MergeCommit")
	}
	allZero := true
	for _, b := range group.myLeafEncryptionKey {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		t.Fatalf("BUG: myLeafEncryptionKey is all zeros after MergeCommit (sender side)")
	}
}

// TestValidateUpdateLeafKeysRequiresFreshEncryptionKey checks that an Update LeafNode may not keep the encryption_key
// of the leaf it replaces or take the one of another member, and that an Update with a new key still commits (RFC 9420
// §7.3).
func TestValidateUpdateLeafKeysRequiresFreshEncryptionKey(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	tree := m.bobGroup.ratchetTree
	sender := m.bobGroup.ownLeafIndex
	own := tree.GetLeaf(treesync.LeafIndex(sender)).LeafData
	other := tree.GetLeaf(0).LeafData

	for _, tc := range []struct {
		name string
		key  []byte
		want string
	}{
		{"unchanged key", own.EncryptionKey, "keeps its encryption_key"},
		{"another member's key", other.EncryptionKey, "uses the encryption_key of leaf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := &keypackages.LeafNode{EncryptionKey: tc.key, SignatureKeyBytes: own.SigKeyBytes()}
			err := validateUpdateLeafKeys(tree, sender, leaf)
			if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validateUpdateLeafKeys: got %v, want %q", err, tc.want)
			}
		})
	}

	deliverSignedUpdateProposal(t, m.bobGroup, m.bob, m.aliceGroup)
	if _, err := m.aliceGroup.Commit(m.alice.sigPriv, m.alice.sigPub, nil); err != nil {
		t.Fatalf("Commit with a valid Update: %v", err)
	}
}

// newBobUpdateWithKey returns an Update proposal of bob, signed by bob, whose LeafNode carries encryptionKey and
// bob's current signature key.
func newBobUpdateWithKey(t *testing.T, m *updateProposalTestMembers, encryptionKey []byte) *Proposal {
	t.Helper()
	g := m.bobGroup
	current := g.ratchetTree.GetLeaf(treesync.LeafIndex(g.ownLeafIndex)).LeafData
	leaf := &treesync.LeafNodeData{
		EncryptionKey:   append([]byte(nil), encryptionKey...),
		SignatureKeyRaw: append([]byte(nil), current.SigKeyBytes()...),
		Credential:      current.Credential,
		Capabilities:    current.Capabilities,
		LeafNodeSource:  2,
	}
	sig, err := ciphersuite.SignWithLabel(m.bob.sigPriv, "LeafNodeTBS",
		leaf.MarshalTBSWithContext(g.groupContext.GroupID.AsSlice(), uint32(g.ownLeafIndex)))
	if err != nil {
		t.Fatalf("signing the LeafNode: %v", err)
	}
	return &Proposal{Type: ProposalTypeUpdate, Update: &UpdateProposal{LeafNode: &keypackages.LeafNode{
		EncryptionKey:     leaf.EncryptionKey,
		SignatureKeyBytes: leaf.SignatureKeyRaw,
		Credential:        current.Credential,
		Capabilities:      treeSyncToKeyPackageCapabilities(current.Capabilities),
		Signature:         sig.AsSlice(),
		LeafNodeSource:    2,
	}}}
}

// signBobProposal signs the proposal as a PublicMessage of bob and parses it.
func signBobProposal(t *testing.T, m *updateProposalTestMembers, p *Proposal) *framing.PublicMessage {
	t.Helper()
	raw, err := m.bobGroup.SignProposalAsPublicMessage(p, m.bob.sigPriv)
	if err != nil {
		t.Fatalf("SignProposalAsPublicMessage: %v", err)
	}
	msg, err := framing.UnmarshalMLSMessage(raw)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage: %v", err)
	}
	pm, ok := msg.AsPublic()
	if !ok {
		t.Fatal("the proposal is not a PublicMessage")
	}
	return pm
}

// TestUpdateProposalRefusesAnEncryptionKeyThatIsNotNewOrIsAnothersMember checks that an Update whose encryption_key
// is the one of the leaf it replaces, or the one of another member, is refused when it is received and when a
// committer that stored it anyway builds the commit (RFC 9420 §7.3). The second case left a tree that joiners reject.
func TestUpdateProposalRefusesAnEncryptionKeyThatIsNotNewOrIsAnothersMember(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  func(m *updateProposalTestMembers) []byte
	}{
		{"keeps its own encryption_key", func(m *updateProposalTestMembers) []byte {
			return m.bobGroup.ratchetTree.GetLeaf(treesync.LeafIndex(m.bobGroup.ownLeafIndex)).LeafData.EncryptionKey
		}},
		{"uses the encryption_key of another member", func(m *updateProposalTestMembers) []byte {
			return m.bobGroup.ratchetTree.GetLeaf(0).LeafData.EncryptionKey
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newUpdateProposalTestMembers(t)
			update := newBobUpdateWithKey(t, m, tc.key(m))
			pm := signBobProposal(t, m, update)

			if err := m.aliceGroup.ProcessPublicMessage(pm); !errors.Is(err, ErrInvalidProposal) {
				t.Errorf("receiving the Update: got %v, want ErrInvalidProposal", err)
			}

			ac := &framing.AuthenticatedContent{WireFormat: framing.WireFormatPublicMessage, Content: pm.Content, Auth: pm.Auth}
			m.charlieGroup.StoreProposal(update, m.bobGroup.ownLeafIndex, ac.Marshal())
			_, err := m.charlieGroup.Commit(m.charlie.sigPriv, m.charlie.sigPub, nil)
			if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "update proposal of leaf") {
				t.Errorf("committing the stored Update: got %v, want ErrInvalidProposal for the Update", err)
			}
		})
	}

	t.Run("control with a new key", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		fresh, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		pm := signBobProposal(t, m, newBobUpdateWithKey(t, m, fresh.PublicKey().Bytes()))
		if err := m.aliceGroup.ProcessPublicMessage(pm); err != nil {
			t.Fatalf("an Update with a new key was refused: %v", err)
		}
	})
}

// TestValidateUpdateLeafKeysRefusesTheSignatureKeyOfAnotherMember checks that an Update LeafNode may keep the
// signature_key of its own leaf but not take the one of another member (RFC 9420 §7.3).
func TestValidateUpdateLeafKeysRefusesTheSignatureKeyOfAnotherMember(t *testing.T) {
	m := newUpdateProposalTestMembers(t)
	tree := m.bobGroup.ratchetTree
	own := tree.GetLeaf(treesync.LeafIndex(m.bobGroup.ownLeafIndex)).LeafData
	fresh, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	leafWith := func(sigKey []byte) *keypackages.LeafNode {
		return &keypackages.LeafNode{EncryptionKey: fresh.PublicKey().Bytes(), SignatureKeyBytes: sigKey}
	}

	if err := validateUpdateLeafKeys(tree, m.bobGroup.ownLeafIndex, leafWith(own.SigKeyBytes())); err != nil {
		t.Fatalf("an Update that keeps the signature_key of its leaf was refused: %v", err)
	}
	other := tree.GetLeaf(0).LeafData.SigKeyBytes()
	err = validateUpdateLeafKeys(tree, m.bobGroup.ownLeafIndex, leafWith(other))
	if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "signature_key") {
		t.Fatalf("an Update with the signature_key of another member: got %v, want ErrInvalidProposal", err)
	}

	// A LeafNode built in memory holds the key as an ecdsa.PublicKey and no encoded bytes.
	parsed := &keypackages.LeafNode{EncryptionKey: fresh.PublicKey().Bytes(), SignatureKey: m.alice.kp.LeafNode.SignatureKey}
	err = validateUpdateLeafKeys(tree, m.bobGroup.ownLeafIndex, parsed)
	if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), "signature_key") {
		t.Fatalf("an Update with the parsed signature_key of another member: got %v, want ErrInvalidProposal", err)
	}
}

// TestCheckDuplicatesRefusesKeysRepeatedAmongUpdatesAndAdds checks that two Update proposals of the same list may not
// share an encryption_key or a signature_key, and that an Update may not use the encryption_key of an Add.
func TestCheckDuplicatesRefusesKeysRepeatedAmongUpdatesAndAdds(t *testing.T) {
	g, kp := createTestGroup(t)
	other := newTestUser(t, "other").kp
	pf := NewProposalFilter(g.groupContext, g.ownLeafIndex, g.members, g.cipherSuite, g.ratchetTree)

	withEncryptionKey := func(base *keypackages.LeafNode, key []byte) *keypackages.LeafNode {
		ln := *base
		ln.EncryptionKey = key
		return &ln
	}
	withSignatureKey := func(base *keypackages.LeafNode, key []byte) *keypackages.LeafNode {
		ln := *base
		ln.SignatureKeyBytes = key
		return &ln
	}
	freshKey := func() []byte {
		k, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
		return k.PublicKey().Bytes()
	}

	for _, tc := range []struct {
		name      string
		proposals []FilteredProposal
		want      string
	}{
		{
			name: "two Updates with the same encryption_key",
			proposals: []FilteredProposal{
				{Proposal: NewUpdateProposal(kp.LeafNode), Sender: 1},
				{Proposal: NewUpdateProposal(withEncryptionKey(other.LeafNode, kp.LeafNode.EncryptionKey)), Sender: 2},
			},
			want: "duplicate encryption key in Update proposals",
		},
		{
			name: "two Updates with the same signature_key",
			proposals: []FilteredProposal{
				{Proposal: NewUpdateProposal(withEncryptionKey(kp.LeafNode, freshKey())), Sender: 1},
				{Proposal: NewUpdateProposal(withSignatureKey(withEncryptionKey(other.LeafNode, freshKey()), kp.LeafNode.SignatureKeyBytes)), Sender: 2},
			},
			want: "duplicate signature key in Update proposals",
		},
		{
			name: "an Update with the encryption_key of an Add",
			proposals: []FilteredProposal{
				{Proposal: NewUpdateProposal(withEncryptionKey(kp.LeafNode, other.LeafNode.EncryptionKey)), Sender: 1},
				{Proposal: NewAddProposal(other), Sender: 0},
			},
			want: "duplicate encryption key",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := pf.checkDuplicates(tc.proposals)
			if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkDuplicates: got %v, want %q", err, tc.want)
			}
		})
	}
}

// TestUnmarshalLeafNodeRefusesAnUnknownLeafNodeSource checks that both LeafNode decoders refuse a leaf_node_source
// other than key_package, update and commit, instead of reading the content that follows as a key_package (RFC 9420
// §7.2).
func TestUnmarshalLeafNodeRefusesAnUnknownLeafNodeSource(t *testing.T) {
	kp := newTestUser(t, "erin").kp
	for _, source := range []uint8{0, 4, 255} {
		leaf := *kp.LeafNode
		leaf.LeafNodeSource = source
		if _, err := keypackages.UnmarshalLeafNode(leaf.Marshal()); err == nil {
			t.Errorf("keypackages.UnmarshalLeafNode accepted leaf_node_source %d", source)
		}
		if _, err := treesync.UnmarshalLeafNodeData(leaf.Marshal()); err == nil {
			t.Errorf("treesync.UnmarshalLeafNodeData accepted leaf_node_source %d", source)
		}
	}
}

// updateProposalTestMembers is a three-member group at epoch 1, with the group instance and the user of each member.
type updateProposalTestMembers struct {
	alice, bob, charlie                *testUser
	aliceGroup, bobGroup, charlieGroup *Group
}

// newUpdateProposalTestMembers builds the group. alice creates it and adds bob and charlie in one commit, and
// both joiners take the same Welcome.
func newUpdateProposalTestMembers(t *testing.T) *updateProposalTestMembers {
	t.Helper()
	m := &updateProposalTestMembers{
		alice:   newTestUser(t, "alice"),
		bob:     newTestUser(t, "bob"),
		charlie: newTestUser(t, "charlie"),
	}

	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	m.aliceGroup, err = NewGroup(groupID, ciphersuite.MLS128DHKEMP256, m.alice.kp, m.alice.priv)
	if err != nil {
		t.Fatalf("NewGroup(alice): %v", err)
	}
	if _, err = m.aliceGroup.AddMember(m.bob.kp); err != nil {
		t.Fatalf("AddMember(bob): %v", err)
	}
	if _, err = m.aliceGroup.AddMember(m.charlie.kp); err != nil {
		t.Fatalf("AddMember(charlie): %v", err)
	}
	sc, err := m.aliceGroup.Commit(m.alice.sigPriv, m.alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(add bob, charlie): %v", err)
	}
	joinerSecret := sc.JoinerSecret()
	if err = m.aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(add bob, charlie): %v", err)
	}
	welcome, err := m.aliceGroup.CreateWelcomeWithOpts(
		[]*keypackages.KeyPackage{m.bob.kp, m.charlie.kp},
		m.alice.sigPriv,
		WithJoinerSecret(joinerSecret),
		WithStagedCommit(sc),
	)
	if err != nil {
		t.Fatalf("CreateWelcome: %v", err)
	}
	m.bobGroup = joinUpdateProposalTestGroup(t, welcome, m.aliceGroup, m.bob)
	m.charlieGroup = joinUpdateProposalTestGroup(t, welcome, m.aliceGroup, m.charlie)
	return m
}

// joinUpdateProposalTestGroup joins user from welcome and aligns the joiner's epoch secrets with alice's, the
// same alignment makeTwoMemberGroups applies, so commits and messages verify across members.
func joinUpdateProposalTestGroup(t *testing.T, welcome *Welcome, aliceGroup *Group, user *testUser) *Group {
	t.Helper()
	joined, err := JoinFromWelcomeWithContext(t.Context(), welcome, user.kp, user.priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome: %v", err)
	}
	joined.epochSecrets = &schedule.EpochSecrets{
		InitSecret:       aliceGroup.epochSecrets.InitSecret.Clone(),
		SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret.Clone(),
		EncryptionSecret: aliceGroup.epochSecrets.EncryptionSecret.Clone(),
		ExporterSecret:   aliceGroup.epochSecrets.ExporterSecret.Clone(),
		ExternalSecret:   aliceGroup.epochSecrets.ExternalSecret.Clone(),
		ConfirmationKey:  aliceGroup.epochSecrets.ConfirmationKey.Clone(),
		MembershipKey:    aliceGroup.epochSecrets.MembershipKey.Clone(),
		ResumptionSecret: aliceGroup.epochSecrets.ResumptionSecret.Clone(),
	}
	joined.keySchedule = schedule.NewKeySchedule(joined.cipherSuite, joined.epochSecrets.InitSecret)
	joined.secretTree, err = secrettree.NewTree(joined.epochSecrets.EncryptionSecret, joined.ratchetTree.NumLeaves, joined.cipherSuite)
	if err != nil {
		t.Fatalf("secrettree.NewTree(joiner): %v", err)
	}
	return joined
}

// deliverSignedUpdateProposal has bob create a self-update, sign it as a PublicMessage (RFC 9420 §6.2),
// and deliver it to the receivers, so that a commit can reference it by hash.
func deliverSignedUpdateProposal(t *testing.T, bobGroup *Group, bob *testUser, receivers ...*Group) *Proposal {
	t.Helper()
	update, err := bobGroup.SelfUpdate(bob.sigPriv)
	if err != nil {
		t.Fatalf("SelfUpdate(bob): %v", err)
	}
	msg, err := bobGroup.SignProposalAsPublicMessage(update, bob.sigPriv)
	if err != nil {
		t.Fatalf("SignProposalAsPublicMessage(bob update): %v", err)
	}
	mlsMsg, err := framing.UnmarshalMLSMessage(msg)
	if err != nil {
		t.Fatalf("UnmarshalMLSMessage(bob update): %v", err)
	}
	pm, ok := mlsMsg.AsPublic()
	if !ok {
		t.Fatal("bob update is not a PublicMessage")
	}
	for _, r := range receivers {
		if err := r.ProcessPublicMessage(pm); err != nil {
			t.Fatalf("ProcessPublicMessage(bob update): %v", err)
		}
	}
	return update
}

// commitWithInlineUpdateProposal rewrites the commit in ac so that its only proposal is upd carried by
// value, and re-signs it as signer. The UpdatePath is left untouched, so the result differs
// from the by-reference original in the proposal list alone.
func commitWithInlineUpdateProposal(t *testing.T, ac *framing.AuthenticatedContent, upd *Proposal, signer *testUser) *framing.AuthenticatedContent {
	t.Helper()
	body, ok := ac.Content.Body.(framing.CommitBody)
	if !ok {
		t.Fatal("content is not a commit")
	}
	commit, err := UnmarshalCommit(body.Data)
	if err != nil {
		t.Fatalf("UnmarshalCommit: %v", err)
	}
	commit.Proposals = []ProposalOrRef{{Proposal: upd}}
	forged := *ac
	forged.Content.Body = framing.CommitBody{Data: commit.Marshal()}
	sig, err := ciphersuite.SignWithLabel(signer.sigPriv, "FramedContentTBS", forged.MarshalTBS())
	if err != nil {
		t.Fatalf("SignWithLabel(forged commit): %v", err)
	}
	forged.Auth.Signature = sig
	return &forged
}

// TestUpdateProposalValidation checks that inline Update proposals are rejected and referenced updates from other members are accepted.
func TestUpdateProposalValidation(t *testing.T) {
	// Generation: charlie holds bob's Update without a ProposalRef, so Commit would send it by value.
	t.Run("generation/inline_update_rejected", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		update, err := m.bobGroup.SelfUpdate(m.bob.sigPriv)
		if err != nil {
			t.Fatalf("SelfUpdate(bob): %v", err)
		}
		m.charlieGroup.proposals.AddProposal(update, m.bobGroup.ownLeafIndex)
		if _, err := m.charlieGroup.Commit(m.charlie.sigPriv, m.charlie.sigPub, nil); !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("Commit with inline Update: err = %v, want ErrInvalidProposal", err)
		}
	})

	// Reception: the commit that charlie makes with bob's Update by reference, rewritten with
	// the same Update by value and re-signed by charlie.
	t.Run("reception/inline_update_rejected", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		update := deliverSignedUpdateProposal(t, m.bobGroup, m.bob, m.aliceGroup, m.charlieGroup)
		sc, err := m.charlieGroup.Commit(m.charlie.sigPriv, m.charlie.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(by reference): %v", err)
		}
		forged := commitWithInlineUpdateProposal(t, sc.authenticatedContent, update, m.charlie)
		err = m.aliceGroup.ProcessReceivedCommit(forged, treesync.LeafIndex(m.charlieGroup.ownLeafIndex), m.aliceGroup.myLeafEncryptionKey)
		if !errors.Is(err, ErrInvalidProposal) {
			t.Fatalf("ProcessReceivedCommit(inline Update): err = %v, want ErrInvalidProposal", err)
		}
		if got := m.aliceGroup.epoch.AsUint64(); got != 1 {
			t.Fatalf("alice epoch = %d after rejected commit, want 1", got)
		}
	})

	// Control: the same Update sent by reference is accepted and advances the epoch.
	t.Run("control/by_reference_update", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		deliverSignedUpdateProposal(t, m.bobGroup, m.bob, m.aliceGroup, m.charlieGroup)
		sc, err := m.charlieGroup.Commit(m.charlie.sigPriv, m.charlie.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(by reference): %v", err)
		}
		if err := m.aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(m.charlieGroup.ownLeafIndex), m.aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(by reference): %v", err)
		}
		if got := m.aliceGroup.epoch.AsUint64(); got != 2 {
			t.Fatalf("alice epoch = %d after by-reference commit, want 2", got)
		}
	})

	// Control: a commit with no proposals and an UpdatePath, which refreshes the committer's own
	// leaf, is accepted and advances the epoch.
	t.Run("control/path_only_commit", func(t *testing.T) {
		m := newUpdateProposalTestMembers(t)
		sc, err := m.charlieGroup.Commit(m.charlie.sigPriv, m.charlie.sigPub, nil)
		if err != nil {
			t.Fatalf("Commit(path only): %v", err)
		}
		if err := m.aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(m.charlieGroup.ownLeafIndex), m.aliceGroup.myLeafEncryptionKey); err != nil {
			t.Fatalf("ProcessReceivedCommit(path only): %v", err)
		}
		if got := m.aliceGroup.epoch.AsUint64(); got != 2 {
			t.Fatalf("alice epoch = %d after path-only commit, want 2", got)
		}
	})
}
