package group

import (
	"errors"
	"slices"
	"testing"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/keypackages"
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
