package group

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

// requireCapabilities adds a required_capabilities extension (RFC 9420 §11.1) to the GroupContext of g.
func requireCapabilities(g *Group, req extensions.RequiredCapabilitiesExtension) {
	g.groupContext.Extensions = append(g.groupContext.Extensions, Extension{
		Type: extensions.ExtensionTypeRequiredCapabilities,
		Data: req.Marshal(),
	})
}

// TestExternalCommitLeafListsTheCredentialsOfTheGroup checks that the LeafNode of an external joiner
// with a Basic credential lists the X.509 type that the other members use, so that they accept the
// join (RFC 9420 §7.3). It listed Basic only, and a receiver that follows §7.3 refuses such a leaf.
func TestExternalCommitLeafListsTheCredentialsOfTheGroup(t *testing.T) {
	aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
	carol := newTestUser(t, "carol")
	sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, carol)

	got := commitPathLeaf(t, sc).Capabilities.Credentials
	if !slices.Contains(got, basicCredentialType) || !slices.Contains(got, x509CredentialType) {
		t.Fatalf("external commit leaf capabilities.credentials = %v, want Basic and X.509", got)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit(external commit of a Basic client into an X.509 group): %v", err)
	}
}

// TestExternalCommitLeafListsItsOwnCredentialInABasicGroup checks that the LeafNode of an X.509 joiner
// lists X.509 even when no member of the group uses it (RFC 9420 §7.2), and that a member accepts it.
func TestExternalCommitLeafListsItsOwnCredentialInABasicGroup(t *testing.T) {
	alice := newTestUserWithCredentialTypes(t, "alice", basicCredentialType, x509CredentialType)
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	key := newCredentialBindingTestKey(t)
	dave := newCredentialBindingTestUser(t, key, key)
	sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, dave)

	if got := commitPathLeaf(t, sc).Capabilities.Credentials; !slices.Contains(got, x509CredentialType) {
		t.Fatalf("external commit leaf capabilities.credentials = %v, want X.509 listed", got)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit(external commit of an X.509 client into a Basic group): %v", err)
	}
}

// TestExternalCommitLeafMeetsRequiredCapabilities checks that the LeafNode of an external joiner lists
// the extension, proposal and credential types that the group requires and that this library supports
// (RFC 9420 §11.1), and that a member accepts it. The leaf listed none of them, so a receiver refused it.
func TestExternalCommitLeafMeetsRequiredCapabilities(t *testing.T) {
	aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
	requireCapabilities(aliceGroup, extensions.RequiredCapabilitiesExtension{
		Extensions:  []extensions.ExtensionType{extensions.ExtensionTypeApplicationID},
		Proposals:   []uint16{uint16(ProposalTypeAdd)},
		Credentials: []credentials.CredentialType{credentials.X509Credential},
	})
	carol := newTestUser(t, "carol")
	sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, carol)

	caps := commitPathLeaf(t, sc).Capabilities
	if !slices.Contains(caps.Extensions, uint16(extensions.ExtensionTypeApplicationID)) {
		t.Errorf("leaf capabilities.extensions = %v, want application_id listed", caps.Extensions)
	}
	if !slices.Contains(caps.Proposals, uint16(ProposalTypeAdd)) {
		t.Errorf("leaf capabilities.proposals = %v, want add listed", caps.Proposals)
	}
	if !slices.Contains(caps.Credentials, x509CredentialType) {
		t.Errorf("leaf capabilities.credentials = %v, want X.509 listed", caps.Credentials)
	}
	if err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey); err != nil {
		t.Fatalf("ProcessReceivedCommit(external commit that meets required_capabilities): %v", err)
	}
}

// TestExternalCommitChecksGroupContextExtensions checks that invalid context extensions are rejected
// during the initial GroupInfo checks.
func TestExternalCommitChecksGroupContextExtensions(t *testing.T) {
	carol := newTestUser(t, "carol")
	cs := carol.kp.CipherSuite
	for _, tc := range []struct {
		name string
		ext  Extension
		want error
	}{
		{"unsupported extension", Extension{Type: 0xFF00}, ErrRequiredExtensionMissing},
		{"incomplete external_senders", Extension{Type: extensions.ExtensionTypeExternalSenders}, ErrGroupInfoUnmarshal},
		{"incomplete required_capabilities", Extension{Type: extensions.ExtensionTypeRequiredCapabilities}, ErrGroupInfoUnmarshal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			info := &Info{GroupContext: &GroupContext{
				Version:     keypackages.MLS10,
				CipherSuite: cs,
				Extensions:  []Extension{tc.ext},
			}}
			g, sc, err := ExternalCommit(info, cs, carol.sigPriv, carol.sigPub, nil, carol.kp.LeafNode.Credential)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ExternalCommit: got %v, want %v", err, tc.want)
			}
			if g != nil || sc != nil {
				t.Fatal("ExternalCommit returned a group or a Commit with the error")
			}
		})
	}
}

// TestExternalCommitRefusesAMemberThatDoesNotListTheJoinersCredential checks that ExternalCommit fails
// when a member of the group does not list the credential type of the joiner (RFC 9420 §7.3), since that
// member would refuse the Commit.
func TestExternalCommitRefusesAMemberThatDoesNotListTheJoinersCredential(t *testing.T) {
	key := newCredentialBindingTestKey(t)
	alice := newCredentialBindingTestUser(t, key, key)
	alice.kp.LeafNode.Capabilities.Credentials = []uint16{x509CredentialType}
	resignKeyPackage(t, alice.kp, alice.sigPriv)
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	aliceGroup, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv)
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
	groupInfo, err := aliceGroup.GetGroupInfo(alice.sigPriv)
	if err != nil {
		t.Fatalf("GetGroupInfo: %v", err)
	}
	carol := newTestUser(t, "carol")
	if _, _, err := ExternalCommit(groupInfo, aliceGroup.cipherSuite, carol.sigPriv, carol.sigPub, nil, carol.kp.LeafNode.Credential); !errors.Is(err, ErrInvalidProposal) {
		t.Fatalf("ExternalCommit of a Basic client into a group of X.509-only members: err = %v, want ErrInvalidProposal", err)
	}
}

// TestExternalCommitLeafIsCheckedAgainstTheGroup checks the group compatibility rules on a joiner's
// leaf using a small tree containing one existing member and the new leaf.
func TestExternalCommitLeafIsCheckedAgainstTheGroup(t *testing.T) {
	cs := ciphersuite.MLS128DHKEMP256
	required := &extensions.RequiredCapabilitiesExtension{
		Extensions: []extensions.ExtensionType{extensions.ExtensionTypeApplicationID},
	}
	for _, tc := range []struct {
		name string
		edit func(leaf, member *treesync.LeafNodeData)
		want string
	}{
		{"compatible leaf", func(_, _ *treesync.LeafNodeData) {}, ""},
		{"missing MLS 1.0", func(leaf, _ *treesync.LeafNodeData) {
			leaf.Capabilities.ProtocolVersions = []uint16{2}
		}, "does not support MLS 1.0"},
		{"missing group suite", func(leaf, _ *treesync.LeafNodeData) {
			leaf.Capabilities.CipherSuites = []uint16{uint16(ciphersuite.MLS128DHKEMX25519)}
		}, "does not support group cipher suite"},
		{"missing required extension", func(leaf, _ *treesync.LeafNodeData) {
			leaf.Capabilities.Extensions = nil
		}, "required extension type"},
		{"member lacks the joiner's credential type", func(_, member *treesync.LeafNodeData) {
			member.Capabilities.Credentials = []uint16{x509CredentialType}
		}, "not supported by member"},
		{"joiner lacks the member's credential type", func(leaf, _ *treesync.LeafNodeData) {
			leaf.Capabilities.Credentials = []uint16{basicCredentialType}
		}, "does not support credential type"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := treesync.NewRatchetTree(2, cs)
			member := &treesync.LeafNodeData{
				Credential:   &credentials.Credential{CredentialType: credentials.X509Credential},
				Capabilities: &treesync.LeafNodeCapabilities{Credentials: []uint16{basicCredentialType, x509CredentialType}},
			}
			joiner := &treesync.LeafNodeData{
				Credential: credentials.NewBasicCredentialFromString("carol"),
				Capabilities: &treesync.LeafNodeCapabilities{
					ProtocolVersions: []uint16{uint16(keypackages.MLS10)},
					CipherSuites:     []uint16{uint16(cs)},
					Extensions:       []uint16{uint16(extensions.ExtensionTypeApplicationID)},
					Credentials:      []uint16{basicCredentialType, x509CredentialType},
				},
			}
			tc.edit(joiner, member)
			tree.Nodes[0] = treesync.Node{State: treesync.NodeStatePresent, LeafData: member}
			tree.Nodes[2] = treesync.Node{State: treesync.NodeStatePresent, LeafData: joiner}
			pf := &ProposalFilter{cipherSuite: cs, groupContext: &GroupContext{
				Extensions: []Extension{{Type: extensions.ExtensionTypeRequiredCapabilities, Data: required.Marshal()}},
			}}
			err := pf.validateExternalCommitLeafCapabilities(tree, joiner, 1, nil)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("compatible joiner leaf: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("joiner leaf: got %v, want ErrInvalidProposal about %q", err, tc.want)
			}
		})
	}
}

// TestMemberRefusesAnExternalCommitThatDoesNotMeetTheGroup checks, through ProcessReceivedCommit, that a
// member refuses the Commit of an honest joiner when the member's view of the group requires more than the
// joiner's GroupInfo showed, as when the GroupInfo is stale or another implementation built the leaf
// (RFC 9420 §7.3, §12.4.3.2). The tests above call the checks directly and do not cover this call site.
func TestMemberRefusesAnExternalCommitThatDoesNotMeetTheGroup(t *testing.T) {
	for _, tc := range []struct {
		name string
		skew func(t *testing.T, alice *Group)
		want string
	}{
		{"required extension the leaf does not list", func(_ *testing.T, alice *Group) {
			requireCapabilities(alice, extensions.RequiredCapabilitiesExtension{
				Extensions: []extensions.ExtensionType{extensions.ExtensionTypeApplicationID},
			})
		}, "required extension type"},
		{"member that does not list the joiner's credential type", func(t *testing.T, alice *Group) {
			narrowLeafCredentials(t, 0, []uint16{x509CredentialType}, alice)
		}, "not supported by member"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			aliceGroup, _, alice, _ := newCredentialBindingTestGroups(t)
			carol := newTestUser(t, "carol")
			sc := newCredentialBindingTestExternalCommit(t, aliceGroup, alice, carol)
			tc.skew(t, aliceGroup)
			epoch := aliceGroup.epoch.AsUint64()
			err := aliceGroup.ProcessReceivedCommit(sc.authenticatedContent, treesync.LeafIndex(0), aliceGroup.myLeafEncryptionKey)
			if !errors.Is(err, ErrInvalidProposal) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ProcessReceivedCommit: err = %v, want ErrInvalidProposal about %q", err, tc.want)
			}
			if got := aliceGroup.epoch.AsUint64(); got != epoch {
				t.Fatalf("the refused external commit changed the epoch: %d -> %d", epoch, got)
			}
		})
	}
}

// TestJoinFromWelcomeRefusesAnUnsupportedGroupContextExtension checks that a Welcome whose GroupContext
// has an extension type that this library does not process is refused (RFC 9420 §13.4), the check that
// ExternalCommit shares.
func TestJoinFromWelcomeRefusesAnUnsupportedGroupContextExtension(t *testing.T) {
	alice, bob := newTestUser(t, "alice"), newTestUser(t, "bob")
	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	g, err := NewGroup(groupID, ciphersuite.MLS128DHKEMP256, alice.kp, alice.priv,
		WithExtensions([]Extension{{Type: 0xFF00, Data: []byte{1}}}))
	if err != nil {
		t.Fatalf("NewGroup: %v", err)
	}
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
	if _, err := JoinFromWelcome(w, bob.kp, bob.priv, nil); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Fatalf("JoinFromWelcome: err = %v, want ErrRequiredExtensionMissing", err)
	}
}

// TestExternalJoinerCapabilitiesRefusesWhatItCannotMeet checks that a joiner can advertise supported
// requirements and that it rejects unsupported types or incomplete requirements.
func TestExternalJoinerCapabilitiesRefusesWhatItCannotMeet(t *testing.T) {
	aliceGroup, _, _, _ := newCredentialBindingTestGroups(t)
	cs := aliceGroup.cipherSuite
	basic := credentials.NewBasicCredentialFromString("carol")

	caps, err := externalJoinerCapabilities(cs, basic, aliceGroup.ratchetTree, []Extension{
		{Type: extensions.ExtensionTypeApplicationID, Data: []byte{1}},
		{Type: extensions.ExtensionTypeRequiredCapabilities, Data: (&extensions.RequiredCapabilitiesExtension{
			Extensions: []extensions.ExtensionType{extensions.ExtensionTypeApplicationID},
		}).Marshal()},
	})
	if err != nil {
		t.Fatalf("control: externalJoinerCapabilities: %v", err)
	}
	if !slices.Contains(caps.Extensions, uint16(extensions.ExtensionTypeApplicationID)) {
		t.Errorf("capabilities.extensions = %v, want the required application_id", caps.Extensions)
	}

	if _, err := externalJoinerCapabilities(cs, basic, aliceGroup.ratchetTree, []Extension{
		{Type: extensions.ExtensionTypeRequiredCapabilities, Data: []byte{0x01}},
	}); !errors.Is(err, ErrGroupInfoUnmarshal) {
		t.Errorf("required_capabilities that does not parse: err = %v, want ErrGroupInfoUnmarshal", err)
	}

	for _, required := range []extensions.RequiredCapabilitiesExtension{
		{Extensions: []extensions.ExtensionType{0xFF00}},
		{Proposals: []uint16{0xFF00}},
		{Credentials: []credentials.CredentialType{0xFF00}},
	} {
		exts := []Extension{{Type: extensions.ExtensionTypeRequiredCapabilities, Data: required.Marshal()}}
		if _, err := externalJoinerCapabilities(cs, basic, aliceGroup.ratchetTree, exts); !errors.Is(err, ErrRequiredExtensionMissing) {
			t.Errorf("unsupported required capabilities %+v: got %v, want ErrRequiredExtensionMissing", required, err)
		}
	}
	unsupported := &credentials.Credential{CredentialType: 0xFF00}
	if _, err := externalJoinerCapabilities(cs, unsupported, aliceGroup.ratchetTree, nil); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Errorf("unsupported joiner credential: got %v, want ErrRequiredExtensionMissing", err)
	}

	tree := aliceGroup.ratchetTree.Clone()
	member := *tree.GetLeaf(0).LeafData
	member.Credential = unsupported
	tree.GetLeaf(0).LeafData = &member
	if _, err := externalJoinerCapabilities(cs, basic, tree, nil); !errors.Is(err, ErrRequiredExtensionMissing) {
		t.Errorf("member with an unsupported credential type: err = %v, want ErrRequiredExtensionMissing", err)
	}
}
