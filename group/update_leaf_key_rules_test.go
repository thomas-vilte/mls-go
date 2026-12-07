package group

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/treesync"
)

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
