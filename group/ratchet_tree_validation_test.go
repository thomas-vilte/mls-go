package group

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

// TestValidateJoinedRatchetTree_RejectsInvalidLeaf verifies that a tree whose
// tree_hash is internally consistent, but whose leaf node fails structural
// validation (here: an invalid signature), is rejected (RFC 9420 §12.4.3.1:
// "For each non-empty leaf node, validate the LeafNode as described in
// Section 7.3").
func TestValidateJoinedRatchetTree_RejectsInvalidLeaf(t *testing.T) {
	aliceGroup, _, _, _ := makeTwoMemberGroups(t)
	tree := aliceGroup.ratchetTree.Clone()

	leaf := tree.GetLeaf(0)
	if leaf == nil || leaf.LeafData == nil {
		t.Fatal("leaf 0 has no LeafData")
	}
	tamperedLeaf := *leaf.LeafData
	tamperedSig := append([]byte(nil), tamperedLeaf.Signature...)
	if len(tamperedSig) == 0 {
		t.Fatal("leaf 0 has no signature to tamper with")
	}
	tamperedSig[0] ^= 0xFF
	tamperedLeaf.Signature = tamperedSig
	if err := tree.SetLeaf(0, tamperedLeaf); err != nil {
		t.Fatalf("SetLeaf(tampered): %v", err)
	}

	// Recompute tree_hash so the tampered tree is internally consistent —
	// isolating the leaf-validation check from the tree_hash check.
	gc := &GroupContext{
		GroupID:  aliceGroup.groupID,
		TreeHash: tree.TreeHash(),
	}

	err := validateJoinedRatchetTree(tree, gc, aliceGroup.cipherSuite)
	if err == nil {
		t.Fatal("validateJoinedRatchetTree should reject a leaf with an invalid signature")
	}
	if !errors.Is(err, ErrLeafNodeInvalid) {
		t.Fatalf("error = %v, want ErrLeafNodeInvalid", err)
	}
}

// TestValidateJoinedRatchetTree_RejectsBadUnmergedLeaves verifies that a
// parent node whose unmerged_leaves references a blank leaf is rejected
// (RFC 9420 §12.4.3.1).
func TestValidateJoinedRatchetTree_RejectsBadUnmergedLeaves(t *testing.T) {
	aliceGroup, _, alice, _ := makeTwoMemberGroups(t)

	// makeTwoMemberGroups' own commit has LeafCount()==1 beforehand, so it
	// omits the UpdatePath and root stays blank. Add a third member with
	// LeafCount()>1 so this commit forces a real path, making root Present
	// with a genuinely valid parent-hash chain — isolating the
	// unmerged_leaves check from the parent-hash check below.
	charlie := newTestUser(t, "charlie-unmerged-leaves")
	if _, err := aliceGroup.AddMember(charlie.kp); err != nil {
		t.Fatalf("AddMember(charlie): %v", err)
	}
	sc, err := aliceGroup.Commit(alice.sigPriv, alice.sigPub, nil)
	if err != nil {
		t.Fatalf("Commit(add charlie): %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit(add charlie): %v", err)
	}

	tree := aliceGroup.ratchetTree.Clone()
	rootIdx := tree.Root()
	if tree.Nodes[rootIdx].State != treesync.NodeStatePresent {
		t.Fatal("root should be present after a commit with LeafCount()>1")
	}
	// Append a bogus entry without touching ParentHash/EncryptionKey, so the
	// (already valid) parent-hash chain is undisturbed.
	tree.Nodes[rootIdx].UnmergedLeaves = append(tree.Nodes[rootIdx].UnmergedLeaves, 99)

	gc := &GroupContext{
		GroupID:  aliceGroup.groupID,
		TreeHash: tree.TreeHash(),
	}

	err = validateJoinedRatchetTree(tree, gc, aliceGroup.cipherSuite)
	if err == nil {
		t.Fatal("validateJoinedRatchetTree should reject an unmerged_leaves entry referencing a nonexistent/blank leaf")
	}
	if !errors.Is(err, ErrUnmergedLeavesInvalid) {
		t.Fatalf("error = %v, want ErrUnmergedLeavesInvalid", err)
	}
}

// leafKeyWorld is a Welcome whose ratchet tree is
//
//	leaf 0 = mallory (encryption_key = carol's when duplicateCarolKey is set; the LeafNode is signed by mallory)
//	leaf 1 = alice   (signer of the GroupInfo)
//	leaf 2 = carol   (the joiner; her KeyPackage has that encryption_key)
//	leaf 3 = blank, and every parent node blank
type leafKeyWorld struct {
	cs      ciphersuite.CipherSuite
	tree    *treesync.RatchetTree
	gc      *GroupContext
	welcome *Welcome
	carol   *testUser
}

func newLeafKeyWorld(t *testing.T, duplicateCarolKey bool) *leafKeyWorld {
	t.Helper()
	cs := ciphersuite.MLS128DHKEMP256
	alice := newTestUser(t, "alice")
	carol := newTestUser(t, "carol")
	mallory := newTestUser(t, "mallory")

	malloryLeaf := keyPackageLeafToTreeSync(mallory.kp.LeafNode)
	if duplicateCarolKey {
		malloryLeaf.EncryptionKey = append([]byte(nil), carol.kp.LeafNode.EncryptionKey...)
		// The signature of a LeafNode covers encryption_key, so the leaf is signed again with mallory's
		// signature key. It stays valid on its own.
		sig, err := ciphersuite.SignWithLabel(mallory.sigPriv, "LeafNodeTBS", malloryLeaf.MarshalTBS())
		if err != nil {
			t.Fatalf("signing mallory's LeafNode: %v", err)
		}
		malloryLeaf.Signature = sig.AsSlice()
	}

	tree := treesync.NewRatchetTree(4, cs)
	for idx, leaf := range []*treesync.LeafNodeData{
		malloryLeaf,
		keyPackageLeafToTreeSync(alice.kp.LeafNode),
		keyPackageLeafToTreeSync(carol.kp.LeafNode),
	} {
		if err := tree.SetLeaf(treesync.LeafIndex(idx), *leaf); err != nil {
			t.Fatalf("SetLeaf(%d): %v", idx, err)
		}
	}

	groupID, err := NewGroupIDRandom()
	if err != nil {
		t.Fatalf("NewGroupIDRandom: %v", err)
	}
	confirmedHash, err := ciphersuite.NewSecretRandomCS(cs)
	if err != nil {
		t.Fatalf("confirmed_transcript_hash: %v", err)
	}
	gc := &GroupContext{
		Version:                 keypackages.MLS10,
		CipherSuite:             cs,
		GroupID:                 groupID,
		Epoch:                   NewGroupEpoch(1),
		TreeHash:                tree.TreeHash(),
		ConfirmedTranscriptHash: confirmedHash.AsSlice(),
	}

	// The epoch secrets are derived as the joiner derives them.
	joinerSecret, err := ciphersuite.NewSecretRandomCS(cs)
	if err != nil {
		t.Fatalf("joiner_secret: %v", err)
	}
	ks := schedule.NewKeySchedule(cs, ciphersuite.ZeroSecretCS(cs))
	ks.SetJoinerSecret(ciphersuite.NewSecretForCS(cs, joinerSecret.AsSlice()))
	if _, err := ks.ComputePskSecret(nil); err != nil {
		t.Fatalf("ComputePskSecret: %v", err)
	}
	if _, err := ks.ComputeEpochSecret(gc.Marshal()); err != nil {
		t.Fatalf("ComputeEpochSecret: %v", err)
	}
	epochSecrets, err := ks.DeriveEpochSecrets()
	if err != nil {
		t.Fatalf("DeriveEpochSecrets: %v", err)
	}
	confTag := schedule.ComputeConfirmationTag(cs, epochSecrets.ConfirmationKey.AsSlice(), gc.ConfirmedTranscriptHash)

	// alice (leaf 1) signs the GroupInfo. createWelcome uses the tree and the GroupContext as they are in
	// the state of the group.
	committer := &Group{
		groupID:         groupID,
		epoch:           gc.Epoch,
		cipherSuite:     cs,
		groupContext:    gc,
		ratchetTree:     tree,
		ownLeafIndex:    1,
		epochSecrets:    epochSecrets,
		confirmationTag: confTag,
		state:           StateOperational,
	}
	welcome, err := committer.createWelcome(
		[]*keypackages.KeyPackage{carol.kp}, joinerSecret, nil, alice.sigPriv, nil, nil, nil,
	)
	if err != nil {
		t.Fatalf("createWelcome: %v", err)
	}
	return &leafKeyWorld{cs: cs, tree: tree, gc: gc, welcome: welcome, carol: carol}
}

// TestRatchetTreeWithUniqueLeafKeysIsAccepted checks that a tree whose leaves have distinct encryption keys
// validates, and that the joiner takes the leaf that matches her KeyPackage.
func TestRatchetTreeWithUniqueLeafKeysIsAccepted(t *testing.T) {
	w := newLeafKeyWorld(t, false)
	if err := validateJoinedRatchetTree(w.tree, w.gc, w.cs); err != nil {
		t.Fatalf("validateJoinedRatchetTree refused a valid tree: %v", err)
	}
	joined, err := JoinFromWelcome(w.welcome, w.carol.kp, w.carol.priv, nil)
	if err != nil {
		t.Fatalf("JoinFromWelcome: %v", err)
	}
	if joined.ownLeafIndex != 2 {
		t.Fatalf("ownLeafIndex = %d, want 2", joined.ownLeafIndex)
	}
}

// TestValidateJoinedRatchetTreeRejectsDuplicateLeafKey checks that a tree with two leaves that share an
// encryption_key is refused with ErrDuplicateLeafEncryptionKey (RFC 9420 section 7.3 requires the key to be
// unique among the members). Each leaf is valid on its own, so only the uniqueness can refuse the tree.
func TestValidateJoinedRatchetTreeRejectsDuplicateLeafKey(t *testing.T) {
	w := newLeafKeyWorld(t, true)
	for _, idx := range []treesync.LeafIndex{0, 2} {
		leaf := w.tree.GetLeaf(idx)
		if err := treesync.ValidateLeafNodeStructureWithContext(leaf.LeafData, w.cs, w.gc.GroupID.AsSlice(), uint32(idx)); err != nil {
			t.Fatalf("leaf %d is not valid on its own: %v", idx, err)
		}
	}
	err := validateJoinedRatchetTree(w.tree, w.gc, w.cs)
	if !errors.Is(err, ErrDuplicateLeafEncryptionKey) {
		t.Fatalf("validateJoinedRatchetTree err = %v, want ErrDuplicateLeafEncryptionKey", err)
	}
}

// TestJoinFromWelcomeRejectsTreeWithDuplicateLeafKey checks that a joiner whose encryption_key matches two
// leaves of the tree refuses the Welcome. She used to take the first match, which was mallory's leaf 0 and not
// her own leaf 2. The tree validation refuses the Welcome first, and the check of the own leaf in JoinFromWelcome
// is a second guard behind it.
func TestJoinFromWelcomeRejectsTreeWithDuplicateLeafKey(t *testing.T) {
	w := newLeafKeyWorld(t, true)
	joined, err := JoinFromWelcome(w.welcome, w.carol.kp, w.carol.priv, nil)
	if err == nil {
		t.Fatalf("JoinFromWelcome joined with ownLeafIndex = %d, want the Welcome to be refused", joined.ownLeafIndex)
	}
	if !errors.Is(err, ErrDuplicateLeafEncryptionKey) {
		t.Fatalf("JoinFromWelcome err = %v, want ErrDuplicateLeafEncryptionKey", err)
	}
}

// TestValidateJoinedTreeRejectsMissingContentAndSharedParentKeys checks that validateJoinedRatchetTree refuses a
// non-blank leaf without a LeafNode and a non-blank parent without an encryption_key, or with one that a leaf or
// another parent also uses (RFC 9420 §12.4.3.1).
func TestValidateJoinedTreeRejectsMissingContentAndSharedParentKeys(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	leaf := *g.ratchetTree.GetLeaf(0)
	leafKey, err := ecdh.P256().NewPublicKey(leaf.LeafData.EncryptionKey)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	parentKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	for _, tc := range []struct {
		name  string
		nodes map[treesync.NodeIndex]treesync.Node
		want  error
	}{
		{
			name:  "present leaf without leaf data",
			nodes: map[treesync.NodeIndex]treesync.Node{2: {State: treesync.NodeStatePresent}},
			want:  ErrLeafNodeInvalid,
		},
		{
			name:  "present parent without a key",
			nodes: map[treesync.NodeIndex]treesync.Node{1: {State: treesync.NodeStatePresent}},
			want:  ErrParentNodeInvalid,
		},
		{
			name: "parent shares a leaf key",
			nodes: map[treesync.NodeIndex]treesync.Node{
				1: {State: treesync.NodeStatePresent, EncryptionKey: leafKey},
			},
			want: ErrParentNodeInvalid,
		},
		{
			name: "two parents share a key",
			nodes: map[treesync.NodeIndex]treesync.Node{
				1: {State: treesync.NodeStatePresent, EncryptionKey: parentKey.PublicKey()},
				3: {State: treesync.NodeStatePresent, EncryptionKey: parentKey.PublicKey()},
			},
			want: ErrParentNodeInvalid,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tree := treesync.NewRatchetTree(4, g.cipherSuite)
			tree.Nodes[0] = leaf
			for idx, node := range tc.nodes {
				tree.Nodes[idx] = node
			}
			gc := g.groupContext.Clone()
			gc.TreeHash = tree.TreeHash()
			if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); !errors.Is(err, tc.want) {
				t.Fatalf("validateJoinedRatchetTree: got %v, want %v", err, tc.want)
			}
		})
	}
}

// TestValidateJoinedTreeChecksUnmergedLeafReferences checks that validateJoinedRatchetTree refuses unmerged_leaves
// entries that point outside the subtree, to a blank leaf, or past a non-blank intermediate node that does not
// list them, and lists that are not strictly increasing (RFC 9420 §7.1, §12.4.3.1).
func TestValidateJoinedTreeChecksUnmergedLeafReferences(t *testing.T) {
	g, priv := newSingleMemberGroup(t, "alice")
	for _, name := range []string{"bob", "carol", "dave"} {
		if _, err := g.AddMember(newTestUser(t, name).kp); err != nil {
			t.Fatalf("AddMember(%s): %v", name, err)
		}
	}
	advanceEpoch(t, g, priv)
	advanceEpoch(t, g, priv)
	t.Run("leaf missing at a present intermediate node", func(t *testing.T) {
		// Alice filled nodes 1 and 3, and the root's unmerged_leaves do not enter the parent hashes of
		// her chain, so only the intermediate node check refuses this tree.
		tree := g.ratchetTree.Clone()
		tree.Nodes[tree.Root()].UnmergedLeaves = []treesync.LeafIndex{0}
		gc := g.groupContext.Clone()
		gc.TreeHash = tree.TreeHash()
		if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); !errors.Is(err, ErrUnmergedLeavesInvalid) || !strings.Contains(err.Error(), "intermediate node") {
			t.Fatalf("validateJoinedRatchetTree with a leaf missing at node 1: got %v, want the intermediate node error", err)
		}
	})

	t.Run("leaf outside its subtree", func(t *testing.T) {
		tree := g.ratchetTree.Clone()
		if tree.Nodes[1].State != treesync.NodeStatePresent {
			t.Fatal("the control tree needs a present parent at node 1")
		}
		tree.Nodes[1].UnmergedLeaves = []treesync.LeafIndex{2}
		gc := g.groupContext.Clone()
		gc.TreeHash = tree.TreeHash()
		if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); !errors.Is(err, ErrUnmergedLeavesInvalid) || !strings.Contains(err.Error(), "is not a descendant") {
			t.Fatalf("validateJoinedRatchetTree with a leaf from another subtree: got %v, want the non-descendant leaf error", err)
		}
	})

	for _, leaf := range []LeafNodeIndex{1, 2} {
		if _, err := g.RemoveMember(leaf); err != nil {
			t.Fatalf("RemoveMember(%d): %v", leaf, err)
		}
	}
	advanceEpoch(t, g, priv)

	tree := g.ratchetTree.Clone()
	for _, name := range []string{"erin", "frank"} {
		tree.AddLeaf(*keyPackageLeafToTreeSync(newTestUser(t, name).kp.LeafNode))
	}
	root := &tree.Nodes[tree.Root()]
	if !slices.Equal(root.UnmergedLeaves, []treesync.LeafIndex{1, 2}) {
		t.Fatalf("unmerged leaves of the control tree = %v, want [1 2]", root.UnmergedLeaves)
	}
	gc := g.groupContext.Clone()
	gc.TreeHash = tree.TreeHash()
	if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); err != nil {
		t.Fatalf("validateJoinedRatchetTree for the control tree: %v", err)
	}

	t.Run("blank listed leaf", func(t *testing.T) {
		treeWithBlankLeaf := tree.Clone()
		treeWithBlankLeaf.BlankNode(treesync.LeafIndexToNodeIndex(1))
		contextWithBlankLeaf := gc.Clone()
		contextWithBlankLeaf.TreeHash = treeWithBlankLeaf.TreeHash()
		if err := validateJoinedRatchetTree(treeWithBlankLeaf, contextWithBlankLeaf, g.cipherSuite); !errors.Is(err, ErrUnmergedLeavesInvalid) || !strings.Contains(err.Error(), "references a blank or missing leaf") {
			t.Fatalf("validateJoinedRatchetTree with a blank listed leaf: got %v, want the blank or missing leaf error", err)
		}
	})

	for _, unmerged := range [][]treesync.LeafIndex{{2, 1}, {2, 2}} {
		root.UnmergedLeaves = unmerged
		gc.TreeHash = tree.TreeHash()
		if err := validateJoinedRatchetTree(tree, gc, g.cipherSuite); !errors.Is(err, ErrUnmergedLeavesInvalid) || !strings.Contains(err.Error(), "strictly increasing") {
			t.Fatalf("validateJoinedRatchetTree for unmerged_leaves %v: got %v, want the strictly increasing error", unmerged, err)
		}
	}
}

// TestUnmergedLeafMustAppearAtEachPresentIntermediateNode checks that checkIntermediateUnmerged skips a blank
// intermediate node and requires a non-blank one to list the leaf.
func TestUnmergedLeafMustAppearAtEachPresentIntermediateNode(t *testing.T) {
	tree := treesync.NewRatchetTree(4, ciphersuite.MLS128DHKEMP256)
	root := tree.Root()
	const leaf treesync.LeafIndex = 2
	const intermediate treesync.NodeIndex = 5

	if err := checkIntermediateUnmerged(tree, root, leaf); err != nil {
		t.Fatalf("blank intermediate node: %v", err)
	}
	tree.Nodes[intermediate].State = treesync.NodeStatePresent
	if err := checkIntermediateUnmerged(tree, root, leaf); !errors.Is(err, ErrUnmergedLeavesInvalid) {
		t.Fatalf("present intermediate node without leaf: got %v, want ErrUnmergedLeavesInvalid", err)
	}
	tree.Nodes[intermediate].UnmergedLeaves = []treesync.LeafIndex{leaf}
	if err := checkIntermediateUnmerged(tree, root, leaf); err != nil {
		t.Fatalf("present intermediate node listing the leaf: %v", err)
	}
}

// TestTreeTruncation_DirectApply verifies that applyRemoveProposal blanks
// the leaf and its direct path but does NOT truncate the tree.
// Truncation is deferred until after all proposals are applied in the commit
// flow (matching OpenMLS behavior).
func TestTreeTruncation_DirectApply(t *testing.T) {
	aliceGroup, _, _, _ := setupTwoMemberGroup(t)

	before := aliceGroup.ratchetTree.NumLeaves
	if before != 2 {
		t.Fatalf("expected 2 leaves before remove, got %d", before)
	}

	err := aliceGroup.applyRemoveProposal(&RemoveProposal{Removed: LeafNodeIndex(1)})
	if err != nil {
		t.Fatalf("applyRemoveProposal: %v", err)
	}

	// applyRemoveProposal no longer truncates; NumLeaves stays 2.
	after := aliceGroup.ratchetTree.NumLeaves
	if after != 2 {
		t.Errorf("NumLeaves after removing last member = %d, want 2 (truncation deferred)", after)
	}

	// Verify the removed leaf is blanked.
	leaf := aliceGroup.ratchetTree.GetLeaf(1)
	if leaf == nil || leaf.State != treesync.NodeStateBlank {
		t.Errorf("removed leaf should be blank")
	}

	// After explicit truncation, NumLeaves should be 1.
	aliceGroup.ratchetTree.TruncateTrailingBlanks()
	if aliceGroup.ratchetTree.NumLeaves != 1 {
		t.Errorf("NumLeaves after explicit truncation = %d, want 1", aliceGroup.ratchetTree.NumLeaves)
	}
}

// TestTreeTruncation_NonTrailingLeaf verifies that removing a non-trailing leaf
// blanks it without truncation (deferred), and explicit truncation afterwards
// removes trailing blanks correctly.
func TestTreeTruncation_NonTrailingLeaf(t *testing.T) {
	// Create grupo de 3 miembros: Alice(0), Bob(1), Charlie(2).
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)

	charlieCred, _, err := credentials.GenerateCredentialWithKey([]byte("Charlie-trunc"))
	if err != nil {
		t.Fatalf("GenerateCredentialWithKey: %v", err)
	}
	charlieKP, _, err := keypackages.Generate(charlieCred, keypackages.MLS128DHKEMP256)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if _, err := aliceGroup.AddMember(charlieKP); err != nil {
		t.Fatalf("AddMember: %v", err)
	}
	sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	sigPub := sigPriv.PublicKey()
	sc, err := aliceGroup.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	// Tree expands to next power-of-2: 2→4 slots when adding the 3rd leaf.
	if aliceGroup.ratchetTree.NumLeaves != 4 {
		t.Fatalf("expected 4 leaves (tree expanded to power-of-2), got %d", aliceGroup.ratchetTree.NumLeaves)
	}

	// Remover Bob (leaf 1, no es el último).
	err = aliceGroup.applyRemoveProposal(&RemoveProposal{Removed: LeafNodeIndex(1)})
	if err != nil {
		t.Fatalf("applyRemoveProposal: %v", err)
	}

	// applyRemoveProposal no longer truncates; NumLeaves stays 4.
	if aliceGroup.ratchetTree.NumLeaves != 4 {
		t.Errorf("NumLeaves after removing non-trailing leaf = %d, want 4 (truncation deferred)", aliceGroup.ratchetTree.NumLeaves)
	}

	// After explicit truncation: trailing blank at leaf 3 is removed;
	// Charlie at leaf 2 is still present → 3 leaves remain.
	aliceGroup.ratchetTree.TruncateTrailingBlanks()
	if aliceGroup.ratchetTree.NumLeaves != 3 {
		t.Errorf("NumLeaves after explicit truncation = %d, want 3", aliceGroup.ratchetTree.NumLeaves)
	}
}

// TestTreeTruncation_CommitWithRemove verifies the full flow of RemoveMember → Commit → MergeCommit and that the tree has 1 leaf.
func TestTreeTruncation_CommitWithRemove(t *testing.T) {
	aliceGroup, _, alicePriv, _ := setupTwoMemberGroup(t)

	if _, err := aliceGroup.RemoveMember(LeafNodeIndex(1)); err != nil {
		t.Fatalf("RemoveMember: %v", err)
	}

	sigPriv := ciphersuite.NewSignaturePrivateKey(alicePriv.SignatureKey)
	sigPub := sigPriv.PublicKey()
	sc, err := aliceGroup.Commit(sigPriv, sigPub, nil)
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := aliceGroup.MergeCommit(sc); err != nil {
		t.Fatalf("MergeCommit: %v", err)
	}

	if aliceGroup.ratchetTree.NumLeaves != 1 {
		t.Errorf("NumLeaves after commit with remove = %d, want 1", aliceGroup.ratchetTree.NumLeaves)
	}
	if aliceGroup.MemberCount() != 1 {
		t.Errorf("MemberCount after remove = %d, want 1", aliceGroup.MemberCount())
	}
}
