package group

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/internal/options"
	"github.com/thomas-vilte/mls-go/internal/tls"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/secrettree"
	"github.com/thomas-vilte/mls-go/treesync"
)

// ExternalCommit allows a client to join a group without a Welcome message (RFC 9420 §12.4.3.2).
// ExternalCommit allows a new member to join an existing group without a Welcome message.
//
// RFC 9420 §12.4.3.2
// The new member retrieves a signed Info, constructs an ExternalInit proposal
// and an UpdatePath, and creates an external commit that adds them to the group.
// Returns the resulting group state and the PublicMessage to broadcast to other members.
//
// If removePriorLeaf is non-nil, a Remove proposal for that leaf index is included before
// the ExternalInit proposal (RFC §12.4.3.2: external commit may contain Remove proposals
// to remove prior appearance of this member). Receivers accept the Remove only when the leaf's
// credential identifies the same participant as credential (RFC 9420 §12.2), so removePriorLeaf
// must point at the joiner's own prior leaf.
//
// The joiner checks what the members check, so that it does not produce a Commit that none of them
// accepts. The payload of the GroupContext extensions must parse and every extension type must be
// supported (RFC 9420 §13.4). The group's required_capabilities must be supported by this library, and
// the members must list the credential type of credential (§7.3, §11.1). The LeafNode lists the types
// that the group requires and the credential types in use.
//
// ExternalCommit refuses a GroupContext extension of a type this library does not know. To join a group
// with application extensions, use ExternalCommitWithOptions with WithJoinExtensionHandlers.
func ExternalCommit(
	groupInfo *Info,
	cs ciphersuite.CipherSuite,
	sigPrivKey *ciphersuite.SignaturePrivateKey,
	sigPubKey *ciphersuite.SignaturePublicKey,
	removePriorLeaf *LeafNodeIndex,
	credential *credentials.Credential, // identity credential for the new leaf node
) (*Group, *StagedCommit, error) {
	return ExternalCommitWithOptions(context.Background(), groupInfo, cs, sigPrivKey, sigPubKey, removePriorLeaf, credential)
}

// errJoinOptionNotForExternalCommit reports a JoinOption that only applies to a Welcome.
var errJoinOptionNotForExternalCommit = errors.New(
	"WithResumptionContext, WithIdentityEquivalence and WithExternalRatchetTree do not apply to an external commit")

// ExternalCommitWithOptions is ExternalCommit with join options. WithJoinExtensionHandlers works as for a
// Welcome: a GroupContext extension of a type with a handler counts as supported by the joiner (RFC 9420
// §13.4), the handlers validate the GroupContext before the Commit is built, and the new group keeps them.
// The joiner's LeafNode also lists those types in its capabilities, as the group's required_capabilities may
// ask. The options that only apply to a Welcome return an error.
func ExternalCommitWithOptions(
	ctx context.Context,
	groupInfo *Info,
	cs ciphersuite.CipherSuite,
	sigPrivKey *ciphersuite.SignaturePrivateKey,
	sigPubKey *ciphersuite.SignaturePublicKey,
	removePriorLeaf *LeafNodeIndex,
	credential *credentials.Credential,
	opts ...JoinOption,
) (*Group, *StagedCommit, error) {
	cfg := &joinConfig{}
	options.Apply(cfg, opts)
	if cfg.resolver != nil || cfg.equivalent != nil || cfg.ratchetTree != nil {
		return nil, nil, errJoinOptionNotForExternalCommit
	}
	if groupInfo == nil || groupInfo.GroupContext == nil {
		return nil, nil, fmt.Errorf("invalid group info")
	}
	if sigPrivKey == nil || sigPubKey == nil {
		return nil, nil, fmt.Errorf("missing signature keys")
	}
	// RFC 9420 §11.1, §12.4.3.2: the joiner uses the version and the cipher suite of the group. A cs
	// that differs from the GroupInfo one would produce a commit that no member can process.
	if groupInfo.GroupContext.Version != keypackages.MLS10 {
		return nil, nil, fmt.Errorf("%w: group info version 0x%04x", ErrUnsupportedProtocolVersion, uint16(groupInfo.GroupContext.Version))
	}
	if cs != groupInfo.GroupContext.CipherSuite {
		return nil, nil, fmt.Errorf("cipher suite 0x%04x does not match the group info cipher suite 0x%04x",
			uint16(cs), uint16(groupInfo.GroupContext.CipherSuite))
	}

	// The payloads of the known GroupContext extensions must parse, and the joiner must process every
	// extension type of the GroupContext, as for a Welcome (RFC 9420 §13.4).
	if err := validateGroupContextExtensionPayloads(groupInfo.GroupContext.Extensions, cs); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrGroupInfoUnmarshal, err)
	}
	if err := checkJoinerSupportsGroupContextExtensions(groupInfo.GroupContext.Extensions, cfg); err != nil {
		return nil, nil, err
	}
	// The handlers validate the GroupContext before the joiner builds a Commit for it. An external commit
	// does not change the extensions, so the new epoch has the same ones.
	var handlers *ExtensionHandlerRegistry
	if len(cfg.extensionHandlers) > 0 {
		handlers = NewExtensionHandlerRegistry()
		for _, h := range cfg.extensionHandlers {
			handlers.Register(h)
		}
		if err := handlers.ValidateAll(ctx, groupInfo.GroupContext); err != nil {
			return nil, nil, fmt.Errorf("validating custom group context extensions: %w: %w", ErrExtensionRejected, err)
		}
	}

	// Obtain external_pub from GroupInfo extensions (RFC 9420 §11.2.4, type=0x0004).
	// HPKEPublicKey is VLBytes in TLS encoding; unwrap VL prefix to get raw key bytes.
	var externalPubBytes []byte
	for _, ext := range groupInfo.Extensions {
		if ext.Type == mlsext.ExtensionTypeExternalPub {
			r := tls.NewReader(ext.Data)
			raw, err := r.ReadVLBytes()
			if err == nil && len(raw) > 0 {
				externalPubBytes = raw // VL-wrapped (RFC-format)
			} else {
				externalPubBytes = ext.Data // fallback: raw bytes (legacy self-interop)
			}
			break
		}
	}
	if len(externalPubBytes) == 0 {
		return nil, nil, fmt.Errorf("external_pub not found in GroupInfo extensions")
	}

	// Rebuild ratchet tree from extension if needed.
	// RFC §7.4.1: wire format is minimal (no trailing blanks). Internally we
	// use power-of-2 leaf count for parent/copath indexing. Expand if the
	// parsed tree_hash doesn't match GroupInfo's tree_hash.
	tree := groupInfo.RatchetTree
	for _, ext := range groupInfo.Extensions {
		if ext.Type != mlsext.ExtensionTypeRatchetTree {
			continue
		}
		parsed, err := treesync.UnmarshalTreeFromExtension(ext.Data, groupInfo.GroupContext.CipherSuite)
		if err != nil {
			return nil, nil, fmt.Errorf("unmarshaling ratchet tree: %w", err)
		}
		parsed = parsed.ExpandToPowerOf2()
		tree = parsed
		break
	}
	if tree == nil {
		return nil, nil, fmt.Errorf("ratchet tree not present in GroupInfo")
	}

	// RFC §12.4.3.2: an external joiner performs the same ratchet tree
	// integrity checks as a Welcome join (RFC §12.4.3.1): tree_hash, leaf node
	// structure, parent-hash validity, and unmerged_leaves.
	if err := validateJoinedRatchetTree(tree, groupInfo.GroupContext, cs); err != nil {
		return nil, nil, err
	}

	if err := verifyGroupInfoSignature(groupInfo, tree); err != nil {
		return nil, nil, err
	}

	// RFC 9420 §5.3.1: the joiner validates the credentials of the members and external senders that the
	// GroupInfo brings, once it is authenticated.
	if err := validateJoinCredentials(ctx, cfg.validator(), tree, groupInfo.GroupContext); err != nil {
		return nil, nil, err
	}

	// HPKE Encap to external_pub.
	kemOutput, sharedSecret, err := ciphersuite.EncapToBytes(externalPubBytes, cs)
	if err != nil {
		return nil, nil, fmt.Errorf("HPKE encap to external_pub: %w", err)
	}

	// Build ExternalInit proposal.
	externalInitProposal := &Proposal{
		Type: ProposalTypeExternalInit,
		ExternalInit: &ExternalInitProposal{
			KemOutput: kemOutput,
		},
	}

	// Clone tree. If removing a prior leaf, blank it first (RFC §12.4.3.2).
	treeDiff := tree.Clone()
	var removeProposal *Proposal
	if removePriorLeaf != nil {
		priorLeaf := treesync.LeafIndex(*removePriorLeaf)
		removeProposal = &Proposal{
			Type:   ProposalTypeRemove,
			Remove: &RemoveProposal{Removed: LeafNodeIndex(priorLeaf)},
		}
		for _, nodeIdx := range treeDiff.DirectPath(priorLeaf) {
			treeDiff.BlankNode(nodeIdx)
		}
		// NOTE: Do NOT truncate here. Truncation is deferred until just
		// before ExpandToPowerOf2 (matching OpenMLS behavior).
	}

	leafSecret, err := ciphersuite.NewSecretRandomCS(cs)
	if err != nil {
		return nil, nil, fmt.Errorf("generating leaf secret: %w", err)
	}

	// Derive leaf HPKE key pair from node_secret = DeriveSecret(leafSecret, "node") (RFC §12.4.2).
	leafNodeSecret, err := leafSecret.DeriveSecret(cs, "node")
	if err != nil {
		return nil, nil, fmt.Errorf("deriving leaf node secret: %w", err)
	}
	leafPrivKey, err := ciphersuite.DeriveKeyPair(cs, leafNodeSecret.AsSlice())
	if err != nil {
		return nil, nil, fmt.Errorf("deriving leaf key pair: %w", err)
	}

	// Build leaf node using raw signature key bytes (works for both Ed25519 and P-256).
	sigPubKeyRaw := sigPubKey.AsSlice()
	// RFC 9420 §7.2, §7.3: the capabilities of the leaf list its own credential type and meet what the
	// members and the group require, or no member would accept the Commit. treeDiff holds the members
	// that remain after the Remove of the prior leaf.
	leafCaps, err := externalJoinerCapabilities(cs, credential, treeDiff, groupInfo.GroupContext.Extensions, cfg)
	if err != nil {
		return nil, nil, err
	}
	ownLeafData := &treesync.LeafNodeData{
		EncryptionKey:   leafPrivKey.PublicKey().Bytes(),
		SignatureKeyRaw: sigPubKeyRaw,
		Credential:      credential,
		Capabilities:    leafCaps,
		Lifetime:        nil, // source=commit: Lifetime not included in TBS (RFC §7.2)
		LeafNodeSource:  3,   // commit
	}
	// For ECDSA (P-256), also populate the typed key field.
	if cs.SignatureScheme() == ciphersuite.ECDSA_SECP256R1_SHA256 {
		if ecKey, err2 := sigPubKey.ToECDSA(); err2 == nil {
			ownLeafData.SignatureKey = ecKey
		}
	}

	tbsInitial := ownLeafData.MarshalTBS()
	sig, err := ciphersuite.SignWithLabel(sigPrivKey, "LeafNodeTBS", tbsInitial)
	if err != nil {
		return nil, nil, fmt.Errorf("signing leaf node: %w", err)
	}
	ownLeafData.Signature = sig.AsSlice()

	ownLeafIdx, _ := treeDiff.AddLeaf(*ownLeafData)
	// RFC §12.1.3 step 4: truncate trailing blank leaves ONCE after all
	// proposals are applied (not per-Remove). Matches OpenMLS behavior.
	treeDiff.TruncateTrailingBlanks()
	treeDiff = treeDiff.ExpandToPowerOf2()
	ownLeafIndex := LeafNodeIndex(ownLeafIdx)
	excluded := map[treesync.LeafIndex]bool{ownLeafIdx: true}

	// Build UpdatePath (RFC §12.4.1, filtered direct path).
	directPath := treeDiff.DirectPath(ownLeafIdx)
	if len(directPath) == 0 {
		return nil, nil, fmt.Errorf("invalid direct path for external commit")
	}
	N := len(directPath) - 1

	// Derive path secrets for all N non-leaf levels, plus one extra commit_secret.
	pathSecrets := make([]*ciphersuite.Secret, N+2)
	pathSecrets[0] = leafSecret
	for i := 1; i <= N+1; i++ {
		pathSecrets[i], err = pathSecrets[i-1].DeriveSecret(cs, "path")
		if err != nil {
			return nil, nil, fmt.Errorf("deriving path secret: %w", err)
		}
	}

	// Compute filtered levels BEFORE modifying the tree.
	_, copath, levels := filteredDirectPathLevels(treeDiff, ownLeafIdx)
	F := len(levels)

	// RFC 9420 §12.4.2 step 6: Blank ALL intermediate nodes on the committer's
	// direct path before applying the UpdatePath encryption keys.
	for i := 1; i < len(directPath); i++ {
		treeDiff.BlankNode(directPath[i])
	}

	// Apply encryption keys to filtered parent nodes.
	pubKeys := make([][]byte, F)
	for m, level := range levels {
		ps := pathSecrets[N-F+m+1]
		nodeSecret, err := ps.DeriveSecret(cs, "node")
		if err != nil {
			return nil, nil, fmt.Errorf("deriving node secret: %w", err)
		}
		privKey, err := ciphersuite.DeriveKeyPair(cs, nodeSecret.AsSlice())
		if err != nil {
			return nil, nil, fmt.Errorf("deriving path key pair: %w", err)
		}
		pubKeys[m] = privKey.PublicKey().Bytes()

		nodeIdx := directPath[level+1]
		treeDiff.Nodes[nodeIdx].EncryptionKey, err = cs.Curve().NewPublicKey(pubKeys[m])
		if err != nil {
			return nil, nil, fmt.Errorf("parsing update path public key: %w", err)
		}
		treeDiff.Nodes[nodeIdx].State = treesync.NodeStatePresent
		treeDiff.Nodes[nodeIdx].UnmergedLeaves = nil
	}

	// Compute parent hashes.
	rootIdx := treeDiff.Root()
	treeDiff.Nodes[rootIdx].ParentHash = []byte{}
	for i := len(directPath) - 2; i >= 0; i-- {
		nodeIdx := directPath[i]
		parentIdx, err := treeDiff.Parent(nodeIdx)
		if err != nil {
			return nil, nil, fmt.Errorf("getting parent for node %d: %w", nodeIdx, err)
		}
		parent := &treeDiff.Nodes[parentIdx]
		siblingIdx := treeDiff.GetSibling(nodeIdx)
		siblingHash := treeDiff.HashNode(siblingIdx)
		var ph []byte
		if parent.State == treesync.NodeStatePresent {
			var parentKey []byte
			if parent.EncryptionKey != nil {
				parentKey = parent.EncryptionKey.Bytes()
			}
			ph = treesync.ComputeParentHash(parentKey, parent.ParentHash, siblingHash, cs.HashFunction())
		} else {
			ph = parent.ParentHash
		}
		treeDiff.Nodes[nodeIdx].ParentHash = ph
	}

	ownLeafData.ParentHash = treeDiff.Nodes[directPath[0]].ParentHash
	// source=commit; TBS incluye group_id + leaf_index per RFC §7.2.
	tbs := ownLeafData.MarshalTBSWithContext(groupInfo.GroupContext.GroupID.AsSlice(), uint32(ownLeafIdx))
	sig2, err := ciphersuite.SignWithLabel(sigPrivKey, "LeafNodeTBS", tbs)
	if err != nil {
		return nil, nil, fmt.Errorf("re-signing leaf node with parent hash: %w", err)
	}
	ownLeafData.Signature = sig2.AsSlice()
	if err := treeDiff.SetLeaf(ownLeafIdx, *ownLeafData); err != nil {
		return nil, nil, fmt.Errorf("setting own leaf in tree: %w", err)
	}

	// Compute provisional GroupContext (current epoch, tree_hash_after).
	// RFC 9420 §12.4.1: provisional GroupContext uses the NEXT epoch (current + 1).
	provGCBytes := (&GroupContext{
		Version:                 groupInfo.GroupContext.Version,
		CipherSuite:             cs,
		GroupID:                 groupInfo.GroupContext.GroupID,
		Epoch:                   NewGroupEpoch(groupInfo.GroupContext.Epoch.AsUint64() + 1),
		TreeHash:                treeDiff.TreeHash(),
		ConfirmedTranscriptHash: groupInfo.GroupContext.ConfirmedTranscriptHash,
		Extensions:              groupInfo.GroupContext.Extensions,
	}).Marshal()

	// Encrypt path secrets for filtered levels using provisional GC as context.
	nodes := make([]UpdatePathNode, F)
	for m, level := range levels {
		ps := pathSecrets[N-F+m+1]
		res := treeDiff.ResolutionWithExclusions(copath[level], excluded)
		encryptedSecrets := make([]ciphersuite.HPKECiphertext, len(res))
		for j, resIdx := range res {
			resNode := &treeDiff.Nodes[resIdx]
			var encKeyBytes []byte
			if treesync.IsLeaf(resIdx) {
				if resNode.LeafData != nil {
					encKeyBytes = resNode.LeafData.EncryptionKey
				}
			} else if resNode.EncryptionKey != nil {
				encKeyBytes = resNode.EncryptionKey.Bytes()
			}
			if len(encKeyBytes) == 0 {
				continue
			}
			ct, err := ciphersuite.EncryptWithLabel(encKeyBytes, "UpdatePathNode", provGCBytes, ps.AsSlice(), cs)
			if err != nil {
				return nil, nil, fmt.Errorf("encrypting path secret: %w", err)
			}
			encryptedSecrets[j] = *ct
		}
		nodes[m] = UpdatePathNode{
			EncryptionKey:        pubKeys[m],
			EncryptedPathSecrets: encryptedSecrets,
		}
	}

	updatePath := &UpdatePath{
		LeafNode: ownLeafData,
		Nodes:    nodes,
	}

	// Build and sign commit.
	groupContext := groupInfo.GroupContext
	proposals := []ProposalOrRef{{Proposal: externalInitProposal}}
	if removeProposal != nil {
		// Remove proposals come before ExternalInit per RFC §12.4.3.2
		proposals = []ProposalOrRef{{Proposal: removeProposal}, {Proposal: externalInitProposal}}
	}
	commit := &Commit{
		Proposals: proposals,
		Path:      updatePath,
	}

	content := framing.FramedContent{
		GroupID: groupContext.GroupID.AsSlice(),
		Epoch:   groupContext.Epoch.AsUint64(),
		Sender:  framing.Sender{Type: framing.SenderTypeNewMemberCommit},
		Body:    framing.CommitBody{Data: commit.Marshal()},
	}
	ac := &framing.AuthenticatedContent{
		WireFormat:   framing.WireFormatPublicMessage,
		Content:      content,
		GroupContext: groupContext.Marshal(),
	}

	acSig, err := ciphersuite.SignWithLabel(sigPrivKey, "FramedContentTBS", ac.MarshalTBS())
	if err != nil {
		return nil, nil, fmt.Errorf("signing external commit: %w", err)
	}
	ac.Auth.Signature = acSig

	// Compute confirmed transcript hash and new GroupContext before key schedule.
	cthi, err := framing.NewConfirmedTranscriptHashInput(ac)
	if err != nil {
		return nil, nil, fmt.Errorf("creating transcript hash input: %w", err)
	}
	// RFC 9420 §8.2: interim_transcript_hash = Hash(confirmed_transcript_hash ||
	// VL(confirmation_tag)), taken from the GroupInfo. In epoch 0 the tag is
	// MAC(confirmation_key, "") (§11); UnmarshalGroupInfo refuses an empty one.
	interimHashForNewMember := schedule.ComputeInterimTranscriptHash(
		cs,
		groupContext.ConfirmedTranscriptHash,
		groupInfo.ConfirmationTag,
	)
	confirmedHash, err := cthi.Compute(cs, interimHashForNewMember)
	if err != nil {
		return nil, nil, fmt.Errorf("computing confirmed transcript hash: %w", err)
	}

	newTreeHash := treeDiff.TreeHash()
	newGC := &GroupContext{
		Version:                 groupContext.Version,
		CipherSuite:             cs,
		GroupID:                 groupContext.GroupID,
		Epoch:                   NewGroupEpoch(groupContext.Epoch.AsUint64() + 1),
		TreeHash:                newTreeHash,
		ConfirmedTranscriptHash: confirmedHash,
		Extensions:              groupContext.Extensions,
	}
	newGCBytes := newGC.Marshal()

	// Advance key schedule with init_secret = sharedSecret.
	initSecret := ciphersuite.NewSecret(sharedSecret)
	newKS := schedule.NewKeySchedule(cs, initSecret)
	commitSecret := pathSecrets[len(pathSecrets)-1]
	// The key schedule erases commit_secret, so the staged commit keeps its own copy.
	rootPathSecret := commitSecret.Clone()
	defer func() { secureZeroSecret(rootPathSecret) }()
	newKS.SetCommitSecret(commitSecret)
	if _, err = newKS.ComputeJoinerSecret(newGCBytes); err != nil {
		return nil, nil, fmt.Errorf("computing joiner secret: %w", err)
	}
	if _, err = newKS.ComputePskSecret(nil); err != nil {
		return nil, nil, fmt.Errorf("computing psk secret: %w", err)
	}

	if _, err = newKS.ComputeEpochSecret(newGCBytes); err != nil {
		return nil, nil, fmt.Errorf("computing epoch secret: %w", err)
	}
	epochSecrets, err := newKS.DeriveEpochSecrets()
	if err != nil {
		return nil, nil, fmt.Errorf("deriving epoch secrets: %w", err)
	}

	confirmationTag := schedule.ComputeConfirmationTag(
		cs,
		epochSecrets.ConfirmationKey.AsSlice(),
		confirmedHash,
	)
	ac.Auth.ConfirmationTag = confirmationTag
	newInterimHash := schedule.ComputeInterimTranscriptHash(cs, confirmedHash, confirmationTag)

	// Populate PathNodePrivKeys for all filtered direct path nodes.
	// The external committer created the UpdatePath and has all path secrets,
	// so they can derive private keys for every node on their filtered direct path.
	pathNodePrivKeys := make(map[treesync.NodeIndex][]byte)
	for m, level := range levels {
		ps := pathSecrets[N-F+m+1]
		nodeSecret, nsErr := ps.DeriveSecret(cs, "node")
		if nsErr == nil {
			nodeIdx := directPath[level+1]
			privKey, pkErr := ciphersuite.DeriveKeyPair(cs, nodeSecret.AsSlice())
			if pkErr == nil {
				pathNodePrivKeys[nodeIdx] = privKey.Bytes()
			}
		}
	}

	// Build local group state for the new member.
	group := &Group{
		groupID:               groupContext.GroupID,
		epoch:                 NewGroupEpoch(groupContext.Epoch.AsUint64() + 1),
		cipherSuite:           cs,
		groupContext:          newGC,
		ratchetTree:           treeDiff,
		ownLeafIndex:          ownLeafIndex,
		epochSecrets:          epochSecrets,
		proposals:             NewProposalStore(),
		proposalByRef:         make(map[string]*Proposal),
		keySchedule:           schedule.NewKeySchedule(cs, epochSecrets.InitSecret),
		interimTranscriptHash: newInterimHash,
		confirmationTag:       append([]byte(nil), confirmationTag...),
		members:               make(map[LeafNodeIndex]*Member),
		state:                 StateOperational,
		cachedPsks:            make(map[string][]byte),
		myLeafEncryptionKey:   leafPrivKey.Bytes(),
		pathNodePrivKeys:      pathNodePrivKeys,
		extensionHandlers:     handlers,
		credentialValidator:   cfg.validator(),
	}

	group.secretTree, err = secrettree.NewTree(epochSecrets.EncryptionSecret, treeDiff.NumLeaves, cs)
	if err != nil {
		return nil, nil, fmt.Errorf("initializing secret tree: %w", err)
	}

	for i := treesync.LeafIndex(0); i < treesync.LeafIndex(treeDiff.NumLeaves); i++ {
		leaf := treeDiff.GetLeaf(i)
		if leaf != nil && leaf.LeafData != nil && leaf.State == treesync.NodeStatePresent {
			leafIdx := LeafNodeIndex(i)
			group.members[leafIdx] = &Member{
				LeafIndex:  leafIdx,
				Credential: leaf.LeafData.Credential,
				Active:     true,
			}
		}
	}

	stagedCommit := &StagedCommit{
		commit:                  commit,
		proposals:               []*Proposal{externalInitProposal},
		authenticatedContent:    ac,
		rootPathSecret:          rootPathSecret,
		precomputedEpochSecrets: epochSecrets,
		precomputedGroupContext: newGC,
		precomputedInterimHash:  newInterimHash,
	}

	rootPathSecret = nil // The staged commit owns the secret now.
	return group, stagedCommit, nil
}

// externalJoinerCapabilities builds the capabilities of the LeafNode of an external joiner. They list the
// group cipher suite, MLS 1.0, the joiner's credential type and the credential types of the other members
// (RFC 9420 §7.3), and the extension, proposal and credential types that the group requires (§11.1) as
// long as this library supports them or, for an extension type, cfg has a handler for it. They also list the
// GroupContext extension types that only a handler of cfg supports. It refuses a group that the joiner
// cannot meet, or whose members do not support the joiner's credential type, so that the joiner does not
// produce a Commit that no member accepts. tree holds the members that remain after the Commit.
func externalJoinerCapabilities(
	cs ciphersuite.CipherSuite,
	credential *credentials.Credential,
	tree *treesync.RatchetTree,
	groupExtensions []Extension,
	cfg *joinConfig,
) (*treesync.LeafNodeCapabilities, error) {
	ownType := credentials.BasicCredential
	if credential != nil {
		ownType = credential.CredentialType
	}
	caps := &treesync.LeafNodeCapabilities{
		ProtocolVersions: []uint16{0x0001}, // MLS 1.0
		CipherSuites:     []uint16{uint16(cs)},
		Credentials:      []uint16{uint16(credentials.BasicCredential)},
	}
	addCredentialType := func(ct credentials.CredentialType) error {
		if ct != credentials.BasicCredential && ct != credentials.X509Credential {
			return fmt.Errorf("credential type 0x%04x is not supported by this library: %w", uint16(ct), ErrRequiredExtensionMissing)
		}
		if !slices.Contains(caps.Credentials, uint16(ct)) {
			caps.Credentials = append(caps.Credentials, uint16(ct))
		}
		return nil
	}
	if err := addCredentialType(ownType); err != nil {
		return nil, fmt.Errorf("joiner credential type: %w", err)
	}
	for i, node := range tree.Nodes {
		if node.State != treesync.NodeStatePresent || !treesync.IsLeaf(treesync.NodeIndex(i)) ||
			node.LeafData == nil || node.LeafData.Credential == nil {
			continue
		}
		if err := addCredentialType(node.LeafData.Credential.CredentialType); err != nil {
			return nil, fmt.Errorf("member at leaf %d: %w", i/2, err)
		}
	}

	var required *mlsext.RequiredCapabilitiesExtension
	for _, ext := range groupExtensions {
		if ext.Type != mlsext.ExtensionTypeRequiredCapabilities {
			continue
		}
		var err error
		if required, err = mlsext.UnmarshalRequiredCapabilities(ext.Data); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrGroupInfoUnmarshal, err)
		}
	}
	addExtensionType := func(et mlsext.ExtensionType) {
		if !slices.Contains(caps.Extensions, uint16(et)) {
			caps.Extensions = append(caps.Extensions, uint16(et))
		}
	}
	if required != nil {
		for _, et := range required.Extensions {
			if !slices.Contains(keypackages.SupportedExtensionTypes(), uint16(et)) && !cfg.hasExtensionHandler(et) {
				return nil, fmt.Errorf("group requires extension type 0x%04x, which this library does not support: %w", uint16(et), ErrRequiredExtensionMissing)
			}
			addExtensionType(et)
		}
		for _, pt := range required.Proposals {
			if pt < uint16(ProposalTypeAdd) || pt > uint16(ProposalTypeGroupContextExtensions) {
				return nil, fmt.Errorf("group requires proposal type 0x%04x, which this library does not support: %w", pt, ErrRequiredExtensionMissing)
			}
			caps.Proposals = append(caps.Proposals, pt)
		}
		for _, ct := range required.Credentials {
			if err := addCredentialType(ct); err != nil {
				return nil, fmt.Errorf("group requires credential type: %w", err)
			}
		}
	}

	for _, ext := range groupExtensions {
		if !slices.Contains(keypackages.SupportedExtensionTypes(), uint16(ext.Type)) && cfg.hasExtensionHandler(ext.Type) {
			addExtensionType(ext.Type)
		}
	}

	if err := validateCredentialTypeSupportedInTree(tree, ownType, nil); err != nil {
		return nil, err
	}
	return caps, nil
}
