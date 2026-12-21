package group

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"slices"
	"sort"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

// ProposalFilter validates and filters proposals according to RFC 9420 §12.2.
//
// The filter enforces validation rules, checks for duplicates, and orders
// proposals according to the RFC-specified application order.
type ProposalFilter struct {
	groupContext *GroupContext
	committer    LeafNodeIndex
	members      map[LeafNodeIndex]*Member
	cipherSuite  ciphersuite.CipherSuite
	tree         *treesync.RatchetTree
	// initialPSKUsage is the resumption PSK usage (reinit or branch) allowed because the list is the first
	// Commit of a reinitialized group or of a branched subgroup (RFC 9420 §12.1.4). Zero allows neither.
	initialPSKUsage schedule.ResumptionPSKUsage
	// resyncPolicy is the group's ExternalResyncPolicy, consulted for the Remove of an external commit.
	resyncPolicy ExternalResyncPolicy
}

// NewProposalFilter creates a new proposal filter.
func NewProposalFilter(
	groupContext *GroupContext,
	committer LeafNodeIndex,
	members map[LeafNodeIndex]*Member,
	cipherSuite ciphersuite.CipherSuite,
	tree *treesync.RatchetTree,
) *ProposalFilter {
	return &ProposalFilter{
		groupContext: groupContext,
		committer:    committer,
		members:      members,
		cipherSuite:  cipherSuite,
		tree:         tree,
	}
}

// FilteredProposal represents a proposal with its sender.
type FilteredProposal struct {
	Proposal   *Proposal
	Sender     LeafNodeIndex
	IsExternal bool // true for SenderTypeExternal senders (not leaf-tree members)
	// Ref is the ProposalRef if this proposal was received from the network.
	// Nil for proposals generated locally by the committer.
	Ref []byte
}

// FilterAndValidateProposals validates and filters a list of proposals per RFC 9420 §12.2.
//
// # RFC 9420 §12.2 Validation Rules
//
//   - No Update of the committer itself
//   - No Remove of the committer
//   - ExternalInit only from external senders
//   - ReInit must be the only proposal in the commit
//   - Validate KeyPackages in Add proposals
//   - No duplicate proposals of the same type for the same member
//
// # RFC 9420 §12.4.2 Application Order
//
// Proposals are sorted in this order:
//
//  1. GroupContextExtensions
//  2. Update (committer's update last)
//  3. Remove
//  4. Add
//  5. PreSharedKey
//  6. ReInit
//  7. ExternalInit
func (pf *ProposalFilter) FilterAndValidateProposals(
	proposals []FilteredProposal,
	capabilities *keypackages.Capabilities,
) ([]FilteredProposal, error) {
	// RFC 9420 §12.1.7: the extensions of a GroupContextExtensions proposal in the list are used to evaluate
	// the other proposals of the list, and its required_capabilities must be supported by the members after
	// the Commit, those added in it included and those removed excluded.
	list := make([]*Proposal, len(proposals))
	for i, fp := range proposals {
		list[i] = fp.Proposal
	}
	requiredCaps, err := pf.requiredCapabilitiesAfter(list)
	if err != nil {
		return nil, err
	}
	lc := &proposalListContext{requiredCaps: requiredCaps, replaced: replacedLeaves(proposals)}

	// Validate each proposal individually
	validated := make([]FilteredProposal, 0, len(proposals))
	for _, fp := range proposals {
		if err := pf.validateSingleProposal(fp, capabilities, lc); err != nil {
			return nil, fmt.Errorf("validating proposal from %d: %w", fp.Sender, err)
		}
		validated = append(validated, fp)
	}

	// Validate combinations and restrictions
	if err := pf.validateProposalCombinations(validated); err != nil {
		return nil, fmt.Errorf("validating proposal combinations: %w", err)
	}

	// Check for duplicates
	if err := pf.checkDuplicates(validated); err != nil {
		return nil, fmt.Errorf("checking duplicates: %w", err)
	}

	// Sort according to RFC §12.4.2
	sorted := pf.sortProposals(validated)

	return sorted, nil
}

// ValidateAddKeyPackage validates the KeyPackage carried by an Add proposal (RFC 9420 §12.1.1, §10.1).
//
// It is the one validator used on every path that accepts an Add: AddMember and InviteMember on the
// committer side, the inline and by-reference Add proposals of a commit, and standalone Add proposals.
// It checks the KeyPackage structure and its signature by leaf_node.signature_key, then the LeafNode
// (RFC 9420 §7.3): the X.509 binding between the end-entity certificate and signature_key (§5.3),
// the capabilities compatible with the group, and the lifetime. A certificate that belongs to another
// key is refused, because the Add would otherwise present that certificate's identity to the group.
//
// A nil KeyPackage returns ErrNilKeyPackage. Other validation failures wrap ErrInvalidProposal
// (RFC 9420 §12.1.1).
func ValidateAddKeyPackage(kp *keypackages.KeyPackage, cs ciphersuite.CipherSuite) error {
	if kp == nil {
		return ErrNilKeyPackage
	}
	// RFC 9420 §10.1: the cipher suite of the KeyPackage must match the one of the group. Its
	// protocol version must be mls10, which is the only version a group of this library uses and
	// which kp.Validate checks. A KeyPackage of another suite would add a member whose Welcome
	// cannot be opened.
	if kp.CipherSuite != cs {
		return fmt.Errorf("%w: key package cipher_suite %d does not match group cipher_suite %d", ErrInvalidProposal, kp.CipherSuite, cs)
	}
	if err := kp.Validate(); err != nil {
		return fmt.Errorf("%w: add proposal key package invalid: %w", ErrInvalidProposal, err)
	}
	// RFC 9420 §10.1: the KeyPackage signature must verify with leaf_node.signature_key.
	if err := kp.Verify(cs); err != nil {
		return fmt.Errorf("%w: add proposal keypackage signature invalid: %w", ErrInvalidProposal, err)
	}
	// RFC 9420 §7.3, §5.3: a KeyPackage LeafNode (source key_package) has no group context in its
	// TBS, so ValidateLeafNode applies. It also checks the credential and the X.509 binding.
	leafData := keyPackageLeafToTreeSync(kp.LeafNode)
	if err := treesync.ValidateLeafNode(leafData, cs); err != nil {
		return fmt.Errorf("%w: add proposal leaf node invalid: %w", ErrInvalidProposal, err)
	}
	// validateCapabilitiesCompatible already wraps ErrInvalidProposal.
	if err := validateCapabilitiesCompatible(cs, leafData.Capabilities, nil); err != nil {
		return fmt.Errorf("add proposal capabilities invalid: %w", err)
	}
	return nil
}

// proposalListContext holds what a proposal list changes that the check of each of its proposals needs.
type proposalListContext struct {
	// requiredCaps is the required_capabilities in force after the list (RFC 9420 §12.1.7).
	requiredCaps *extensions.RequiredCapabilitiesExtension
	// replaced holds the leaves that a Remove of the list removes or an Update of the list replaces.
	replaced map[treesync.LeafIndex]bool
}

// replacedLeaves returns the leaves that a Remove in proposals removes or an Update in proposals
// replaces. After the Commit these leaves no longer hold their current LeafNode.
func replacedLeaves(proposals []FilteredProposal) map[treesync.LeafIndex]bool {
	replaced := make(map[treesync.LeafIndex]bool)
	for _, fp := range proposals {
		if fp.Proposal == nil {
			continue
		}
		switch {
		case fp.Proposal.Type == ProposalTypeRemove && fp.Proposal.Remove != nil:
			replaced[treesync.LeafIndex(fp.Proposal.Remove.Removed)] = true
		case fp.Proposal.Type == ProposalTypeUpdate && !fp.IsExternal:
			replaced[treesync.LeafIndex(fp.Sender)] = true
		}
	}
	return replaced
}

// requiredCapabilitiesAfter returns the required_capabilities in force once proposals are applied. A
// GroupContextExtensions proposal replaces the extensions of the group, so its required_capabilities
// apply, or none when it carries none; without such a proposal the current ones apply (RFC 9420 §12.1.7).
// A required_capabilities that does not parse makes the proposal invalid.
func (pf *ProposalFilter) requiredCapabilitiesAfter(proposals []*Proposal) (*extensions.RequiredCapabilitiesExtension, error) {
	var gce *ContextExtensionsProposal
	for _, p := range proposals {
		if p != nil && p.Type == ProposalTypeGroupContextExtensions && p.GroupContextExtensions != nil {
			gce = p.GroupContextExtensions
		}
	}
	if gce == nil {
		return pf.extractRequiredCapabilities(), nil
	}
	for _, ext := range gce.Extensions {
		if ext.Type != extensions.ExtensionTypeRequiredCapabilities {
			continue
		}
		caps, err := extensions.UnmarshalRequiredCapabilities(ext.Data)
		if err != nil {
			return nil, fmt.Errorf("GroupContextExtensions has unparseable required_capabilities: %w: %w",
				err, ErrInvalidProposal)
		}
		return caps, nil
	}
	return nil, nil
}

// validateSingleProposal validates an individual proposal. lc describes the list the proposal belongs
// to; when it is nil, the proposal is checked against the group as it is.
func (pf *ProposalFilter) validateSingleProposal(
	fp FilteredProposal,
	capabilities *keypackages.Capabilities,
	lc *proposalListContext,
) error {
	proposal := fp.Proposal
	if err := ValidateProposal(proposal, capabilities); err != nil {
		return err
	}

	if fp.IsExternal {
		if err := validateExternalSenderProposalType(proposal.Type); err != nil {
			return err
		}
	}

	if lc == nil {
		lc = &proposalListContext{requiredCaps: pf.extractRequiredCapabilities()}
	}
	requiredCaps := lc.requiredCaps

	switch proposal.Type {
	case ProposalTypeAdd:
		if proposal.Add != nil && proposal.Add.KeyPackage != nil && proposal.Add.KeyPackage.LeafNode != nil {
			ln := proposal.Add.KeyPackage.LeafNode
			if err := validateCapabilitiesCompatible(
				pf.cipherSuite,
				toTreeSyncCapabilities(ln.Capabilities),
				requiredCaps,
			); err != nil {
				return err
			}
			// RFC §7.3: the new member's credential type must be supported by all existing members.
			if ln.Credential != nil {
				if err := pf.validateCredentialTypeSupported(ln.Credential.CredentialType); err != nil {
					return err
				}
			}
			// RFC §7.3: and the new member must support the credential types of the members.
			if err := validateCredentialsInUseSupported(pf.tree, toTreeSyncCapabilities(ln.Capabilities), lc.replaced); err != nil {
				return err
			}
			// RFC 9420 §12.2, §10.1: the KeyPackage goes through the validator shared with every
			// other path that accepts an Add (signature, X.509 binding, capabilities, lifetime).
			if err := ValidateAddKeyPackage(proposal.Add.KeyPackage, pf.cipherSuite); err != nil {
				return err
			}
		}

	case ProposalTypeUpdate:
		// RFC 9420 §12.2: the list is invalid if it contains an Update proposal generated by the
		// committer. That holds whether the Update is sent by value or by reference, so the
		// committer's own Update is refused here in either form. An Update sent by value
		// by another member is refused by CommitWithContext and ProcessReceivedCommit.
		if !fp.IsExternal && fp.Sender == pf.committer {
			return fmt.Errorf("update proposal generated by the committer (leaf %d): %w", fp.Sender, ErrInvalidProposal)
		}
		leaf := pf.tree.GetLeaf(treesync.LeafIndex(fp.Sender))
		if leaf == nil || leaf.State != treesync.NodeStatePresent {
			return fmt.Errorf("update proposal from non-present leaf %d: %w", fp.Sender, ErrInvalidProposal)
		}
		if proposal.Update != nil && proposal.Update.LeafNode != nil {
			ln := proposal.Update.LeafNode
			// RFC §7.3: leaf_node_source MUST be update (2) in an Update proposal
			if ln.LeafNodeSource != 2 {
				return fmt.Errorf("update proposal leaf_node_source is %d, want 2 (update): %w",
					ln.LeafNodeSource, ErrInvalidProposal)
			}
			if err := validateCapabilitiesCompatible(
				pf.cipherSuite,
				toTreeSyncCapabilities(ln.Capabilities),
				requiredCaps,
			); err != nil {
				return err
			}
			// RFC §7.3: the updated credential type must be supported by all existing members.
			if ln.Credential != nil {
				if err := pf.validateCredentialTypeSupported(ln.Credential.CredentialType); err != nil {
					return err
				}
			}
			// RFC §7.3: and the updated leaf must support the credential types of the other members.
			// lc.replaced holds the sender's own leaf.
			skip := lc.replaced
			if skip == nil {
				skip = map[treesync.LeafIndex]bool{treesync.LeafIndex(fp.Sender): true}
			}
			if err := validateCredentialsInUseSupported(pf.tree, toTreeSyncCapabilities(ln.Capabilities), skip); err != nil {
				return err
			}
			// RFC 9420 §12.2, §7.3: Verify LeafNode signature with context
			lnTS := keyPackageLeafToTreeSync(ln)
			if err := lnTS.VerifyWithContext(
				pf.cipherSuite,
				pf.groupContext.GroupID.AsSlice(),
				uint32(fp.Sender),
			); err != nil {
				return fmt.Errorf("update leaf node signature invalid: %w", err)
			}
			// RFC 9420 §7.3: a new encryption_key, and keys not used by another member.
			if err := validateUpdateLeafKeys(pf.tree, fp.Sender, ln); err != nil {
				return err
			}
		}

	case ProposalTypeRemove:
		if proposal.Remove != nil {
			// RFC 9420 §12.2: the list is invalid if it contains a Remove proposal that removes the
			// committer, whoever sent it. A member leaves with a Remove proposal that another member
			// commits. External commits do not reach this case: validateExternalCommitProposals
			// checks their Remove, which names an older leaf of the joiner.
			if proposal.Remove.Removed == pf.committer {
				return fmt.Errorf("remove proposal removes the committer (leaf %d): %w",
					proposal.Remove.Removed, ErrInvalidProposal)
			}
			if _, exists := pf.members[proposal.Remove.Removed]; !exists {
				return fmt.Errorf("removing non-existent member at index %d: %w",
					proposal.Remove.Removed, ErrInvalidProposal)
			}
			// RFC §12.1.3: Remove is invalid if the removed field is a blank leaf
			leaf := pf.tree.GetLeaf(treesync.LeafIndex(proposal.Remove.Removed))
			if leaf == nil || leaf.State != treesync.NodeStatePresent {
				return fmt.Errorf("remove proposal targets blank or missing leaf %d: %w",
					proposal.Remove.Removed, ErrInvalidProposal)
			}
		}

	case ProposalTypePreSharedKey:
		// RFC §12.1.4: psk_nonce MUST be of length KDF.Nh
		if proposal.PreSharedKey != nil {
			nh := pf.cipherSuite.HashLength()
			if len(proposal.PreSharedKey.PskID.Nonce) != nh {
				return fmt.Errorf("PSK nonce length %d, want %d (KDF.Nh): %w",
					len(proposal.PreSharedKey.PskID.Nonce), nh, ErrInvalidProposal)
			}
		}

	case ProposalTypeReInit:
		// RFC §12.1.5: ReInit version MUST NOT be less than the current group version
		if proposal.ReInit != nil && pf.groupContext != nil {
			if proposal.ReInit.Version < pf.groupContext.Version {
				return fmt.Errorf("reinit version %d is less than current group version %d: %w",
					proposal.ReInit.Version, pf.groupContext.Version, ErrInvalidProposal)
			}
			// The new group must use a version this library implements, which is mls10 only.
			if proposal.ReInit.Version != keypackages.MLS10 {
				return fmt.Errorf("reinit version %d: %w: %w", proposal.ReInit.Version, ErrUnsupportedProtocolVersion, ErrInvalidProposal)
			}
		}
		// The extensions of the ReInit become those of the new group (RFC 9420 §11.2), so they are checked
		// against the new group's cipher suite before the old group stops at this commit.
		if proposal.ReInit != nil {
			if err := validateGroupContextExtensionPayloads(proposal.ReInit.Extensions, proposal.ReInit.CipherSuite); err != nil {
				return fmt.Errorf("ReInit: %w: %w", err, ErrInvalidProposal)
			}
		}

	case ProposalTypeExternalInit:
		// RFC §12.1.6: ExternalInit MUST be sent by an external sender (not a tree member)
		if !fp.IsExternal {
			return fmt.Errorf("external init from internal sender: %w", ErrInvalidProposal)
		}

	case ProposalTypeGroupContextExtensions:
		// RFC §12.1.7: verify all existing members support the new required_capabilities
		if proposal.GroupContextExtensions != nil {
			// The payloads of the known extensions must parse.
			if err := validateGroupContextExtensionPayloads(proposal.GroupContextExtensions.Extensions, pf.cipherSuite); err != nil {
				return fmt.Errorf("GroupContextExtensions: %w: %w", err, ErrInvalidProposal)
			}
			if err := pf.validateGCEMemberCompatibility(proposal.GroupContextExtensions.Extensions, lc.replaced); err != nil {
				return err
			}
		}
	}

	return nil
}

// validateProposalCombinations validates combinations of proposals.
func (pf *ProposalFilter) validateProposalCombinations(proposals []FilteredProposal) error {
	// RFC 9420 §12.2: a ReInit cannot share a commit with any other proposal.
	if len(proposals) > 1 {
		for _, fp := range proposals {
			if fp.Proposal.Type == ProposalTypeReInit {
				return fmt.Errorf("reinit incompatible with other proposals: %w", ErrInvalidProposal)
			}
		}
	}

	// RFC 9420 §12.1.4, §11.2, §11.3: a resumption PSK with usage reinit or branch is valid only while that
	// reinitialization or branching is processed, which is the first Commit of the group NewGroupFromReInit
	// or Branch created (pf.initialPSKUsage), and at most once. Any other usage than application, reinit or
	// branch is not defined (§8.4).
	operationPSKs := 0
	for _, fp := range proposals {
		if fp.Proposal.Type != ProposalTypePreSharedKey || fp.Proposal.PreSharedKey == nil {
			continue
		}
		pid := fp.Proposal.PreSharedKey.PskID
		if schedule.PskType(pid.PskType) != schedule.PskTypeResumption {
			continue
		}
		switch usage := schedule.ResumptionPSKUsage(pid.Usage); usage {
		case schedule.ResumptionUsageApplication:
		case schedule.ResumptionUsageReinit, schedule.ResumptionUsageBranch:
			if usage != pf.initialPSKUsage {
				return fmt.Errorf("resumption PSK with usage %d outside its reinitialization or branching: %w", usage, ErrInvalidProposal)
			}
			operationPSKs++
			if operationPSKs > 1 {
				return fmt.Errorf("more than one reinit or branch resumption PSK: %w", ErrInvalidProposal)
			}
		default:
			return fmt.Errorf("resumption PSK with undefined usage %d: %w", usage, ErrInvalidProposal)
		}
	}

	// RFC 9420 §11.2 and §11.3: the first Commit carries the operation's resumption PSK.
	if pf.initialPSKUsage != 0 && operationPSKs == 0 {
		return fmt.Errorf("first Commit of a reinit or branch group must carry its resumption PSK (usage %d): %w",
			pf.initialPSKUsage, ErrInvalidProposal)
	}
	return nil
}

// validateStandalonePSKProposal checks a PreSharedKey proposal received on its own (by reference). It cannot
// be part of a reinitialization or branching, so a resumption PSK in it must have usage application, and its
// psk_nonce must have length KDF.Nh (RFC 9420 §12.1.4).
func validateStandalonePSKProposal(p *PreSharedKeyProposal, cs ciphersuite.CipherSuite) error {
	if p == nil {
		return fmt.Errorf("pre-shared key proposal is empty: %w", ErrInvalidProposal)
	}
	if nh := cs.HashLength(); len(p.PskID.Nonce) != nh {
		return fmt.Errorf("PSK nonce length %d, want %d (KDF.Nh): %w", len(p.PskID.Nonce), nh, ErrInvalidProposal)
	}
	if schedule.PskType(p.PskID.PskType) == schedule.PskTypeResumption &&
		schedule.ResumptionPSKUsage(p.PskID.Usage) != schedule.ResumptionUsageApplication {
		return fmt.Errorf("resumption PSK with usage %d sent as a proposal on its own: %w", p.PskID.Usage, ErrInvalidProposal)
	}
	return nil
}

// validateUpdateLeafKeys enforces the key rules of RFC 9420 §7.3 for the LeafNode of an Update
// proposal from sender: its encryption_key differs from the one of the leaf it replaces, and its
// encryption_key and signature_key are not those of another member of the tree. Without these checks
// a member could skip the rotation of its leaf key, or copy the key of another member and leave a
// tree that joiners reject.
func validateUpdateLeafKeys(tree *treesync.RatchetTree, sender LeafNodeIndex, ln *keypackages.LeafNode) error {
	if current := tree.GetLeaf(treesync.LeafIndex(sender)); current != nil && current.LeafData != nil &&
		bytes.Equal(ln.EncryptionKey, current.LeafData.EncryptionKey) {
		return fmt.Errorf("update proposal of leaf %d keeps its encryption_key: %w", sender, ErrInvalidProposal)
	}
	sigKey := updateLeafSignatureKey(ln)
	for i := treesync.LeafIndex(0); i < treesync.LeafIndex(tree.NumLeaves); i++ {
		if i == treesync.LeafIndex(sender) {
			continue
		}
		leaf := tree.GetLeaf(i)
		if leaf == nil || leaf.State != treesync.NodeStatePresent || leaf.LeafData == nil {
			continue
		}
		if bytes.Equal(leaf.LeafData.EncryptionKey, ln.EncryptionKey) {
			return fmt.Errorf("update proposal of leaf %d uses the encryption_key of leaf %d: %w", sender, i, ErrInvalidProposal)
		}
		if len(sigKey) > 0 && bytes.Equal(leaf.LeafData.SigKeyBytes(), sigKey) {
			return fmt.Errorf("update proposal of leaf %d uses the signature_key of leaf %d: %w", sender, i, ErrInvalidProposal)
		}
	}

	return nil
}

// updateLeafSignatureKey returns the encoded signature_key of a LeafNode.
func updateLeafSignatureKey(ln *keypackages.LeafNode) []byte {
	if len(ln.SignatureKeyBytes) == 0 && ln.SignatureKey != nil {
		return treesync.MarshalSignatureKey(ln.SignatureKey)
	}
	return ln.SignatureKeyBytes
}

// checkDuplicates checks for duplicate proposals.
func (pf *ProposalFilter) checkDuplicates(proposals []FilteredProposal) error {
	// Track updates by sender
	updatesBySender := make(map[LeafNodeIndex]bool)
	// Track removes by index
	removesByIndex := make(map[LeafNodeIndex]bool)
	// Track adds by key package hash
	addsByKeyPackage := make(map[string]bool)
	// Track PSK IDs (RFC §12.2: must not repeat)
	pskIDs := make(map[string]bool)
	gceCount := 0

	for _, fp := range proposals {
		switch fp.Proposal.Type {
		case ProposalTypeUpdate:
			if updatesBySender[fp.Sender] {
				return fmt.Errorf("duplicate update from sender %d: %w",
					fp.Sender, ErrInvalidProposal)
			}
			// RFC 9420 §12.2: an Update and a Remove may not apply to the same leaf.
			if removesByIndex[fp.Sender] {
				return fmt.Errorf("update and remove for the same leaf %d: %w", fp.Sender, ErrInvalidProposal)
			}
			updatesBySender[fp.Sender] = true

		case ProposalTypeRemove:
			if fp.Proposal.Remove != nil {
				if removesByIndex[fp.Proposal.Remove.Removed] {
					return fmt.Errorf("duplicate remove for index %d: %w",
						fp.Proposal.Remove.Removed, ErrInvalidProposal)
				}
				if updatesBySender[fp.Proposal.Remove.Removed] {
					return fmt.Errorf("update and remove for the same leaf %d: %w",
						fp.Proposal.Remove.Removed, ErrInvalidProposal)
				}
				removesByIndex[fp.Proposal.Remove.Removed] = true
			}

		case ProposalTypeGroupContextExtensions:
			// RFC 9420 §12.2: a list with more than one GroupContextExtensions proposal is invalid.
			gceCount++
			if gceCount > 1 {
				return fmt.Errorf("multiple GroupContextExtensions proposals: %w", ErrInvalidProposal)
			}

		case ProposalTypeAdd:
			if fp.Proposal.Add != nil && fp.Proposal.Add.KeyPackage != nil {
				kpHash := hashKeyPackage(fp.Proposal.Add.KeyPackage)
				if addsByKeyPackage[kpHash] {
					return fmt.Errorf("duplicate add for key package: %w", ErrInvalidProposal)
				}
				addsByKeyPackage[kpHash] = true
			}

		case ProposalTypePreSharedKey:
			// RFC 9420 §12.2 compares the full PreSharedKeyID, including usage and nonce.
			if fp.Proposal.PreSharedKey != nil {
				key := string(ProposalMarshal(fp.Proposal))
				if pskIDs[key] {
					return fmt.Errorf("duplicate PSK ID in proposals: %w", ErrInvalidProposal)
				}
				pskIDs[key] = true
			}
		}
	}

	// RFC §12.2 ValSem101–103: unique keys in Add proposals
	return pf.checkAddKeyUniqueness(proposals)
}

// checkAddKeyUniqueness verifies that keys in Add and Update proposals are unique.
//
// RFC 9420 §12.2 validation semantics:
//
//   - ValSem101: Unique signature keys in Adds and vs existing tree
//   - ValSem102: Unique init keys among Adds
//   - ValSem103: Unique encryption keys in Adds and vs existing tree
//
// RFC 9420 §7.3 also makes the keys of an Update LeafNode unique among the members, so the keys of
// the Updates in the list may not repeat each other or the keys of an Add. Their keys are
// compared with the tree by validateUpdateLeafKeys.
//
// The Adds are compared with the members after the Commit (RFC 9420 §12.2): a leaf that a Remove in
// the list removes no longer holds its keys, so a client may be removed and added again with a new
// KeyPackage under the same signature key. A leaf that an Update in the list replaces holds
// the keys of that Update, which are collected from the Update itself.
func (pf *ProposalFilter) checkAddKeyUniqueness(proposals []FilteredProposal) error {
	replaced := replacedLeaves(proposals)

	// Collect existing keys from tree
	existingEncKeys := make(map[string]bool)
	existingSigKeys := make(map[string]bool)

	for i := range pf.tree.Nodes {
		node := &pf.tree.Nodes[i]
		if node.State != treesync.NodeStatePresent || node.LeafData == nil {
			continue
		}
		if replaced[treesync.LeafIndex(i/2)] {
			continue
		}
		if len(node.LeafData.EncryptionKey) > 0 {
			existingEncKeys[string(node.LeafData.EncryptionKey)] = true
		}
		// SigKeyBytes covers both forms of the key: an ECDSA leaf written by a commit may hold only the
		// parsed SignatureKey and no SignatureKeyRaw.
		if k := node.LeafData.SigKeyBytes(); len(k) > 0 {
			existingSigKeys[string(k)] = true
		}
	}

	addEncKeys := make(map[string]bool)
	addInitKeys := make(map[string]bool)
	addSigKeys := make(map[string]bool)

	for _, fp := range proposals {
		if fp.Proposal.Type != ProposalTypeUpdate || fp.Proposal.Update == nil || fp.Proposal.Update.LeafNode == nil {
			continue
		}
		ln := fp.Proposal.Update.LeafNode
		if k := string(ln.EncryptionKey); k != "" {
			if addEncKeys[k] {
				return fmt.Errorf("duplicate encryption key in Update proposals: %w", ErrInvalidProposal)
			}
			addEncKeys[k] = true
		}
		// An Update usually keeps the signature_key of its leaf, which the tree already holds, so the
		// key is only compared with the keys of the other proposals.
		if k := string(updateLeafSignatureKey(ln)); k != "" {
			if addSigKeys[k] {
				return fmt.Errorf("duplicate signature key in Update proposals: %w", ErrInvalidProposal)
			}
			addSigKeys[k] = true
		}
	}

	for _, fp := range proposals {
		if fp.Proposal.Type != ProposalTypeAdd || fp.Proposal.Add == nil {
			continue
		}
		kp := fp.Proposal.Add.KeyPackage
		if kp == nil {
			continue
		}

		// ValSem102: Unique init key among Adds
		if len(kp.InitKey) > 0 {
			k := string(kp.InitKey)
			if addInitKeys[k] {
				return fmt.Errorf("duplicate init key in Add proposals: %w", ErrInvalidProposal)
			}
			addInitKeys[k] = true
		}

		ln := kp.LeafNode
		if ln == nil {
			continue
		}

		// ValSem103: Unique encryption key in Adds and vs tree
		if len(ln.EncryptionKey) > 0 {
			k := string(ln.EncryptionKey)
			if addEncKeys[k] {
				return fmt.Errorf("duplicate encryption key in Add proposals: %w", ErrInvalidProposal)
			}
			if existingEncKeys[k] {
				return fmt.Errorf("encryption key in Add proposal already in use by tree member: %w", ErrInvalidProposal)
			}
			addEncKeys[k] = true
		}

		// ValSem101: Unique signature key in Adds and vs tree
		sigBytes := ln.SignatureKeyBytes
		if len(sigBytes) == 0 && ln.SignatureKey != nil {
			sigBytes = treesync.MarshalSignatureKey(ln.SignatureKey)
		}
		if len(sigBytes) > 0 {
			k := string(sigBytes)
			if addSigKeys[k] {
				return fmt.Errorf("duplicate signature key in Add proposals: %w", ErrInvalidProposal)
			}
			if existingSigKeys[k] {
				return fmt.Errorf("signature key in Add proposal already in use by tree member: %w", ErrInvalidProposal)
			}
			addSigKeys[k] = true
		}
	}

	return nil
}

// validateExternalCommitProposals validates the proposal list of an external Commit (RFC 9420
// §12.2 and §12.4.3.2). For an external Commit the list is valid only if it contains:
//
//   - exactly one ExternalInit;
//   - at most one Remove, which removes a prior version of the joiner: the removed leaf must be
//     present, and its credential must identify the same participant as the joiner's LeafNode;
//   - zero or more PreSharedKey proposals.
//
// No other proposal type is allowed. The general checks of §12.2 (PSK nonce length, duplicate
// PSK IDs, resumption PSK usage) still apply. Proposals by reference are rejected by the caller
// before they are resolved.
func (pf *ProposalFilter) validateExternalCommitProposals(
	proposals []*Proposal,
	joiner *treesync.LeafNodeData,
) error {
	filtered := make([]FilteredProposal, 0, len(proposals))
	extInitCount, removeCount := 0, 0
	for _, p := range proposals {
		if err := ValidateProposal(p, nil); err != nil {
			return err
		}
		switch p.Type {
		case ProposalTypeExternalInit:
			extInitCount++
		case ProposalTypeRemove:
			removeCount++
			// The joiner is not a tree member yet, so its identity is the credential of the
			// UpdatePath LeafNode.
			leaf := pf.tree.GetLeaf(treesync.LeafIndex(p.Remove.Removed))
			if leaf == nil || leaf.State != treesync.NodeStatePresent || leaf.LeafData == nil {
				return fmt.Errorf("external commit removes blank or missing leaf %d: %w",
					p.Remove.Removed, ErrInvalidProposal)
			}
			if err := pf.validateExternalResync(p.Remove.Removed, leaf.LeafData.Credential, joiner.Credential); err != nil {
				return err
			}
		case ProposalTypePreSharedKey:
			if err := pf.validateSingleProposal(FilteredProposal{Proposal: p, Sender: pf.committer}, nil, nil); err != nil {
				return err
			}
		default:
			return fmt.Errorf("external commit cannot contain proposal type %d: %w", p.Type, ErrInvalidProposal)
		}
		filtered = append(filtered, FilteredProposal{Proposal: p, Sender: pf.committer})
	}
	if extInitCount != 1 {
		return fmt.Errorf("external commit must contain exactly one ExternalInit proposal, got %d: %w",
			extInitCount, ErrInvalidProposal)
	}
	if removeCount > 1 {
		return fmt.Errorf("external commit must contain at most one Remove proposal, got %d: %w",
			removeCount, ErrInvalidProposal)
	}
	if err := pf.validateProposalCombinations(filtered); err != nil {
		return err
	}
	return pf.checkDuplicates(filtered)
}

// validateExternalResync checks the participant identity before consulting the application policy.
func (pf *ProposalFilter) validateExternalResync(removed LeafNodeIndex, existing, joiner *credentials.Credential) error {
	if !sameCredentialIdentity(existing, joiner) {
		return fmt.Errorf("external commit removes leaf %d of another participant: %w", removed, ErrInvalidProposal)
	}
	if pf.resyncPolicy != nil {
		if err := pf.resyncPolicy(existing, joiner); err != nil {
			return fmt.Errorf("external commit removing leaf %d refused by the resync policy: %w: %w",
				removed, ErrInvalidProposal, err)
		}
	}
	return nil
}

// sameCredentialIdentity reports whether two leaf credentials identify the same participant.
// A BasicCredential is identified by its identity bytes. An X509Credential is identified by the
// issuer and subject of its end-entity certificate, so a renewed certificate from the same issuer
// for the same subject is the same participant even though its key differs. RFC 9420 §12.2 asks
// that the identifiers be acceptable to the application, not that the whole chain be identical.
// A certificate that does not parse is compared as a whole chain. An empty identity never matches,
// and neither does any other credential type.
func sameCredentialIdentity(a, b *credentials.Credential) bool {
	if a == nil || b == nil || a.Type() != b.Type() {
		return false
	}
	switch a.Type() {
	case credentials.BasicCredential:
		return len(a.Identity) > 0 && bytes.Equal(a.Identity, b.Identity)
	case credentials.X509Credential:
		if len(a.Certificates) == 0 || len(b.Certificates) == 0 {
			return false
		}
		issuerA, subjectA, okA := x509Identity(a.Certificates[0])
		issuerB, subjectB, okB := x509Identity(b.Certificates[0])
		if !okA || !okB {
			return bytes.Equal(a.Marshal(), b.Marshal())
		}
		return bytes.Equal(issuerA, issuerB) && bytes.Equal(subjectA, subjectB)
	default:
		return false
	}
}

// x509Identity returns the issuer and subject of a DER certificate. ok is false when the certificate
// does not parse or has an empty subject, because an empty subject does not identify anyone. An empty
// subject is still encoded (as an empty SEQUENCE), so it is detected from the parsed names; a certificate
// that identifies its holder only in subjectAltName (RFC 5280 §4.1.2.6) has one.
func x509Identity(der []byte) (issuer, subject []byte, ok bool) {
	cert, err := x509.ParseCertificate(der)
	if err != nil || len(cert.Subject.Names) == 0 {
		return nil, nil, false
	}
	return cert.RawIssuer, cert.RawSubject, true
}

// sortProposals sorts proposals according to RFC 9420 §12.4.2 application order.
//
// Order: GroupContextExtensions → Update → Remove → Add → PreSharedKey → ReInit → ExternalInit
func (pf *ProposalFilter) sortProposals(proposals []FilteredProposal) []FilteredProposal {
	// Create copy to avoid modifying original
	sorted := make([]FilteredProposal, len(proposals))
	copy(sorted, proposals)

	// Define priority (lower number = apply first)
	priority := map[ProposalType]int{
		ProposalTypeGroupContextExtensions: 1,
		ProposalTypeUpdate:                 2,
		ProposalTypeRemove:                 3,
		ProposalTypeAdd:                    4,
		ProposalTypePreSharedKey:           5,
		ProposalTypeReInit:                 6,
		ProposalTypeExternalInit:           7,
	}

	sort.SliceStable(sorted, func(i, j int) bool {
		pi := priority[sorted[i].Proposal.Type]
		pj := priority[sorted[j].Proposal.Type]

		// For same type, committer's Update goes last
		if pi == pj && sorted[i].Proposal.Type == ProposalTypeUpdate {
			if sorted[i].Sender == pf.committer {
				return false
			}
			if sorted[j].Sender == pf.committer {
				return true
			}
		}

		return pi < pj
	})

	return sorted
}

// hashKeyPackage computes a simple hash of the key package.
func hashKeyPackage(kp *keypackages.KeyPackage) string {
	if kp == nil {
		return ""
	}
	h := sha256.Sum256(kp.Marshal())
	return string(h[:])
}

// FilterProposalsForCommit filters proposals from the ProposalStore for a commit.
//
// This is a helper that extracts proposals from the ProposalStore and prepares
// them for the commit operation.
//
// RFC 9420 §12.4: the committer SHOULD include the valid proposals it has received, as long as the
// resulting list is valid. A Remove of the committer that another member sent makes the list invalid
// (§12.2), so it is left out and the other stored proposals are committed. A Remove of the committer's
// own leaf is kept, so the filter refuses it.
func (g *Group) FilterProposalsForCommit(
	capabilities *keypackages.Capabilities,
) ([]FilteredProposal, error) {
	// RFC 9420 §12.2: an Update and a Remove of the same leaf, or two GroupContextExtensions
	// proposals, make the list invalid. The committer SHOULD prefer the Remove, so the Update of a
	// removed leaf is left out, and of several GroupContextExtensions proposals only the most recent
	// one is kept.
	removed := make(map[LeafNodeIndex]bool)
	lastGCE := -1
	for i, sp := range g.proposals.Proposals {
		if sp.Proposal == nil || isRemoveOfCommitterByOther(sp, g.ownLeafIndex) {
			continue
		}
		switch {
		case sp.Proposal.Type == ProposalTypeRemove && sp.Proposal.Remove != nil:
			removed[sp.Proposal.Remove.Removed] = true
		case sp.Proposal.Type == ProposalTypeGroupContextExtensions:
			lastGCE = i
		}
	}

	var firstReInit FilteredProposal
	seenPSKs := make(map[string]bool)
	filtered := make([]FilteredProposal, 0, len(g.proposals.Proposals))
	for i, sp := range g.proposals.Proposals {
		if isRemoveOfCommitterByOther(sp, g.ownLeafIndex) {
			continue
		}
		if sp.Proposal != nil && sp.Proposal.Type == ProposalTypeUpdate && removed[sp.Sender] {
			continue
		}
		if sp.Proposal != nil && sp.Proposal.Type == ProposalTypeGroupContextExtensions && i != lastGCE {
			continue
		}
		fp := FilteredProposal{
			Proposal:   sp.Proposal,
			Sender:     sp.Sender,
			IsExternal: isExternalSenderIndex(sp.Sender, g.ratchetTree.NumLeaves),
			Ref:        sp.Ref,
		}
		if sp.Proposal != nil {
			switch sp.Proposal.Type {
			case ProposalTypeReInit:
				if firstReInit.Proposal == nil {
					firstReInit = fp
				}
				continue
			case ProposalTypePreSharedKey:
				if sp.Proposal.PreSharedKey != nil {
					// Skip duplicate PSK proposals and PSKs unavailable to the committer.
					key := string(ProposalMarshal(sp.Proposal))
					if seenPSKs[key] {
						continue
					}
					if _, err := g.resolveProposalPSK(&sp.Proposal.PreSharedKey.PskID); err != nil {
						continue
					}
					seenPSKs[key] = true
				}
			}
		}
		filtered = append(filtered, fp)
	}

	// RFC 9420 §12.2 prefers the other eligible proposals over a ReInit.
	if len(filtered) == 0 && firstReInit.Proposal != nil {
		filtered = append(filtered, firstReInit)
	}

	pf := NewProposalFilter(
		g.groupContext,
		g.ownLeafIndex,
		g.members,
		g.cipherSuite,
		g.ratchetTree,
	)

	if g.epoch.AsUint64() == 0 {
		pf.initialPSKUsage = g.initialPSKUsage
	}

	return pf.FilterAndValidateProposals(filtered, capabilities)
}

// isRemoveOfCommitterByOther reports whether sp is a Remove of the committer's leaf that another member
// sent. The committer's own Remove is not included here, because the filter refuses it.
func isRemoveOfCommitterByOther(sp StoredProposal, committer LeafNodeIndex) bool {
	return sp.Proposal != nil &&
		sp.Proposal.Type == ProposalTypeRemove &&
		sp.Proposal.Remove != nil &&
		sp.Proposal.Remove.Removed == committer &&
		sp.Sender != committer
}

// validateCapabilitiesCompatible checks if leaf capabilities are compatible with the group.
//
// Validates:
//   - MLS 1.0 support
//   - Group cipher suite support
//   - All extensions/proposals/credentials listed in required_capabilities (RFC §11.1)
func validateCapabilitiesCompatible(
	groupCS ciphersuite.CipherSuite,
	leafCaps *treesync.LeafNodeCapabilities,
	required *extensions.RequiredCapabilitiesExtension,
) error {
	if leafCaps == nil {
		return fmt.Errorf("missing leaf capabilities: %w", ErrInvalidProposal)
	}

	supportsVersion := slices.Contains(leafCaps.ProtocolVersions, 0x0001)
	if !supportsVersion {
		return fmt.Errorf("leaf does not support MLS 1.0: %w", ErrInvalidProposal)
	}

	supportCS := false
	for _, cs := range leafCaps.CipherSuites {
		if ciphersuite.CipherSuite(cs) == groupCS {
			supportCS = true
			break
		}
	}
	if !supportCS {
		return fmt.Errorf("leaf does not support group cipher suite %d: %w", groupCS, ErrInvalidProposal)
	}

	if required == nil {
		return nil
	}

	// RFC §11.1: leaf MUST support all required extension types
	for _, reqExt := range required.Extensions {
		found := slices.Contains(leafCaps.Extensions, uint16(reqExt))
		if !found {
			return fmt.Errorf("leaf does not support required extension type %d: %w", reqExt, ErrInvalidProposal)
		}
	}

	// RFC §11.1: leaf MUST support all required proposal types
	for _, reqProp := range required.Proposals {
		found := slices.Contains(leafCaps.Proposals, reqProp)
		if !found {
			return fmt.Errorf("leaf does not support required proposal type %d: %w", reqProp, ErrInvalidProposal)
		}
	}

	// RFC §11.1: leaf MUST support all required credential types
	for _, reqCred := range required.Credentials {
		found := slices.Contains(leafCaps.Credentials, uint16(reqCred))
		if !found {
			return fmt.Errorf("leaf does not support required credential type %d: %w", reqCred, ErrInvalidProposal)
		}
	}

	return nil
}

// extractRequiredCapabilities looks for a required_capabilities extension (type 0x0003)
// in the GroupContext and parses it. Returns nil if not present or unparseable.
func (pf *ProposalFilter) extractRequiredCapabilities() *extensions.RequiredCapabilitiesExtension {
	for _, ext := range pf.groupContext.Extensions {
		if ext.Type == extensions.ExtensionTypeRequiredCapabilities {
			caps, err := extensions.UnmarshalRequiredCapabilities(ext.Data)
			if err != nil {
				return nil
			}
			return caps
		}
	}
	return nil
}

// validateCredentialTypeSupported verifies that the given credential type is supported
// by all existing (non-blank) members of the tree (RFC §7.3).
// A credential type is "supported" by a member if it appears in their Capabilities.Credentials.
func (pf *ProposalFilter) validateCredentialTypeSupported(credType credentials.CredentialType) error {
	return validateCredentialTypeSupportedInTree(pf.tree, credType, nil)
}

// validateCredentialTypeSupportedInTree is validateCredentialTypeSupported over an explicit tree. When
// skip is set, that leaf is not compared: its LeafNode is being replaced, as the sender's leaf is by the
// UpdatePath of a member commit.
func validateCredentialTypeSupportedInTree(tree *treesync.RatchetTree, credType credentials.CredentialType, skip *treesync.LeafIndex) error {
	for i, node := range tree.Nodes {
		if node.State != treesync.NodeStatePresent || !treesync.IsLeaf(treesync.NodeIndex(i)) {
			continue
		}
		if skip != nil && treesync.LeafIndex(i/2) == *skip {
			continue
		}
		if node.LeafData == nil || node.LeafData.Capabilities == nil {
			continue
		}
		found := false
		for _, c := range node.LeafData.Capabilities.Credentials {
			if credentials.CredentialType(c) == credType {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("credential type %d not supported by member at leaf %d: %w",
				credType, treesync.LeafIndex(i/2), ErrInvalidProposal)
		}
	}
	return nil
}

// validateCredentialsInUseSupported checks that caps lists the credential type of every member of tree
// other than the leaves in skip (RFC 9420 §7.3): a new or updated LeafNode must support the credential
// types in use by the other members.
func validateCredentialsInUseSupported(tree *treesync.RatchetTree, caps *treesync.LeafNodeCapabilities, skip map[treesync.LeafIndex]bool) error {
	if caps == nil {
		return fmt.Errorf("missing leaf capabilities: %w", ErrInvalidProposal)
	}
	for i, node := range tree.Nodes {
		if node.State != treesync.NodeStatePresent || node.LeafData == nil || node.LeafData.Credential == nil ||
			skip[treesync.LeafIndex(i/2)] {
			continue
		}
		ct := uint16(node.LeafData.Credential.CredentialType)
		found := slices.Contains(caps.Credentials, ct)
		if !found {
			return fmt.Errorf("leaf does not support credential type %d of member at leaf %d: %w",
				ct, treesync.LeafIndex(i/2), ErrInvalidProposal)
		}
	}
	return nil
}

// validateGCEMemberCompatibility checks that all current tree members support any
// required_capabilities present in the proposed new GroupContext extensions (RFC §12.1.7).
//
// The leaves in replaced are skipped: a leaf that the list removes is no longer a member, and a leaf
// that an Update of the list replaces is checked through that Update against the new extensions.
// Members added by the list are checked through their Add.
func (pf *ProposalFilter) validateGCEMemberCompatibility(newExts []Extension, replaced map[treesync.LeafIndex]bool) error {
	var reqCaps *extensions.RequiredCapabilitiesExtension
	for _, ext := range newExts {
		if ext.Type == extensions.ExtensionTypeRequiredCapabilities {
			var err error
			reqCaps, err = extensions.UnmarshalRequiredCapabilities(ext.Data)
			if err != nil {
				// RFC §12.1.7: a GCE proposal with unparseable required_capabilities is invalid.
				return fmt.Errorf("GroupContextExtensions has unparseable required_capabilities: %w: %w",
					err, ErrInvalidProposal)
			}
			break
		}
	}
	if reqCaps == nil {
		return nil
	}
	for i, node := range pf.tree.Nodes {
		if node.State != treesync.NodeStatePresent || node.LeafData == nil {
			continue
		}
		if replaced[treesync.LeafIndex(i/2)] {
			continue
		}
		if err := validateCapabilitiesCompatible(pf.cipherSuite, node.LeafData.Capabilities, reqCaps); err != nil {
			return fmt.Errorf("tree node %d incompatible with new required_capabilities: %w", i, err)
		}
	}
	return nil
}

// toTreeSyncCapabilities converts keypackage capabilities to treesync capabilities.
func toTreeSyncCapabilities(caps *keypackages.Capabilities) *treesync.LeafNodeCapabilities {
	if caps == nil {
		return nil
	}

	versions := make([]uint16, len(caps.ProtocolVersions))
	for i, v := range caps.ProtocolVersions {
		versions[i] = uint16(v)
	}

	cipherSuites := make([]uint16, len(caps.CipherSuites))
	for i, cs := range caps.CipherSuites {
		cipherSuites[i] = uint16(cs)
	}

	return &treesync.LeafNodeCapabilities{
		ProtocolVersions: versions,
		CipherSuites:     cipherSuites,
		Extensions:       append([]uint16(nil), caps.Extensions...),
		Proposals:        append([]uint16(nil), caps.Proposals...),
		Credentials:      append([]uint16(nil), caps.Credentials...),
	}
}

func isAllowedExternalProposalTypes(pt ProposalType) bool {
	switch pt {
	case ProposalTypeAdd,
		ProposalTypeRemove,
		ProposalTypePreSharedKey,
		ProposalTypeReInit,
		ProposalTypeGroupContextExtensions:
		return true
	default:
		return false
	}
}

// validateExternalSenderProposalType rejects a proposal type that an external sender may not send
// (RFC 9420 §12.1.8). The error wraps ErrInvalidProposal.
func validateExternalSenderProposalType(pt ProposalType) error {
	if !isAllowedExternalProposalTypes(pt) {
		return fmt.Errorf("external sender cannot send proposal type %d: %w", pt, ErrInvalidProposal)
	}
	return nil
}

// isExternalSenderIndex reports whether sender is the index of an external sender. ProcessPublicMessage
// stores external sender k as NumLeaves+k, so every index from NumLeaves up lies outside the tree.
func isExternalSenderIndex(sender LeafNodeIndex, numLeaves uint32) bool {
	return sender >= LeafNodeIndex(numLeaves)
}
