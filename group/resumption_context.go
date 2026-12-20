package group

import (
	"bytes"
	"fmt"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/treesync"
)

// ResumptionContext describes the old group that a Welcome with a reinit or branch PSK refers to, so the
// joiner can run the checks of RFC 9420 §11.2, §11.3 and §12.4.3.1.
type ResumptionContext struct {
	// Epoch is the epoch of the old group that this context describes. The PSK has to name it: for reinit, the
	// epoch after the Commit that covered the ReInit (§11.2); for branch, the epoch the members are taken from.
	Epoch uint64
	// Version and CipherSuite are those of the old group. A branch keeps them (§11.3).
	Version     keypackages.ProtocolVersion
	CipherSuite ciphersuite.CipherSuite
	// Members holds the credentials of the old group's members.
	Members []*credentials.Credential
	// ReInit is the ReInit proposal of the last Commit to the old group. A reinit Welcome is checked against
	// it (§12.4.3.1), so it is required for usage reinit.
	ReInit *ReInitProposal
}

// ResumptionContextResolver returns the context of the old group that a reinit or branch PSK names, by its
// group_id and epoch. It returns an error when the joiner does not know that group.
type ResumptionContextResolver func(groupID []byte, epoch uint64, usage schedule.ResumptionPSKUsage) (*ResumptionContext, error)

// IdentityEquivalence reports whether two credentials name the same member. RFC 9420 §11.2 and §11.3 leave
// that to the application. The default compares the credential identity: the identity of a basic credential,
// or the issuer and subject of the leaf certificate of an X.509 credential.
type IdentityEquivalence func(a, b *credentials.Credential) bool

// JoinOption configures JoinFromWelcomeWithOptions and ExternalCommitWithOptions.
type JoinOption func(*joinConfig)

type joinConfig struct {
	resolver            ResumptionContextResolver
	equivalent          IdentityEquivalence
	ratchetTree         []byte
	extensionHandlers   []ExtensionHandler
	credentialValidator CredentialValidator
}

// WithExternalRatchetTree gives the joiner the group's ratchet tree when the GroupInfo carries no ratchet_tree
// extension, for a tree delivered out of band (RFC 9420 §12.4.3.3). It is serialized as in that extension and
// validated the same way: tree hash, leaves, parent hashes and the GroupInfo signature (§12.4.3.1).
func WithExternalRatchetTree(tree []byte) JoinOption {
	return func(c *joinConfig) { c.ratchetTree = append([]byte(nil), tree...) }
}

// WithJoinExtensionHandlers registers application extension handlers on the joined group. A GroupContext
// extension of a type with a handler counts as supported by the joiner (RFC 9420 §13.4), and the handlers validate
// the GroupContext before the join succeeds. It applies to a Welcome and to an external commit. See
// Group.SetExtensionHandlers.
func WithJoinExtensionHandlers(handlers ...ExtensionHandler) JoinOption {
	return func(c *joinConfig) { c.extensionHandlers = append(c.extensionHandlers, handlers...) }
}

// WithJoinCredentialValidator sets the credential validator of the joined group, the join counterpart of
// WithCredentialValidator. Before the join succeeds it checks the credential of every member in the tree
// and of every external sender in the GroupInfo, as RFC 9420 §5.3.1 requires of a joiner. The joined
// group keeps it and consults it afterwards as a group created with WithCredentialValidator does. It
// applies to a Welcome and to an external commit.
func WithJoinCredentialValidator(v CredentialValidator) JoinOption {
	return func(c *joinConfig) { c.credentialValidator = v }
}

// validator returns the validator given with WithJoinCredentialValidator, or nil.
func (c *joinConfig) validator() CredentialValidator {
	if c == nil {
		return nil
	}
	return c.credentialValidator
}

// hasExtensionHandler reports whether a handler for extension type t was given with WithJoinExtensionHandlers.
func (c *joinConfig) hasExtensionHandler(t mlsext.ExtensionType) bool {
	if c == nil {
		return false
	}
	for _, h := range c.extensionHandlers {
		if h != nil && h.Type() == t {
			return true
		}
	}
	return false
}

// WithResumptionContext lets the joiner accept a Welcome with a reinit or branch PSK. Without it such a
// Welcome is refused: those PSKs MUST NOT be used outside their operation (RFC 9420 §11.2, §11.3), and the
// checks of §12.4.3.1 need the old group.
func WithResumptionContext(resolver ResumptionContextResolver) JoinOption {
	return func(c *joinConfig) { c.resolver = resolver }
}

// WithIdentityEquivalence sets how members of the old and new group are matched (RFC 9420 §11.2, §11.3).
func WithIdentityEquivalence(equivalent IdentityEquivalence) JoinOption {
	return func(c *joinConfig) { c.equivalent = equivalent }
}

// NewResumptionContext describes g, a group the caller is a member of, for a reinit or branch Welcome that
// refers to it. ReInit is taken from g's last Commit when that Commit carried one.
func NewResumptionContext(g *Group) *ResumptionContext {
	if g == nil || g.groupContext == nil {
		return nil
	}
	rc := &ResumptionContext{
		Epoch:       g.epoch.AsUint64(),
		Version:     g.groupContext.Version,
		CipherSuite: g.cipherSuite,
	}
	for _, m := range g.GetMembers() {
		if m.Credential != nil {
			rc.Members = append(rc.Members, m.Credential)
		}
	}
	for _, p := range g.LastCommittedProposals() {
		if p != nil && p.Type == ProposalTypeReInit && p.ReInit != nil {
			rc.ReInit = p.ReInit
			break
		}
	}
	return rc
}

// checkResumptionWelcome runs the checks of RFC 9420 §12.4.3.1 for a Welcome whose GroupSecrets name psk, a
// resumption PSK with usage reinit or branch. The epoch check (epoch 1) runs before it.
func checkResumptionWelcome(cfg *joinConfig, psk *PskID, gc *GroupContext, tree *treesync.RatchetTree) error {
	usage := schedule.ResumptionPSKUsage(psk.Usage)
	if cfg == nil || cfg.resolver == nil {
		return fmt.Errorf("welcome with a resumption PSK of usage %d needs the old group's context (WithResumptionContext; RFC 9420 §11.2, §11.3): %w",
			usage, ErrWelcomeInvalidPSK)
	}
	rc, err := cfg.resolver(append([]byte(nil), psk.PskGroupID...), psk.PskEpoch, usage)
	if err != nil {
		return fmt.Errorf("resolving the old group of a resumption PSK (group=%x epoch=%d): %w: %w", psk.PskGroupID, psk.PskEpoch, ErrWelcomeInvalidPSK, err)
	}
	if rc == nil {
		return fmt.Errorf("no context for the old group of a resumption PSK (group=%x epoch=%d): %w", psk.PskGroupID, psk.PskEpoch, ErrWelcomeInvalidPSK)
	}
	// The PSK names the old group at one epoch, and the checks below hold for that epoch only: for reinit, the
	// one after the Commit that covered the ReInit (§11.2; an older epoch would let a removed member back in),
	// and for branch, the one whose members the subgroup is drawn from (§11.3).
	if rc.Epoch != psk.PskEpoch {
		return fmt.Errorf("resumption PSK names epoch %d of the old group, but its context describes epoch %d: %w", psk.PskEpoch, rc.Epoch, ErrWelcomeInvalidPSK)
	}
	equivalent := cfg.equivalent
	if equivalent == nil {
		equivalent = sameCredentialIdentity
	}
	newMembers := treeCredentials(tree)

	switch usage {
	case schedule.ResumptionUsageReinit:
		// The new group matches the ReInit of the last Commit to the old group, and keeps all its members.
		ri := rc.ReInit
		if ri == nil {
			return fmt.Errorf("reinit welcome: the last Commit to the old group carries no ReInit proposal (RFC 9420 §12.4.3.1): %w", ErrWelcomeInvalidPSK)
		}
		if gc.GroupID == nil || !bytes.Equal(gc.GroupID.AsSlice(), ri.GroupID) || gc.Version != ri.Version ||
			gc.CipherSuite != ri.CipherSuite || !sameExtensions(gc.Extensions, ri.Extensions) {
			return fmt.Errorf("reinit welcome: group_id, version, cipher_suite or extensions differ from the ReInit proposal (RFC 9420 §11.2): %w", ErrWelcomeInvalidPSK)
		}
		if missing := firstUnmatched(rc.Members, newMembers, equivalent); missing != nil {
			return fmt.Errorf("reinit welcome: a member of the old group is not in the new group (RFC 9420 §12.4.3.1): %w", ErrWelcomeInvalidPSK)
		}
	case schedule.ResumptionUsageBranch:
		// The subgroup keeps version and cipher suite, and its members are members of the old group.
		if gc.Version != rc.Version || gc.CipherSuite != rc.CipherSuite {
			return fmt.Errorf("branch welcome: version or cipher_suite differ from the old group (RFC 9420 §11.3): %w", ErrWelcomeInvalidPSK)
		}
		if extra := firstUnmatched(newMembers, rc.Members, equivalent); extra != nil {
			return fmt.Errorf("branch welcome: a member of the subgroup is not a member of the old group (RFC 9420 §11.3): %w", ErrWelcomeInvalidPSK)
		}
	default:
		return fmt.Errorf("welcome resumption PSK with usage %d is not a reinit or branch: %w", usage, ErrWelcomeInvalidPSK)
	}
	return nil
}

// treeCredentials returns the credentials of the non-blank leaves of tree.
func treeCredentials(tree *treesync.RatchetTree) []*credentials.Credential {
	if tree == nil {
		return nil
	}
	var out []*credentials.Credential
	for i := uint32(0); i < tree.NumLeaves; i++ {
		leaf := tree.GetLeaf(treesync.LeafIndex(i))
		if leaf != nil && leaf.State == treesync.NodeStatePresent && leaf.LeafData != nil && leaf.LeafData.Credential != nil {
			out = append(out, leaf.LeafData.Credential)
		}
	}
	return out
}

// firstUnmatched returns the first credential of from that has no equivalent in in, or nil.
func firstUnmatched(from, in []*credentials.Credential, equivalent IdentityEquivalence) *credentials.Credential {
	for _, a := range from {
		found := false
		for _, b := range in {
			if equivalent(a, b) {
				found = true
				break
			}
		}
		if !found {
			return a
		}
	}
	return nil
}
