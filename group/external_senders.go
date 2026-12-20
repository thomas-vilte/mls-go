package group

import (
	"context"
	"fmt"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/treesync"
)

// validateExternalSenderKeys checks the keys of the external senders that a group admits with an
// external_senders extension. Each signature_key must be a public key of the signature scheme of cs,
// the only scheme the group verifies proposals with, so a sender with any other key could never
// send a proposal the group accepts. For an X.509 credential, the end-entity certificate must carry
// that same key, as RFC 9420 §5.3 requires for a LeafNode. These checks do not depend on the time or
// on the application, so every member reaches the same result.
func validateExternalSenderKeys(senders []ExternalSender, cs ciphersuite.CipherSuite) error {
	scheme := cs.SignatureScheme()
	for i, sender := range senders {
		if err := scheme.ValidatePublicKey(sender.SignatureKey); err != nil {
			return fmt.Errorf("external sender %d: signature_key for cipher suite 0x%04x: %w", i, uint16(cs), err)
		}
		if sender.Credential != nil {
			if err := sender.Credential.ValidateKeyBinding(sender.SignatureKey); err != nil {
				return fmt.Errorf("external sender %d: %w", i, err)
			}
		}
	}
	return nil
}

// ValidateGroupContextExtensions checks exts as a group of cipher suite cs checks the GroupContext
// extensions it admits: no two extensions of the same type (RFC 9420 §13.4), payloads of the types this
// library knows that parse, and external sender keys of the suite's signature scheme, with X.509
// credentials for those keys (§12.1.8.1). It does not run a CredentialValidator.
func ValidateGroupContextExtensions(exts []Extension, cs ciphersuite.CipherSuite) error {
	return validateGroupContextExtensionPayloads(exts, cs)
}

// FindExternalSenders returns the external senders listed in the external_senders extension of
// exts (RFC 9420 §12.1.8.1), in order, or nil when exts has no such extension. It returns an error
// when the payload does not parse or exts has more than one such extension. The keys are not checked
// against a cipher suite; see ValidateGroupContextExtensions.
func FindExternalSenders(exts []Extension) ([]ExternalSender, error) {
	var senders []ExternalSender
	found := false
	for _, ext := range exts {
		if ext.Type != mlsext.ExtensionTypeExternalSenders {
			continue
		}
		if found {
			return nil, fmt.Errorf("more than one external_senders extension")
		}
		found = true
		parsed, err := parseExternalSenders(ext.Data)
		if err != nil {
			return nil, fmt.Errorf("external_senders extension: %w", err)
		}
		senders = parsed
	}
	return senders, nil
}

// validateExternalSenderCredentials runs v on the credential of every external sender listed in
// exts. RFC 9420 §5.3.1 requires the credentials to be validated with the AS when an
// external_senders extension is added to the group or updated, and when a joiner receives the
// GroupInfo. Every sender of the extension is checked, not only the new ones: a GroupContextExtensions
// proposal replaces the whole extension (§12.1.7). A nil v checks nothing.
func validateExternalSenderCredentials(ctx context.Context, v CredentialValidator, exts []Extension) error {
	if v == nil {
		return nil
	}
	senders, err := FindExternalSenders(exts)
	if err != nil {
		return err
	}
	for i, sender := range senders {
		if err := v.ValidateCredential(ctx, sender.Credential); err != nil {
			return fmt.Errorf("external sender %d: credential not admitted by the group credential validator: %w", i, err)
		}
	}
	return nil
}

// validateGCECredentials applies validateExternalSenderCredentials, with the group's validator, to
// the extensions of each GroupContextExtensions proposal in proposals. Proposals of other types are
// not checked here.
func (g *Group) validateGCECredentials(ctx context.Context, proposals []*Proposal) error {
	if g.credentialValidator == nil {
		return nil
	}
	for _, p := range proposals {
		if p == nil || p.Type != ProposalTypeGroupContextExtensions || p.GroupContextExtensions == nil {
			continue
		}
		if err := validateExternalSenderCredentials(ctx, g.credentialValidator, p.GroupContextExtensions.Extensions); err != nil {
			return err
		}
	}
	return nil
}

// validateJoinCredentials runs v on the credentials of a group that a joiner receives in a GroupInfo,
// through a Welcome or for an external commit: the credential of every member in the tree and of
// every external sender (RFC 9420 §5.3.1). The caller has verified the tree and the GroupInfo
// signature. A nil v checks nothing.
func validateJoinCredentials(ctx context.Context, v CredentialValidator, tree *treesync.RatchetTree, gc *GroupContext) error {
	if v == nil {
		return nil
	}
	for i := treesync.LeafIndex(0); i < treesync.LeafIndex(tree.NumLeaves); i++ {
		leaf := tree.GetLeaf(i)
		if leaf == nil || leaf.LeafData == nil || leaf.State != treesync.NodeStatePresent {
			continue
		}
		if err := v.ValidateCredential(ctx, leaf.LeafData.Credential); err != nil {
			return fmt.Errorf("member at leaf %d: credential not admitted by the group credential validator: %w", i, err)
		}
	}
	return validateExternalSenderCredentials(ctx, v, gc.Extensions)
}
