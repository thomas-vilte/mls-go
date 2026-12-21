package group

import (
	"bytes"
	"context"
	"fmt"

	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/treesync"
)

// CredentialUpdateValidator can be implemented by a CredentialValidator to decide whether a member's new
// credential is a valid successor of its current one. RFC 9420 §5.3.1 asks the Authentication Service to
// check this, according to the application's policy, when an Update proposal or the UpdatePath of a commit
// replaces a member's credential.
//
// The group first checks the new credential with ValidateCredential, then calls ValidateCredentialUpdate
// with the credential of the member's current leaf and the new one. It is only called when the credential
// changes. A validator that does not implement it gets the default rule: the new credential must identify
// the same participant, which means the same identity for a basic credential and the same issuer and
// subject for an X.509 certificate, so a renewed certificate is accepted; otherwise the error wraps
// ErrCredentialNotSuccessor.
type CredentialUpdateValidator interface {
	ValidateCredentialUpdate(ctx context.Context, oldCred, newCred *credentials.Credential) error
}

// validateReplacedCredential runs the group's CredentialValidator on a credential that replaces the one
// of a member's current leaf (RFC 9420 §5.3.1): the new credential is validated, and then checked as a
// successor of the old one, with the validator's ValidateCredentialUpdate or the default rule. Nothing is
// checked when the group has no validator or when the credential does not change.
func (g *Group) validateReplacedCredential(ctx context.Context, oldCred, newCred *credentials.Credential) error {
	if g.credentialValidator == nil || newCred == nil || oldCred == nil {
		return nil
	}
	if bytes.Equal(oldCred.Marshal(), newCred.Marshal()) {
		return nil
	}
	if err := g.validateAdmittedCredential(ctx, newCred); err != nil {
		return err
	}
	if uv, ok := g.credentialValidator.(CredentialUpdateValidator); ok {
		// The callback gets copies: the credentials are shared with the tree and with the rollback snapshot
		// of a commit, so a change made by the callback must not survive a refused commit.
		oldCopy, err := credentials.UnmarshalCredential(oldCred.Marshal())
		if err != nil {
			return fmt.Errorf("copying the current credential: %w", err)
		}
		newCopy, err := credentials.UnmarshalCredential(newCred.Marshal())
		if err != nil {
			return fmt.Errorf("copying the new credential: %w", err)
		}
		if err := uv.ValidateCredentialUpdate(ctx, oldCopy, newCopy); err != nil {
			return fmt.Errorf("credential update not admitted by the group credential validator: %w", err)
		}
		return nil
	}
	if !sameCredentialIdentity(oldCred, newCred) {
		return ErrCredentialNotSuccessor
	}
	return nil
}

// leafCredential returns the credential of the leaf at idx in the group's current tree, or nil.
func (g *Group) leafCredential(idx LeafNodeIndex) *credentials.Credential {
	leaf := g.ratchetTree.GetLeaf(treesync.LeafIndex(idx))
	if leaf == nil || leaf.LeafData == nil {
		return nil
	}
	return leaf.LeafData.Credential
}

// validateUpdateCredentials applies validateReplacedCredential to every Update proposal in proposals,
// against the current leaf of the member that sent it. senders[i] is the sender of proposals[i].
func (g *Group) validateUpdateCredentials(ctx context.Context, proposals []*Proposal, senders []LeafNodeIndex) error {
	if g.credentialValidator == nil {
		return nil
	}
	for i, p := range proposals {
		if p == nil || p.Type != ProposalTypeUpdate || p.Update == nil || p.Update.LeafNode == nil || i >= len(senders) {
			continue
		}
		if err := g.validateReplacedCredential(ctx, g.leafCredential(senders[i]), p.Update.LeafNode.Credential); err != nil {
			return fmt.Errorf("update proposal from leaf %d: %w", senders[i], err)
		}
	}
	return nil
}

// followLeafCredential records in the member list the credential that an Update or an UpdatePath put in
// the leaf at idx, replacing before. The member entry only follows the leaf when it held before: a state
// saved by an earlier version can have an entry that already differs from the tree, with a credential
// that no validator checked, and following the leaf then would show that credential as the member's.
func (g *Group) followLeafCredential(idx LeafNodeIndex, before, after *credentials.Credential) {
	m, ok := g.members[idx]
	if !ok || m == nil || m.Credential == nil || before == nil || after == nil {
		return
	}
	if !bytes.Equal(m.Credential.Marshal(), before.Marshal()) {
		return
	}
	g.setMemberCredential(idx, after)
}

// setMemberCredential sets the credential of the member at idx. The Member is replaced rather than
// changed in place, because the rollback snapshot of a commit shares nothing with the live map but its
// Member values.
func (g *Group) setMemberCredential(idx LeafNodeIndex, cred *credentials.Credential) {
	m, ok := g.members[idx]
	if !ok || m == nil || cred == nil {
		return
	}
	updated := *m
	updated.Credential = cred
	g.members[idx] = &updated
}
