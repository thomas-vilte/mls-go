package group

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
)

// TestPaddedProposalAndCommitPrivateMessagesAreOpened checks that a proposal and a commit sent as PrivateMessage
// with zero padding after their auth fields are parsed and decrypted, and give back the body and the
// confirmation_tag. RFC 9420 §6.3.1 lets the sender choose the padding. The body decoder used to require that
// the auth fields end the plaintext, so a padded handshake message failed with "unable to locate raw handshake
// body".
func TestPaddedProposalAndCommitPrivateMessagesAreOpened(t *testing.T) {
	for _, pad := range []int{0, 16, 64, 255} {
		aliceGroup, bobGroup, alice, _ := makeTwoMemberGroups(t)
		alicePub := ciphersuite.NewMLSSignaturePublicKey(
			bobGroup.ratchetTree.GetLeaf(0).LeafData.SigKeyBytes(), bobGroup.cipherSuite.SignatureScheme())
		open := func(pm *framing.PrivateMessage) (*framing.AuthenticatedContent, error) {
			parsed, err := framing.UnmarshalPrivateMessage(pm.Marshal())
			if err != nil {
				t.Fatalf("pad=%d: UnmarshalPrivateMessage: %v", pad, err)
			}
			return framing.Decrypt(parsed, framing.DecryptParams{
				CipherSuite:      bobGroup.cipherSuite,
				SenderDataSecret: bobGroup.epochSecrets.SenderDataSecret,
				SecretTree:       bobGroup.secretTree,
				SigPubKey:        alicePub,
				GroupContext:     bobGroup.groupContext.Marshal(),
			})
		}

		// One sender tree for both messages, so the commit takes the next handshake generation.
		sendTree := copyOfSecretTree(t, aliceGroup)
		proposal := ProposalMarshal(NewRemoveProposal(1))
		pm, err := framing.Encrypt(framing.EncryptParams{
			Content: framing.FramedContent{
				GroupID:           aliceGroup.groupID.AsSlice(),
				Epoch:             aliceGroup.epoch.AsUint64(),
				Sender:            framing.Sender{Type: framing.SenderTypeMember, LeafIndex: uint32(aliceGroup.ownLeafIndex)},
				AuthenticatedData: []byte{},
				Body:              framing.ProposalBody{Data: proposal},
			},
			SenderLeafIndex:  uint32(aliceGroup.ownLeafIndex),
			CipherSuite:      aliceGroup.cipherSuite,
			PaddingSize:      pad,
			SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
			SecretTree:       sendTree,
			SigKey:           alice.sigPriv,
			GroupContext:     aliceGroup.groupContext.Marshal(),
		})
		if err != nil {
			t.Fatalf("pad=%d: Encrypt(proposal): %v", pad, err)
		}
		ac, err := open(pm)
		if err != nil {
			t.Fatalf("pad=%d: padded proposal refused: %v", pad, err)
		}
		if body, ok := ac.Content.Body.(framing.ProposalBody); !ok || !bytes.Equal(body.Data, proposal) {
			t.Fatalf("pad=%d: proposal body not recovered", pad)
		}

		staged, err := aliceGroup.CommitWithFormat(alice.sigPriv, alice.sigPriv.PublicKey(), nil, framing.WireFormatPrivateMessage)
		if err != nil {
			t.Fatalf("pad=%d: CommitWithFormat: %v", pad, err)
		}
		sent := staged.AuthenticatedContent()
		pm, err = framing.Encrypt(framing.EncryptParams{
			AuthContent:      sent,
			SenderLeafIndex:  uint32(aliceGroup.ownLeafIndex),
			CipherSuite:      aliceGroup.cipherSuite,
			PaddingSize:      pad,
			SenderDataSecret: aliceGroup.epochSecrets.SenderDataSecret,
			SecretTree:       sendTree,
		})
		if err != nil {
			t.Fatalf("pad=%d: Encrypt(commit): %v", pad, err)
		}
		ac, err = open(pm)
		if err != nil {
			t.Fatalf("pad=%d: padded commit refused: %v", pad, err)
		}
		if !bytes.Equal(ac.Auth.ConfirmationTag, sent.Auth.ConfirmationTag) {
			t.Fatalf("pad=%d: confirmation_tag not recovered", pad)
		}
		if body, ok := ac.Content.Body.(framing.CommitBody); !ok || !bytes.Equal(body.Data, sent.Content.Body.(framing.CommitBody).Data) {
			t.Fatalf("pad=%d: commit body not recovered", pad)
		}
	}
}
