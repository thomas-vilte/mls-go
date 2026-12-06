package group

import (
	"errors"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/framing"
)

// TestPublicProposalChecksGroupAndEpoch checks that ProcessPublicMessage, VerifyPublicMessage and
// processProposalContent refuse a proposal for another epoch with ErrEpochMismatch and one for another group with
// ErrGroupIDMismatch (RFC 9420 §6, §12.1). The signature of an external sender does not cover the GroupContext,
// so without this comparison an old proposal could be replayed in a later epoch, or in another group that lists
// the same external sender.
func TestPublicProposalChecksGroupAndEpoch(t *testing.T) {
	g, _ := newSingleMemberGroup(t, "alice")
	epoch := g.Epoch().AsUint64()

	for _, path := range []struct {
		name   string
		sender framing.SenderType
		check  func(*framing.PublicMessage) error
	}{
		{"process public", framing.SenderTypeExternal, g.ProcessPublicMessage},
		{"verify public", framing.SenderTypeMember, g.VerifyPublicMessage},
		{"process proposal content", framing.SenderTypeMember, func(pm *framing.PublicMessage) error {
			return g.processProposalContent(&framing.AuthenticatedContent{Content: pm.Content}, 0)
		}},
	} {
		t.Run(path.name, func(t *testing.T) {
			// Only the routing fields matter here. The proposal need not reach body or signature validation.
			pm := &framing.PublicMessage{
				Content: framing.FramedContent{
					GroupID: g.ID().AsSlice(),
					Epoch:   epoch + 1,
					Sender:  framing.Sender{Type: path.sender},
					Body:    framing.ProposalBody{},
				},
				Auth: framing.FramedContentAuthData{Signature: ciphersuite.NewSignature([]byte{0})},
			}
			var epochMismatch *ErrEpochMismatch
			if err := path.check(pm); !errors.As(err, &epochMismatch) {
				t.Fatalf("proposal for another epoch: got %v, want ErrEpochMismatch", err)
			}
			if epochMismatch.Got != epoch+1 || epochMismatch.Want != epoch {
				t.Fatalf("epoch mismatch = %+v, want got %d and want %d", epochMismatch, epoch+1, epoch)
			}
			pm.Content.Epoch = epoch
			pm.Content.GroupID = []byte("another group")
			var groupMismatch *ErrGroupIDMismatch
			if err := path.check(pm); !errors.As(err, &groupMismatch) {
				t.Fatalf("proposal for another group: got %v, want ErrGroupIDMismatch", err)
			}
		})
	}
}
