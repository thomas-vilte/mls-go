package framing

import (
	"bytes"
	"testing"

	"github.com/thomas-vilte/mls-go/ciphersuite"
)

// paddedContentCases returns a proposal and a commit with auth fields that no decoder-less scan can end early:
// 0xff is not a valid varint prefix, so the body cannot end inside the signature or the tag.
func paddedContentCases() []struct {
	name string
	body FramedContentBody
	auth FramedContentAuthData
} {
	sig := ciphersuite.NewSignature(bytes.Repeat([]byte{0xff}, 64))
	tag := bytes.Repeat([]byte{0xff}, 32)
	return []struct {
		name string
		body FramedContentBody
		auth FramedContentAuthData
	}{
		{"proposal", ProposalBody{Data: []byte{0x00, 0x01, 0xaa, 0xbb}}, FramedContentAuthData{Signature: sig}},
		{"commit", CommitBody{Data: []byte{0x00, 0x01, 0xaa, 0xbb}}, FramedContentAuthData{Signature: sig, ConfirmationTag: tag}},
	}
}

// rawBodyData returns the encoded proposal or commit held by body.
func rawBodyData(body FramedContentBody) []byte {
	switch v := body.(type) {
	case ProposalBody:
		return v.Data
	case CommitBody:
		return v.Data
	}
	return nil
}

// TestPrivateMessageContentAcceptsZeroPaddingAfterAProposalOrCommit checks that the plaintext of a proposal or a
// commit followed by zero padding is parsed on the scan path that has no body decoder, and gives back the body
// and the auth fields (RFC 9420 §6.3.1). The body parser used to require that the auth fields end the plaintext.
func TestPrivateMessageContentAcceptsZeroPaddingAfterAProposalOrCommit(t *testing.T) {
	for _, tc := range paddedContentCases() {
		for _, pad := range []int{16, 64, 255} {
			plaintext := marshalPrivateMessageContent(tc.body, tc.auth, pad)
			unpadded := len(marshalPrivateMessageContent(tc.body, tc.auth, 0))
			if len(plaintext)%pad != 0 || len(plaintext) == unpadded {
				t.Fatalf("%s pad=%d: plaintext length %d, want aligned and padded", tc.name, pad, len(plaintext))
			}
			pmc, err := unmarshalPrivateMessageContent(plaintext, tc.body.ContentType())
			if err != nil {
				t.Fatalf("%s pad=%d: zero padding refused: %v", tc.name, pad, err)
			}
			if pmc.Body.ContentType() != tc.body.ContentType() || !bytes.Equal(rawBodyData(pmc.Body), rawBodyData(tc.body)) {
				t.Fatalf("%s pad=%d: body not recovered", tc.name, pad)
			}
			if !bytes.Equal(pmc.Auth.Signature.AsSlice(), tc.auth.Signature.AsSlice()) {
				t.Fatalf("%s pad=%d: signature not recovered", tc.name, pad)
			}
			if !bytes.Equal(pmc.Auth.ConfirmationTag, tc.auth.ConfirmationTag) {
				t.Fatalf("%s pad=%d: confirmation_tag not recovered", tc.name, pad)
			}
		}
	}
}

// TestPrivateMessageContentRefusesNonZeroPaddingAfterAProposalOrCommit checks that a padding byte that is not
// zero is still refused: the all-zero suffix that may be padding does not include it.
func TestPrivateMessageContentRefusesNonZeroPaddingAfterAProposalOrCommit(t *testing.T) {
	for _, tc := range paddedContentCases() {
		for _, pad := range []int{16, 64, 255} {
			plaintext := marshalPrivateMessageContent(tc.body, tc.auth, pad)
			bad := append([]byte(nil), plaintext...)
			bad[len(bad)-1] = 0x01
			if _, err := unmarshalPrivateMessageContent(bad, tc.body.ContentType()); err == nil {
				t.Fatalf("%s pad=%d: non-zero padding accepted", tc.name, pad)
			}
		}
	}
}
