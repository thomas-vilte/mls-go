package framing

import (
	"fmt"

	"github.com/thomas-vilte/mls-go/internal/tls"
)

type rawBodyDecoder func(data []byte) (consumed int, err error)

var (
	proposalBodyDecoder rawBodyDecoder
	commitBodyDecoder   rawBodyDecoder
)

// RegisterRawBodyDecoders registers decoders for raw handshake bodies.
func RegisterRawBodyDecoders(proposalDecoder, commitDecoder rawBodyDecoder) {
	proposalBodyDecoder = proposalDecoder
	commitBodyDecoder = commitDecoder
}

func readFramedContentBody(r *tls.Reader, ct ContentType, hasMembershipTag, expectsTrailingAuth bool) (FramedContentBody, error) {
	return readFramedContentBodyPadded(r, ct, hasMembershipTag, expectsTrailingAuth, false)
}

// readFramedContentBodyPadded is readFramedContentBody for a body that may be followed, after its auth
// fields, by zero padding. Only PrivateMessageContent has padding (RFC 9420 §6.3.1).
func readFramedContentBodyPadded(r *tls.Reader, ct ContentType, hasMembershipTag, expectsTrailingAuth, padded bool) (FramedContentBody, error) {
	switch ct {
	case ContentTypeApplication:
		bodyData, err := r.ReadVLBytes()
		if err != nil {
			return nil, fmt.Errorf("framing: reading body: %w", err)
		}
		return ApplicationData{Data: bodyData}, nil
	case ContentTypeProposal:
		bodyData, err := readRawBodyPadded(r, proposalBodyDecoder, ct, hasMembershipTag, expectsTrailingAuth, padded)
		if err != nil {
			return nil, fmt.Errorf("framing: reading proposal body: %w", err)
		}
		return ProposalBody{Data: bodyData}, nil
	case ContentTypeCommit:
		bodyData, err := readRawBodyPadded(r, commitBodyDecoder, ct, hasMembershipTag, expectsTrailingAuth, padded)
		if err != nil {
			return nil, fmt.Errorf("framing: reading commit body: %w", err)
		}
		return CommitBody{Data: bodyData}, nil
	default:
		return nil, fmt.Errorf("%w: %d", ErrInvalidContentType, ct)
	}
}

func readRawBody(r *tls.Reader, decoder rawBodyDecoder, ct ContentType, hasMembershipTag, expectsTrailingAuth bool) ([]byte, error) {
	return readRawBodyPadded(r, decoder, ct, hasMembershipTag, expectsTrailingAuth, false)
}

// readRawBodyPadded is readRawBody for input that may end in zero padding after the auth fields. The padding
// bound is the length of the all-zero suffix of the remaining bytes, computed once, so the scan below stays
// linear. A non-zero trailing byte is never taken as padding.
func readRawBodyPadded(r *tls.Reader, decoder rawBodyDecoder, ct ContentType, hasMembershipTag, expectsTrailingAuth, padded bool) ([]byte, error) {
	remaining := r.BytesAfterPosition()
	if len(remaining) == 0 {
		return nil, fmt.Errorf("empty raw body")
	}
	if !expectsTrailingAuth {
		bodyData := make([]byte, len(remaining))
		copy(bodyData, remaining)
		r.Skip(len(remaining))
		return bodyData, nil
	}

	maxPadding := 0
	if padded {
		for maxPadding < len(remaining) && remaining[len(remaining)-1-maxPadding] == 0 {
			maxPadding++
		}
	}

	// With a deterministic decoder, the body ends where the decoder stops on the
	// full remaining bytes. Truncated prefixes can fail for complex bodies (e.g.,
	// commits with UpdatePath), and re-decoding them costs O(n^2) on
	// unauthenticated input, so no prefix is decoded here.
	if decoder != nil {
		consumed, err := decoder(remaining)
		if err == nil && consumed > 0 && consumed <= len(remaining) {
			if validAuthTailPadded(remaining[consumed:], ct, hasMembershipTag, maxPadding) {
				bodyData := make([]byte, consumed)
				copy(bodyData, remaining[:consumed])
				r.Skip(consumed)
				return bodyData, nil
			}
		}
		return nil, fmt.Errorf("unable to locate raw handshake body")
	}

	// Without a deterministic decoder, the body ends at the first position whose
	// remaining bytes form a valid auth tail. validAuthTail does not copy its
	// input, so this scan is linear.
	for i := 1; i <= len(remaining); i++ {
		if !validAuthTailPadded(remaining[i:], ct, hasMembershipTag, maxPadding) {
			continue
		}

		bodyData := make([]byte, i)
		copy(bodyData, remaining[:i])
		r.Skip(i)
		return bodyData, nil
	}

	return nil, fmt.Errorf("unable to locate raw handshake body")
}

func validAuthTail(tail []byte, ct ContentType, hasMembershipTag bool) bool {
	return validAuthTailPadded(tail, ct, hasMembershipTag, 0)
}

// validAuthTailPadded reports whether tail is an auth tail followed by at most maxPadding bytes. The caller
// passes the length of the all-zero suffix of tail, so the bytes that remain are zero padding (RFC 9420 §6.3.1).
func validAuthTailPadded(tail []byte, ct ContentType, hasMembershipTag bool, maxPadding int) bool {
	base := tls.NewReader(tail)
	if err := skipVLBytes(base); err != nil {
		return false
	}

	if ct != ContentTypeCommit {
		if hasMembershipTag {
			if err := skipVLBytes(base); err != nil {
				return false
			}
		}
		return base.Remaining() <= maxPadding
	}

	// Commit auth tail can be either:
	//   signature || confirmation_tag || [membership_tag]
	// or
	//   signature || [membership_tag]
	// Try both layouts.
	tryWithConfirmation := func() bool {
		r := tls.NewReader(tail)
		if err := skipVLBytes(r); err != nil {
			return false
		}
		if err := skipVLBytes(r); err != nil {
			return false
		}
		if hasMembershipTag {
			if err := skipVLBytes(r); err != nil {
				return false
			}
		}
		return r.Remaining() <= maxPadding
	}

	tryWithoutConfirmation := func() bool {
		r := tls.NewReader(tail)
		if err := skipVLBytes(r); err != nil {
			return false
		}
		if hasMembershipTag {
			if err := skipVLBytes(r); err != nil {
				return false
			}
		}
		return r.Remaining() == 0
	}

	return tryWithConfirmation() || tryWithoutConfirmation()
}

// skipVLBytes advances r past one variable-length vector without copying it.
// It fails under the same conditions as tls.Reader.ReadVLBytes.
func skipVLBytes(r *tls.Reader) error {
	length, err := r.ReadMLSVarint()
	if err != nil {
		return err
	}
	if int(length) > r.Remaining() {
		return tls.ErrBufferUnderrun
	}
	r.Skip(int(length))

	return nil
}
