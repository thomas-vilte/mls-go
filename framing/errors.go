package framing

import "errors"

// Sentinel errors for the framing package.
var (
	ErrInvalidWireFormat  = errors.New("framing: invalid wire format")
	ErrInvalidContentType = errors.New("framing: invalid content type")
	ErrInvalidSenderType  = errors.New("framing: invalid sender type")
	ErrDecryptionFailed   = errors.New("framing: decryption failed")
	// ErrOwnMessage is returned for a PrivateMessage sent by the receiving member itself, such as the copy that a
	// delivery service sends back to its sender. The sender deleted the secrets of what it sent (RFC 9420 §9.2),
	// so it cannot open the message; drop it, it is not a replay.
	ErrOwnMessage           = errors.New("framing: message sent by this member")
	ErrVerificationFailed   = errors.New("framing: signature verification failed")
	ErrInvalidMembershipTag = errors.New("framing: invalid membership tag")
	ErrInvalidMessage       = errors.New("framing: invalid message")
	ErrInvalidPadding       = errors.New("framing: invalid padding")
	ErrMissingGroupContext  = errors.New("framing: missing group context for member/new_member_commit sender")
)
