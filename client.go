package mls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"sync"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	mlsext "github.com/thomas-vilte/mls-go/extensions"
	"github.com/thomas-vilte/mls-go/framing"
	"github.com/thomas-vilte/mls-go/group"
	"github.com/thomas-vilte/mls-go/internal/options"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	memorystore "github.com/thomas-vilte/mls-go/storage/memory"
	"github.com/thomas-vilte/mls-go/treesync"
)

// clientStore is the store of a Client, always a combinedStore: over the stores given to WithStorage,
// or over the default in-memory store as both. It forwards closing and deleting leaf keys to the
// stores that support them.
type clientStore interface {
	group.GroupStorage
	group.KeyStore
	group.LeafKeyDeleter
	io.Closer
}

// newMemoryStore returns the default store of a Client, in memory.
func newMemoryStore() clientStore {
	m := memorystore.NewStore()
	return combinedStore{GroupStorage: m, KeyStore: m}
}

type combinedStore struct {
	group.GroupStorage
	group.KeyStore
}

func (s combinedStore) Close() error {
	var firstErr error
	if closer, ok := s.GroupStorage.(io.Closer); ok {
		if err := closer.Close(); err != nil {
			firstErr = err
		}
	}
	if closer, ok := s.KeyStore.(io.Closer); ok {
		// Avoid double-closing when both interfaces are backed by the same object.
		if !sameStore(s.GroupStorage, s.KeyStore) {
			if err := closer.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// sameStore reports whether a and b compare equal. Values that cannot be compared, such as a struct
// with a slice, count as different stores: == panics on them, and the panic is recovered here, as
// os/exec does to tell whether Stdout and Stderr are the same writer.
func sameStore(a, b any) (same bool) {
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

// DeleteLeafEncryptionKeys forwards to the KeyStore when it implements group.LeafKeyDeleter.
// The embedded interfaces hide the optional method of the KeyStore, so the combined store has to
// expose it itself.
func (s combinedStore) DeleteLeafEncryptionKeys(ctx context.Context, groupID *group.ID) error {
	if d, ok := s.KeyStore.(group.LeafKeyDeleter); ok {
		return d.DeleteLeafEncryptionKeys(ctx, groupID)
	}
	return nil
}

type clientConfig struct {
	storage             clientStore
	credentialValidator group.CredentialValidator
	eventHandler        EventHandler
	paddingSize         int
	cacheStrategy       CacheStrategy
	credentialWithKey   *credentials.CredentialWithKey
	sigKey              *ciphersuite.SignaturePrivateKey
	logger              *slog.Logger
	credentialHandlers  *CredentialHandlerRegistry
	proposalPolicies    *ProposalPolicyRegistry
	resyncPolicy        group.ExternalResyncPolicy
	extensionHandlers   []group.ExtensionHandler
	// x509CredErr holds any error produced by WithX509Credential so that
	// NewClient can surface it rather than silently falling back to Basic credentials.
	x509CredErr error
}

// ClientOption configures optional Client behavior.
type ClientOption func(*clientConfig)

// WithStorage overrides the default in-memory group/key storage. Client.Close closes each store that
// implements io.Closer, and a store given as both gs and ks once. To share one store, pass the same
// pointer: two values of a type that cannot be compared count as different stores.
func WithStorage(gs group.GroupStorage, ks group.KeyStore) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil || gs == nil || ks == nil {
			return
		}
		cfg.storage = combinedStore{GroupStorage: gs, KeyStore: ks}
	}
}

// WithCredentialValidator validates credentials admitted through Client helpers: the members of an
// invite, a branch or a joined group, the Add proposals a received commit carries by value or by reference
// and the ones received on their own, the external senders of an external_senders extension that the
// Client creates a group with, proposes, receives or finds in a group it joins, and a member's new
// credential in an Update proposal or the UpdatePath of a commit (RFC 9420 §5.3.1). For a new credential,
// a validator that implements group.CredentialUpdateValidator also decides whether it is a valid successor
// of the member's current one; without it, only a credential for the same participant is accepted.
func WithCredentialValidator(v group.CredentialValidator) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil {
			return
		}
		cfg.credentialValidator = v
	}
}

// WithExtensionHandler registers an application extension handler (RFC 9420 §13). The Client registers its
// handlers on every group it creates, joins, branches or loads, and they validate the GroupContext each time: a
// group whose GroupContext they refuse cannot be created, joined or loaded, and a commit that would change the
// GroupContext to a value they refuse is rejected. A joiner accepts a GroupContext extension of a type it has a
// handler for (RFC 9420 §13.4). Handlers are not stored with the group state.
func WithExtensionHandler(h group.ExtensionHandler) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil || h == nil {
			return
		}
		cfg.extensionHandlers = append(cfg.extensionHandlers, h)
	}
}

// WithExternalResyncPolicy sets the policy that decides whether an external commit may replace an existing
// member. The Client applies it to every group it creates, joins, branches or loads.
// See group.ExternalResyncPolicy.
func WithExternalResyncPolicy(p group.ExternalResyncPolicy) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil {
			return
		}
		cfg.resyncPolicy = p
	}
}

// WithPaddingSize sets the padding size used for application messages.
func WithPaddingSize(n int) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil {
			return
		}
		if n < 0 {
			n = 0
		}
		cfg.paddingSize = n
	}
}

// WithX509Credential configures the client to use an X.509 credential instead of a basic credential.
//
// This currently supports cipher suites that use ECDSA P-256 signatures.
// If the certificate or key is invalid, NewClient will return an error.
func WithX509Credential(certDER []byte, privKey *ecdsa.PrivateKey) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil || len(certDER) == 0 || privKey == nil {
			return
		}
		credWithKey, err := credentials.GenerateX509CredentialWithKey(certDER, privKey)
		if err != nil {
			cfg.x509CredErr = fmt.Errorf("WithX509Credential: %w", err)
			return
		}
		// Eagerly validate the certificate DER so NewClient surfaces parse
		// errors immediately rather than deferring them to the first operation.
		if err := credWithKey.Credential.Validate(); err != nil {
			cfg.x509CredErr = fmt.Errorf("WithX509Credential: %w", err)
			return
		}
		cfg.credentialWithKey = credWithKey
		cfg.sigKey = ciphersuite.NewSignaturePrivateKey(privKey)
	}
}

// CacheStrategy controls how the Client caches loaded group state in memory.
type CacheStrategy int

const (
	// CacheNone reloads group state from storage on every operation.
	//
	// The history of past epochs is not part of the stored state: the secrets of an epoch are not kept on disk
	// after a commit leaves it (RFC 9420 §9.2). An application message of a past epoch that arrives after the
	// Client processed the next commit therefore fails with group.ErrUnknownEpoch.
	CacheNone CacheStrategy = iota
	// CacheAlways keeps loaded group state in memory after the first load.
	//
	// The group then keeps the decryption material of the last five epochs in memory, so a late application
	// message of a recent past epoch can still be decrypted. That history is lost when the process restarts.
	CacheAlways
)

// WithCacheStrategy sets the in-memory caching strategy for group state.
func WithCacheStrategy(s CacheStrategy) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil {
			return
		}
		cfg.cacheStrategy = s
	}
}

// EventType identifies which lifecycle event a GroupEvent describes.
type EventType int

const (
	// EventMemberJoined is emitted when a new member joins the group via Welcome or ExternalJoin.
	EventMemberJoined EventType = iota
	// EventMemberRemoved is emitted when a member is removed from the group.
	EventMemberRemoved
	// EventEpochAdvanced is emitted after every commit that advances the group epoch.
	EventEpochAdvanced
	// EventMessageReceived is emitted when an application message is successfully decrypted. The Epoch and the
	// MemberIdentity of the event are those of the ReceivedMessage: the epoch of the message and its sender then.
	EventMessageReceived
	// EventSelfUpdated is emitted after a successful SelfUpdate commit.
	EventSelfUpdated
)

// GroupEvent carries information about a group lifecycle event.
type GroupEvent struct {
	Type           EventType
	GroupID        []byte
	Epoch          uint64
	MemberIdentity []byte
}

// EventHandler is called asynchronously in its own goroutine for each group event.
// The handler must not block and must not call any Client methods, as it runs
// concurrently with the Client's internal lock. Use a buffered channel send or
// a non-blocking update for any state that needs to be updated.
type EventHandler func(event GroupEvent)

// WithEventHandler registers a callback for group lifecycle events.
func WithEventHandler(h EventHandler) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil {
			return
		}
		cfg.eventHandler = h
	}
}

// WithLogger sets the logger for the client.
// Uses slog.Default() if not provided.
func WithLogger(logger *slog.Logger) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil || logger == nil {
			return
		}
		cfg.logger = logger
	}
}

// WithCredentialHandler registers a custom credential handler for a specific type.
func WithCredentialHandler(t credentials.CredentialType, h CredentialHandler) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil || h == nil {
			return
		}
		if cfg.credentialHandlers == nil {
			cfg.credentialHandlers = NewCredentialHandlerRegistry()
		}
		cfg.credentialHandlers.Register(t, h)
	}
}

// WithProposalPolicy registers a proposal policy hook.
func WithProposalPolicy(p ProposalPolicy) ClientOption {
	return func(cfg *clientConfig) {
		if cfg == nil || p == nil {
			return
		}
		if cfg.proposalPolicies == nil {
			cfg.proposalPolicies = NewProposalPolicyRegistry()
		}
		cfg.proposalPolicies.Register(p)
	}
}

var (
	// ErrEmptyIdentity is returned when NewClient receives an empty identity slice.
	ErrEmptyIdentity = errors.New("mls: identity is empty")
	// ErrEmptyGroupID is returned when a group operation receives an empty group ID.
	ErrEmptyGroupID = errors.New("mls: group ID is empty")
	// ErrEmptyKeyPackage is returned when InviteMember receives empty key package bytes.
	ErrEmptyKeyPackage = errors.New("mls: key package is empty")
	// ErrEmptyWelcome is returned when JoinGroup receives empty welcome bytes.
	ErrEmptyWelcome = errors.New("mls: welcome is empty")
	// ErrEmptyGroupInfo is returned when ExternalJoin receives empty GroupInfo bytes.
	ErrEmptyGroupInfo = errors.New("mls: group info is empty")
	// ErrEmptyCommit is returned when ProcessCommit receives empty commit bytes.
	ErrEmptyCommit = errors.New("mls: commit is empty")
	// ErrEmptyCiphertext is returned when ReceiveMessage receives empty ciphertext bytes.
	ErrEmptyCiphertext = errors.New("mls: ciphertext is empty")
	// ErrGroupNotFound is returned when an operation references a group that has not been joined or created.
	ErrGroupNotFound = errors.New("mls: group not found")
	// ErrGroupExists is returned when creating or joining a group whose ID is already in use by a group
	// this Client participates in. RFC 9420 §12.4.3 requires a new member to verify that group_id is
	// unique among the groups it participates in.
	ErrGroupExists = errors.New("mls: group already exists")
	// ErrReInitJoinUnsupported is returned when JoinGroupWithPSKs receives the Welcome of a reinitialized group:
	// the Client does not keep the old group's ReInit, which the joiner has to check (RFC 9420 §12.4.3.1). Use
	// group.JoinFromWelcomeWithOptions with a ResumptionContext instead.
	ErrReInitJoinUnsupported = errors.New("mls: joining a reinitialized group is not supported by the Client")
	// ErrNoPendingKeyPackage is returned when JoinGroup is called before FreshKeyPackageBytes.
	ErrNoPendingKeyPackage = errors.New("mls: no pending key package available")
	// ErrUnexpectedMessageType is returned when a parsed MLSMessage does not match the expected wire format.
	ErrUnexpectedMessageType = errors.New("mls: unexpected MLS message type")
	// ErrMemberNotFound is returned when a member identity cannot be resolved in the target group.
	ErrMemberNotFound = errors.New("mls: member not found")
	// ErrAmbiguousIdentity is returned when more than one member has the identity of the member to remove.
	ErrAmbiguousIdentity = errors.New("mls: more than one member has that identity")
	// ErrClientClosed is returned when a closed Client is used.
	ErrClientClosed = errors.New("mls: client is closed")
	// ErrStalePendingCommit is returned by ConfirmPendingCommit under CacheNone when the stored group state changed
	// after the commit was staged, for example because a winning commit was applied. Nothing is written. The handle
	// is resolved, so Close does not wait for it, and DiscardPendingCommit may still be called.
	ErrStalePendingCommit = errors.New("mls: pending commit is stale: the group state changed after it was staged")
)

// ErrEpochMismatch is a type alias for group.ErrEpochMismatch, surfaced at the Client level.
type ErrEpochMismatch = group.ErrEpochMismatch

// ErrGroupIDMismatch is a type alias for group.ErrGroupIDMismatch, surfaced at the Client level.
type ErrGroupIDMismatch = group.ErrGroupIDMismatch

// ErrInvalidSignature is a type alias for group.ErrInvalidSignature, surfaced at the Client level.
type ErrInvalidSignature = group.ErrInvalidSignature

// ErrUnknownMember is a type alias for group.ErrUnknownMember, surfaced at the Client level.
type ErrUnknownMember = group.ErrUnknownMember

// ErrDecryptionFailed is a type alias for group.ErrDecryptionFailed, surfaced at the Client level.
type ErrDecryptionFailed = group.ErrDecryptionFailed

// ErrWelcomeNoEncryptedSecrets is re-exported for programmatic error checking.
var ErrWelcomeNoEncryptedSecrets = group.ErrWelcomeNoEncryptedSecrets

// ErrWelcomeMissingPSK is re-exported for programmatic error checking.
var ErrWelcomeMissingPSK = group.ErrWelcomeMissingPSK

// ErrWelcomePSKNotFound is re-exported for programmatic error checking.
var ErrWelcomePSKNotFound = group.ErrWelcomePSKNotFound

// ErrGroupNotOperational is re-exported for programmatic error checking.
var ErrGroupNotOperational = group.ErrGroupNotOperational

// ErrPendingProposals is re-exported for programmatic error checking.
var ErrPendingProposals = group.ErrPendingProposals

// ErrNoPendingCommit is re-exported for programmatic error checking.
var ErrNoPendingCommit = group.ErrNoPendingCommit

// ErrNotACommit is re-exported for programmatic error checking.
var ErrNotACommit = group.ErrNotACommit

// ErrMissingAuthenticatedContent is re-exported for programmatic error checking.
var ErrMissingAuthenticatedContent = group.ErrMissingAuthenticatedContent

// ErrUnknownProposalRef is re-exported for programmatic error checking.
var ErrUnknownProposalRef = group.ErrUnknownProposalRef

// ErrOwnLeafNotFound is re-exported for programmatic error checking.
var ErrOwnLeafNotFound = group.ErrOwnLeafNotFound

// ErrRemovedFromGroup is re-exported for programmatic error checking. ProcessCommit and
// ProcessPublicMessage return it when a commit removes the local member. The local group state
// and leaf keys are deleted first. If the store fails to delete them, its error is wrapped with
// ErrRemovedFromGroup.
var ErrRemovedFromGroup = group.ErrRemovedFromGroup

// ErrWelcomeInvalidGroupSecrets is re-exported for programmatic error checking.
var ErrWelcomeInvalidGroupSecrets = group.ErrWelcomeInvalidGroupSecrets

// ErrWelcomeJoinerSecretMissing is re-exported for programmatic error checking.
var ErrWelcomeJoinerSecretMissing = group.ErrWelcomeJoinerSecretMissing

// ErrGroupInfoUnmarshal is re-exported for programmatic error checking.
var ErrGroupInfoUnmarshal = group.ErrGroupInfoUnmarshal

// ErrRatchetTreeUnmarshal is re-exported for programmatic error checking.
var ErrRatchetTreeUnmarshal = group.ErrRatchetTreeUnmarshal

// ErrRequiredExtensionMissing is re-exported for programmatic error checking.
var ErrRequiredExtensionMissing = group.ErrRequiredExtensionMissing

// ErrExtensionRejected is re-exported for programmatic error checking. It is returned when a handler
// registered with WithExtensionHandler refuses the GroupContext of a group being created, joined or loaded.
var ErrExtensionRejected = group.ErrExtensionRejected

// ErrJoinerLeafNotFound is re-exported for programmatic error checking.
var ErrJoinerLeafNotFound = group.ErrJoinerLeafNotFound

// ErrConfirmationTagMismatch is re-exported for programmatic error checking.
var ErrConfirmationTagMismatch = group.ErrConfirmationTagMismatch

// IsEpochMismatch reports whether err contains an ErrEpochMismatch.
func IsEpochMismatch(err error) bool {
	_, ok := errors.AsType[*group.ErrEpochMismatch](err)
	return ok
}

// IsGroupIDMismatch reports whether err contains an ErrGroupIDMismatch.
func IsGroupIDMismatch(err error) bool {
	_, ok := errors.AsType[*group.ErrGroupIDMismatch](err)
	return ok
}

// IsInvalidSignature reports whether err contains an ErrInvalidSignature.
func IsInvalidSignature(err error) bool {
	_, ok := errors.AsType[*group.ErrInvalidSignature](err)
	return ok
}

// IsUnknownMember reports whether err contains an ErrUnknownMember.
func IsUnknownMember(err error) bool {
	_, ok := errors.AsType[*group.ErrUnknownMember](err)
	return ok
}

// IsDecryptionFailed reports whether err contains an ErrDecryptionFailed.
func IsDecryptionFailed(err error) bool {
	_, ok := errors.AsType[*group.ErrDecryptionFailed](err)
	return ok
}

// IsWelcomeNoEncryptedSecrets reports whether err contains an ErrWelcomeNoEncryptedSecrets.
func IsWelcomeNoEncryptedSecrets(err error) bool {
	return errors.Is(err, group.ErrWelcomeNoEncryptedSecrets)
}

// IsWelcomeMissingPSK reports whether err contains an ErrWelcomeMissingPSK.
func IsWelcomeMissingPSK(err error) bool {
	return errors.Is(err, group.ErrWelcomeMissingPSK)
}

// IsWelcomePSKNotFound reports whether err contains an ErrWelcomePSKNotFound.
func IsWelcomePSKNotFound(err error) bool {
	return errors.Is(err, group.ErrWelcomePSKNotFound)
}

// IsGroupNotOperational reports whether err contains an ErrGroupNotOperational.
func IsGroupNotOperational(err error) bool {
	return errors.Is(err, group.ErrGroupNotOperational)
}

// IsPendingProposals reports whether err contains an ErrPendingProposals.
func IsPendingProposals(err error) bool {
	return errors.Is(err, group.ErrPendingProposals)
}

// ReceivedMessage is the result of a successful ReceiveMessage or ReceiveMessageWithAAD call.
type ReceivedMessage struct {
	Plaintext         []byte
	AuthenticatedData []byte
	// SenderIdentity is the identity that the sender had in Epoch. The sender of a late message may have left the
	// group since then.
	SenderIdentity []byte
	// SenderLeafIdx is the leaf of the sender in Epoch. If Epoch is not the current one, that leaf may be empty or
	// belong to another member now.
	SenderLeafIdx uint32
	// Epoch is the epoch in which the message was sent.
	Epoch uint64
}

// MemberInfo describes a single active member in an MLS group.
type MemberInfo struct {
	LeafIndex  uint32
	Identity   []byte
	SigningKey []byte
}

// groupEntry holds a per-group mutex and optional cached group state.
// The mutex serializes all operations on a single group, allowing concurrent
// operations on different groups to proceed independently.
type groupEntry struct {
	mu    sync.Mutex
	group *group.Group // non-nil only when cacheStrategy == CacheAlways
	// forgotten is set when the local member has left the group or been removed from it and its
	// state was deleted. Nothing may write that state back afterwards. Guarded by mu.
	forgotten bool
	// storedLeafIndex and storedLeafKey are the leaf index and leaf HPKE key that persistGroup last
	// wrote to the store for this group, and sigKeyStored records that the signature key was written.
	// A new or reloaded entry has no record, so its first persist writes both keys. Guarded by mu.
	storedLeafIndex group.LeafNodeIndex
	storedLeafKey   []byte
	sigKeyStored    bool
	// storedSender is the own leaf's sender generation that persistGroup last wrote for this group.
	// It is unknown for a new or reloaded entry. Guarded by mu.
	storedSender senderGeneration
}

// senderGeneration is the sender sequence number of an own leaf, with the epoch and the leaf it belongs to.
type senderGeneration struct {
	known bool
	epoch uint64
	leaf  group.LeafNodeIndex
	seq   uint64
}

// Client is a high-level, thread-safe facade over the low-level MLS group API.
//
// The Client uses lock striping: a global mutex (mu) protects the map of group
// entries and the pending key packages, while each group entry carries its own
// mutex that serializes operations on that particular group. This allows N groups
// to perform cryptographic operations concurrently.
type Client struct {
	// mu protects closed, pendingKPs, and groupEntries.
	// It is held only for map reads/writes, never during cryptographic operations.
	mu sync.Mutex

	// identity and cs are immutable after NewClient returns, like the fields below.
	// Operations read identity after releasing c.mu (for example to build events),
	// so it must never be written again: Close() does not clear it.
	identity []byte
	cs       ciphersuite.CipherSuite

	// These fields are immutable after NewClient returns. Close() does not nil
	// them because in-flight per-group operations may still reference them after
	// the brief global lock section completes.
	credWithKey        *credentials.CredentialWithKey
	sigKey             *ciphersuite.SignaturePrivateKey
	store              clientStore
	validator          group.CredentialValidator
	credentialHandlers *CredentialHandlerRegistry
	proposalPolicies   *ProposalPolicyRegistry
	resyncPolicy       group.ExternalResyncPolicy
	extensionHandlers  []group.ExtensionHandler
	paddingSize        int
	cacheStrategy      CacheStrategy

	// eventsMu protects events. It is separate from mu because emitEvent
	// must be safe to call while c.mu is held (e.g. from ExternalJoin) and
	// because Close clears events after releasing mu (see Close).
	eventsMu sync.RWMutex
	events   EventHandler

	closed bool
	logger *slog.Logger

	// pendingHandles tracks how many PendingCommitHandles are outstanding.
	// Close waits for all of them to be resolved before closing the store.
	pendingHandles sync.WaitGroup

	// joinMu serializes JoinGroup and JoinGroupWithPSKs. A Welcome is processed without holding mu, so
	// the joins need their own lock to stay apart.
	joinMu sync.Mutex

	// storeMu gates the writes to the store. A write holds it for reading and refuses to run once storeClosed is
	// set. Close sets storeClosed while holding it for writing, so it waits for the writes in progress, and no
	// write reaches a closed store.
	storeMu     sync.RWMutex
	storeClosed bool

	pendingKPs   map[string]*pendingEntry
	groupEntries map[string]*groupEntry
}

// log logs a message at the configured level if a logger is set.
func (c *Client) log(level slog.Level, msg string, args ...any) {
	if c.logger != nil {
		c.logger.Log(context.Background(), level, msg, args...)
	}
}

// groupHex returns a hex-encoded group ID for use in log attributes.
func groupHex(id []byte) string {
	return fmt.Sprintf("%x", id)
}

type pendingEntry struct {
	kp      *keypackages.KeyPackage
	kpPriv  *keypackages.KeyPackagePrivateKeys
	kpBytes []byte
}

// NewClient creates a new high-level MLS client for a single identity.
func NewClient(identity []byte, cs ciphersuite.CipherSuite, opts ...ClientOption) (*Client, error) {
	cfg := clientConfig{storage: newMemoryStore()}
	options.Apply(&cfg, opts)
	// Surface errors deferred by option functions (e.g. invalid X.509 certificate).
	if cfg.x509CredErr != nil {
		return nil, cfg.x509CredErr
	}
	if cfg.storage == nil {
		cfg.storage = newMemoryStore()
	}
	// Use default logger if none provided
	logger := cfg.logger
	if logger == nil {
		logger = slog.Default()
	}
	var (
		credWithKey *credentials.CredentialWithKey
		sigKey      *ciphersuite.SignaturePrivateKey
		err         error
	)
	if cfg.credentialWithKey != nil {
		if cs.SignatureScheme() != ciphersuite.ECDSA_SECP256R1_SHA256 {
			return nil, fmt.Errorf("x509 credentials require an ECDSA P-256 cipher suite")
		}
		credWithKey = cfg.credentialWithKey
		sigKey = cfg.sigKey
	} else {
		if len(identity) == 0 {
			return nil, ErrEmptyIdentity
		}
		credWithKey, sigKey, err = credentials.GenerateCredentialWithKeyForCS(identity, cs)
		if err != nil {
			return nil, fmt.Errorf("generating client identity: %w", err)
		}
	}
	clientIdentity := append([]byte(nil), identity...)
	if len(clientIdentity) == 0 {
		clientIdentity = credentialIdentityBytes(credWithKey.Credential)
	}

	// default credential validator — if the caller did not provide one,
	// install a minimal validator that checks structural well-formedness per
	// RFC 9420 §5.3.1 (non-empty identity for Basic, parseable DER for X.509).
	validator := cfg.credentialValidator
	if validator == nil {
		validator = defaultCredentialValidator{}
	}

	return &Client{
		identity:           clientIdentity,
		cs:                 cs,
		credWithKey:        credWithKey,
		sigKey:             sigKey,
		store:              cfg.storage,
		validator:          validator,
		credentialHandlers: cfg.credentialHandlers,
		proposalPolicies:   cfg.proposalPolicies,
		events:             cfg.eventHandler,
		paddingSize:        cfg.paddingSize,
		resyncPolicy:       cfg.resyncPolicy,
		extensionHandlers:  cfg.extensionHandlers,
		cacheStrategy:      cfg.cacheStrategy,
		logger:             logger,
		pendingKPs:         make(map[string]*pendingEntry),
		groupEntries:       make(map[string]*groupEntry),
	}, nil
}

// defaultCredentialValidator is the built-in fallback validator used when the
// caller does not supply a WithCredentialValidator option. It validates structural
// well-formedness per RFC 9420 §5.3.1: known type, non-empty identity (Basic),
// parseable DER (X.509). Full PKI chain validation is application-specific and
// must be provided via WithCredentialValidator.
type defaultCredentialValidator struct{}

func (defaultCredentialValidator) ValidateCredential(_ context.Context, cred *credentials.Credential) error {
	if cred == nil {
		return fmt.Errorf("credential is nil")
	}
	return cred.Validate()
}

// FreshKeyPackageBytes generates a fresh single-use KeyPackage for invitations.
func (c *Client) FreshKeyPackageBytes(ctx context.Context, opts ...keypackages.GenerateOption) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkOpen(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	kp, kpPriv, err := keypackages.Generate(c.credWithKey, c.cs, opts...)
	if err != nil {
		return nil, fmt.Errorf("generating key package: %w", err)
	}

	kpBytes := kp.Marshal()
	c.pendingKPs[keyPackageFingerprint(kpBytes)] = &pendingEntry{
		kp:      kp,
		kpPriv:  kpPriv,
		kpBytes: cloneBytes(kpBytes),
	}

	return kpBytes, nil
}

// CreateGroup creates a fresh one-member MLS group and returns its group ID.
func (c *Client) CreateGroup(ctx context.Context) ([]byte, error) {
	if err := c.checkOpenCtx(ctx); err != nil {
		return nil, err
	}
	groupID, err := group.NewGroupIDRandom()
	if err != nil {
		return nil, fmt.Errorf("generating group ID: %w", err)
	}
	kp, kpPriv, err := keypackages.Generate(c.credWithKey, c.cs)
	if err != nil {
		return nil, fmt.Errorf("generating creator key package: %w", err)
	}
	g, err := group.NewGroup(groupID, c.cs, kp, kpPriv)
	if err != nil {
		return nil, fmt.Errorf("creating group: %w", err)
	}
	if err := c.configureGroup(ctx, g); err != nil {
		return nil, err
	}
	if err := c.saveNewGroup(ctx, g); err != nil {
		return nil, err
	}
	c.log(slog.LevelInfo, "group created", "group", groupHex(groupID.AsSlice()))
	return cloneBytes(groupID.AsSlice()), nil
}

// CreateGroupWithExtensions creates a fresh one-member MLS group using the
// provided GroupID, creator KeyPackage bytes, and GroupContext extensions.
func (c *Client) CreateGroupWithExtensions(ctx context.Context, groupIDBytes, keyPackageBytes []byte, extensions []group.Extension) ([]byte, error) {
	if err := c.checkOpenCtx(ctx); err != nil {
		return nil, err
	}
	if len(groupIDBytes) == 0 {
		return nil, ErrEmptyGroupID
	}
	if len(keyPackageBytes) == 0 {
		return nil, ErrEmptyKeyPackage
	}

	c.mu.Lock()
	pe, ok := c.pendingKPs[keyPackageFingerprint(keyPackageBytes)]
	c.mu.Unlock()
	if !ok || pe == nil || pe.kp == nil || pe.kpPriv == nil {
		return nil, ErrNoPendingKeyPackage
	}

	// RFC 9420 §5.3.1: the credentials of the external senders the group starts with are validated.
	if err := c.validateExternalSenderCredentials(ctx, extensions); err != nil {
		return nil, err
	}

	groupID := group.NewGroupID(cloneBytes(groupIDBytes))
	g, err := group.NewGroup(groupID, c.cs, pe.kp, pe.kpPriv, group.WithExtensions(extensions))
	if err != nil {
		return nil, fmt.Errorf("creating group with extensions: %w", err)
	}
	if err := c.configureGroup(ctx, g); err != nil {
		return nil, err
	}
	if err := c.saveNewGroup(ctx, g); err != nil {
		return nil, err
	}
	return cloneBytes(groupID.AsSlice()), nil
}

// CreateGroupWithExternalSender creates a fresh one-member MLS group that includes
// an external_senders extension built from a raw external sender payload.
//
// externalSenderBytes is the wire encoding of a single ExternalSender entry:
// VL(signature_key) || Credential_inline (no outer senders<V> wrapper).
// This is the format typically sent by a delivery service in its initial handshake.
func (c *Client) CreateGroupWithExternalSender(ctx context.Context, groupIDBytes, keyPackageBytes, externalSenderBytes []byte) ([]byte, error) {
	sender, err := mlsext.ParseSingleExternalSender(externalSenderBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing external sender: %w", err)
	}

	ext := mlsext.NewExternalSendersExtension()
	if err := ext.AddSender(*sender); err != nil {
		return nil, fmt.Errorf("building external senders extension: %w", err)
	}
	genericExt, err := ext.ToExtension()
	if err != nil {
		return nil, fmt.Errorf("converting external senders extension: %w", err)
	}

	return c.CreateGroupWithExtensions(ctx, groupIDBytes, keyPackageBytes, []group.Extension{*genericExt})
}

// InviteMember adds a member and returns the commit bytes to broadcast plus
// the welcome bytes for the joiner.
//
// Internally this calls AddMember (RFC 9420 §12.1.1) followed by an immediate
// Commit (§12.4). The Welcome encapsulates the group secrets encrypted to the
// new member's init key via HPKE (§11.2). Both the commit and the welcome must
// be delivered by the application — the commit to all current members, the
// welcome only to the new member.
func (c *Client) InviteMember(ctx context.Context, groupID, memberKeyPackageBytes []byte) (commit, welcome []byte, err error) {
	if len(memberKeyPackageBytes) == 0 {
		return nil, nil, ErrEmptyKeyPackage
	}

	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, nil, err
	}
	defer entry.mu.Unlock()

	memberKP, err := keypackages.UnmarshalKeyPackage(memberKeyPackageBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshaling member key package: %w", err)
	}
	// RFC 9420 §12.1.1, §10.1: refuse an invalid KeyPackage (including an X.509 certificate that
	// does not match its signature_key) before the policy reviews the invitation.
	if err := group.ValidateAddKeyPackage(memberKP, g.CipherSuite()); err != nil {
		return nil, nil, fmt.Errorf("invalid member key package: %w", err)
	}
	if err := c.validateCredential(ctx, memberKP.LeafNode.Credential); err != nil {
		return nil, nil, err
	}
	if err := c.reviewProposal(ctx, g, ReviewableProposal{
		Type:   group.ProposalTypeAdd,
		Sender: cloneBytes(c.identity),
		Add: &AddProposalInfo{
			KeyPackage: cloneBytes(memberKeyPackageBytes),
			Identity:   c.credentialIdentity(memberKP.LeafNode.Credential),
		},
	}); err != nil {
		return nil, nil, fmt.Errorf("proposal policy rejected add: %w", err)
	}

	if _, err := g.AddMember(memberKP); err != nil {
		return nil, nil, fmt.Errorf("adding member: %w", err)
	}
	commit, welcome, err2 := c.commitPendingProposals(ctx, g, entry)
	if err2 != nil {
		c.discardUnsavedChanges(g, entry)
		return nil, nil, err2
	}
	c.log(slog.LevelInfo, "member invited", "group", groupHex(groupID), "epoch", g.Epoch().AsUint64(), "identity", c.credentialIdentity(memberKP.LeafNode.Credential))
	return commit, welcome, nil
}

// JoinGroup joins a group from a Welcome message (RFC 9420 §11.2).
//
// The Welcome must have been generated for a KeyPackage produced by a prior
// call to [Client.FreshKeyPackageBytes]. JoinGroup matches the Welcome to the
// most recently generated pending KeyPackage — if no match is found,
// [ErrNoPendingKeyPackage] is returned.
//
// If the Welcome references a resumption or branch PSK (RFC 9420 §8.6, §11.3
// — e.g. a subgroup created via [group.Branch], or a resumption PSK proposed
// with [Client.ProposeResumptionPSK]), use [Client.JoinGroupWithPSKs] instead:
// this method has no way to supply the PSK values the joiner must already
// hold, so it fails with [ErrWelcomePSKNotFound]/[ErrWelcomeMissingPSK] for
// such Welcomes.
//
// The Welcome needs the ratchet_tree extension. For a separately delivered tree, use
// [Client.JoinGroupWithRatchetTree]. Otherwise the join returns [group.ErrRatchetTreeMissing].
func (c *Client) JoinGroup(ctx context.Context, welcomeBytes []byte) ([]byte, error) {
	return c.joinGroupWithPSKs(ctx, welcomeBytes, nil, nil)
}

// JoinGroupWithRatchetTree joins a Welcome whose ratchet tree is delivered separately
// (RFC 9420 §12.4.3.3). The tree bytes use the encoding of the ratchet_tree extension
// and undergo the same validation. See [Client.JoinGroupWithPSKs] for externalPsks,
// which may be nil if the Welcome references no PSKs.
func (c *Client) JoinGroupWithRatchetTree(ctx context.Context, welcomeBytes, ratchetTree []byte, externalPsks map[string][]byte) ([]byte, error) {
	return c.joinGroupWithPSKs(ctx, welcomeBytes, externalPsks, ratchetTree)
}

// JoinGroupWithPSKs joins a group from a Welcome message that references
// resumption or external PSKs (RFC 9420 §8.6 resumption, §11.3 branching).
//
// externalPsks must supply, for each PSK the Welcome references, the value
// the joiner already holds:
//   - Resumption/branch PSKs: keyed by
//     [group.ResumptionPskCacheKey](groupID, epoch) — the joiner must already
//     have participated in that (groupID, epoch), e.g. by having called
//     [Client.Epoch]/kept the old group's storage around, since the value
//     itself is never transmitted in the Welcome.
//   - External PSKs: keyed by the raw psk_id bytes.
//
// See [group.Branch] for constructing a subgroup on the committer side; the
// resulting Welcome's PSK requirements are threaded through automatically by
// [Client.CommitPendingProposals] (via [group.StagedCommit.PskIDs] and
// [group.StagedCommit.RawPskSecret]) — only the joiner side needs this method.
//
// A branch Welcome is checked against the old group held by this Client (RFC 9420 §11.3, §12.4.3.1):
// the old group has to be at the epoch the branch PSK names, and every member of the subgroup has to be a
// member of it. A Welcome refused by those checks returns an error that wraps [group.ErrWelcomeInvalidPSK].
// The Welcome of a reinitialized group returns [ErrReInitJoinUnsupported]; join it with
// [group.JoinFromWelcomeWithOptions] and a [group.ResumptionContext] that carries the ReInit.
func (c *Client) JoinGroupWithPSKs(ctx context.Context, welcomeBytes []byte, externalPsks map[string][]byte) ([]byte, error) {
	return c.joinGroupWithPSKs(ctx, welcomeBytes, externalPsks, nil)
}

func (c *Client) joinGroupWithPSKs(ctx context.Context, welcomeBytes []byte, externalPsks map[string][]byte, ratchetTree []byte) ([]byte, error) {
	c.joinMu.Lock()
	defer c.joinMu.Unlock()
	c.mu.Lock()
	if err := c.checkOpen(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if len(welcomeBytes) == 0 {
		c.mu.Unlock()
		return nil, ErrEmptyWelcome
	}
	if len(c.pendingKPs) == 0 {
		c.mu.Unlock()
		return nil, ErrNoPendingKeyPackage
	}
	// The Welcome is processed on a copy of the pending key packages, without holding mu. joinMu keeps other
	// joins from taking one of them meanwhile, and the match is removed only once the group is stored.
	pendingKPs := make(map[string]*pendingEntry, len(c.pendingKPs))
	maps.Copy(pendingKPs, c.pendingKPs)
	c.mu.Unlock()

	welcome, err := parseWelcomeBytes(welcomeBytes)
	if err != nil {
		return nil, err
	}

	opts := []group.JoinOption{group.WithResumptionContext(c.resumptionContextResolver(ctx))}
	if len(c.extensionHandlers) > 0 {
		// The handlers make their extension types supported for the joiner (RFC 9420 §13.4) and validate the
		// GroupContext before the join succeeds.
		opts = append(opts, group.WithJoinExtensionHandlers(c.extensionHandlers...))
	}
	if len(ratchetTree) > 0 {
		opts = append(opts, group.WithExternalRatchetTree(ratchetTree))
	}
	var joinedGroup *group.Group
	var matchKey string
	var joinMatchErr error
	for key, pe := range pendingKPs {
		g, joinErr := group.JoinFromWelcomeWithOptions(ctx, welcome, pe.kp, pe.kpPriv, externalPsks, opts...)
		if joinErr != nil {
			// Preserve resumption and ratchet tree errors from the matching KeyPackage.
			if joinMatchErr == nil && (errors.Is(joinErr, group.ErrWelcomeInvalidPSK) ||
				errors.Is(joinErr, group.ErrRatchetTreeMissing) || errors.Is(joinErr, group.ErrRatchetTreeUnmarshal) ||
				errors.Is(joinErr, group.ErrTreeHashMismatch) || errors.Is(joinErr, group.ErrExtensionRejected) ||
				errors.Is(joinErr, group.ErrRequiredExtensionMissing) || errors.Is(joinErr, group.ErrGroupInfoUnmarshal)) {
				joinMatchErr = joinErr
			}
			continue
		}
		if err := c.validateGroupMembers(ctx, g); err != nil {
			joinMatchErr = err
			continue
		}
		if err := c.configureGroup(ctx, g); err != nil {
			joinMatchErr = err
			continue
		}
		joinedGroup = g
		matchKey = key
		break
	}
	if joinedGroup == nil {
		if joinMatchErr != nil {
			return nil, joinMatchErr
		}
		return nil, ErrNoPendingKeyPackage
	}
	if err := c.saveNewGroup(ctx, joinedGroup); err != nil {
		return nil, err
	}
	c.mu.Lock()
	delete(c.pendingKPs, matchKey)
	c.mu.Unlock()
	c.log(slog.LevelInfo, "joined group", "group", groupHex(joinedGroup.ID().AsSlice()), "epoch", joinedGroup.Epoch().AsUint64())
	return cloneBytes(joinedGroup.ID().AsSlice()), nil
}

// ProposeAddMember stores an Add proposal locally and returns a signed PublicMessage.
func (c *Client) ProposeAddMember(ctx context.Context, groupID, memberKPBytes []byte) ([]byte, error) {
	if len(memberKPBytes) == 0 {
		return nil, ErrEmptyKeyPackage
	}

	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	memberKP, err := keypackages.UnmarshalKeyPackage(memberKPBytes)
	if err != nil {
		return nil, fmt.Errorf("unmarshaling member key package: %w", err)
	}
	// RFC 9420 §12.1.1, §10.1: refuse an invalid KeyPackage before the policy reviews the proposal.
	if err := group.ValidateAddKeyPackage(memberKP, g.CipherSuite()); err != nil {
		return nil, fmt.Errorf("invalid member key package: %w", err)
	}
	if err := c.validateCredential(ctx, memberKP.LeafNode.Credential); err != nil {
		return nil, err
	}
	if err := c.reviewProposal(ctx, g, ReviewableProposal{
		Type:   group.ProposalTypeAdd,
		Sender: cloneBytes(c.identity),
		Add: &AddProposalInfo{
			KeyPackage: cloneBytes(memberKPBytes),
			Identity:   c.credentialIdentity(memberKP.LeafNode.Credential),
		},
	}); err != nil {
		return nil, fmt.Errorf("proposal policy rejected add: %w", err)
	}
	proposal, err := g.AddMember(memberKP)
	if err != nil {
		return nil, fmt.Errorf("adding member proposal: %w", err)
	}
	msg, err := g.SignProposalAsPublicMessage(proposal, c.sigKey)
	if err != nil {
		return nil, fmt.Errorf("signing add proposal: %w", err)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		return nil, err
	}
	return msg, nil
}

// ProposeRemoveMember stores a Remove proposal locally and returns a signed PublicMessage. It returns
// ErrAmbiguousIdentity when more than one member has memberIdentity; use ProposeRemoveMemberByLeaf then.
func (c *Client) ProposeRemoveMember(ctx context.Context, groupID, memberIdentity []byte) ([]byte, error) {
	return c.proposeRemove(ctx, groupID, c.memberByIdentity(memberIdentity))
}

// ProposeRemoveMemberByLeaf is ProposeRemoveMember for the member at a leaf, the MemberInfo.LeafIndex of
// ListMembers. A later commit can give the leaf of a removed member to a new one, so do not keep the index
// from one epoch to another.
func (c *Client) ProposeRemoveMemberByLeaf(ctx context.Context, groupID []byte, leafIndex uint32) ([]byte, error) {
	return c.proposeRemove(ctx, groupID, memberByLeaf(leafIndex))
}

func (c *Client) proposeRemove(ctx context.Context, groupID []byte, find func(*group.Group) (*group.Member, error)) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	member, err := find(g)
	if err != nil {
		return nil, err
	}
	leafIndex, memberIdentity := member.LeafIndex, c.credentialIdentity(member.Credential)
	if err := c.reviewProposal(ctx, g, ReviewableProposal{
		Type:   group.ProposalTypeRemove,
		Sender: cloneBytes(c.identity),
		Remove: &RemoveProposalInfo{RemovedIndex: uint32(leafIndex), Identity: cloneBytes(memberIdentity)},
	}); err != nil {
		return nil, fmt.Errorf("proposal policy rejected remove: %w", err)
	}
	proposal, err := g.RemoveMember(leafIndex)
	if err != nil {
		return nil, fmt.Errorf("creating remove proposal: %w", err)
	}
	msg, err := g.SignProposalAsPublicMessage(proposal, c.sigKey)
	if err != nil {
		return nil, fmt.Errorf("signing remove proposal: %w", err)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		return nil, err
	}
	return msg, nil
}

// CommitPendingProposals commits all currently stored proposals in one operation.
// Use WithGroupInfoParams to customize the Welcome extensions.
func (c *Client) CommitPendingProposals(ctx context.Context, groupID []byte, opts ...CommitPendingProposalOption) (commit, welcome []byte, err error) {
	cfg := defaultCommitPendingConfig()
	options.Apply(&cfg, opts)

	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, nil, err
	}
	defer entry.mu.Unlock()
	return c.commitPendingProposalsWithConfig(ctx, g, entry, cfg)
}

// ProcessCommit applies a commit from another existing group member.
//
// If the commit removes the local member, the local group state and keys are deleted, and the
// call returns ErrRemovedFromGroup.
func (c *Client) ProcessCommit(ctx context.Context, groupID, commitBytes []byte) error {
	if len(commitBytes) == 0 {
		return ErrEmptyCommit
	}

	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return err
	}
	defer entry.mu.Unlock()
	oldEpoch := g.Epoch().AsUint64()
	c.log(slog.LevelDebug, "processing commit", "group", groupHex(groupID), "epoch", oldEpoch, "bytes", len(commitBytes))
	msg, err := framing.UnmarshalMLSMessage(commitBytes)
	if err != nil {
		c.log(slog.LevelWarn, "processing commit failed: parse error", "group", groupHex(groupID), "error", err)
		return fmt.Errorf("parsing commit message: %w", err)
	}
	var ac *framing.AuthenticatedContent
	var senderLeafIdx treesync.LeafIndex
	if pubMsg, ok := msg.AsPublic(); ok {
		// A member commit without a membership_key to check it against is refused, not passed through
		// (RFC 9420 §6.2).
		var membershipKey *ciphersuite.Secret
		if es := g.EpochSecrets(); es != nil {
			membershipKey = es.MembershipKey
		}
		if err := pubMsg.VerifyMembershipTagWithContext(
			g.CipherSuite(),
			membershipKey,
			g.GroupContext().Marshal(),
		); err != nil {
			c.log(slog.LevelWarn, "processing commit failed: membership tag", "group", groupHex(groupID), "error", err)
			return fmt.Errorf("verifying membership tag: %w", err)
		}
		// The membership tag does not prove who the sender is, and an external commit has none. The
		// signature is checked here too, so the ProposalPolicy never runs on a commit whose
		// sender is not authenticated. Without a policy the group's own check, below, is enough.
		if c.proposalPolicies != nil && pubMsg.Content.ContentType() == framing.ContentTypeCommit {
			if err := g.VerifyPublicMessage(pubMsg); err != nil {
				c.log(slog.LevelWarn, "processing commit failed: verification", "group", groupHex(groupID), "error", err)
				return fmt.Errorf("verifying commit: %w", err)
			}
		}
		ac = &framing.AuthenticatedContent{
			WireFormat:   framing.WireFormatPublicMessage,
			Content:      pubMsg.Content,
			Auth:         pubMsg.Auth,
			GroupContext: g.GroupContext().Marshal(),
		}
		senderLeafIdx = treesync.LeafIndex(pubMsg.Content.Sender.LeafIndex)
	} else if privMsg, ok := msg.AsPrivate(); ok {
		if g.EpochSecrets() == nil || g.EpochSecrets().SenderDataSecret == nil {
			c.log(slog.LevelWarn, "processing private commit failed: missing sender data secret", "group", groupHex(groupID))
			return fmt.Errorf("sender_data_secret not available for private commit")
		}
		if g.SecretTree() == nil {
			c.log(slog.LevelWarn, "processing private commit failed: missing secret tree", "group", groupHex(groupID))
			return fmt.Errorf("secret tree not available for private commit")
		}
		// The sender's signature is checked before the generation is consumed (RFC 9420 §6.1, §9.2).
		ownLeaf := uint32(g.OwnLeafIndex())
		decrypted, err := framing.Decrypt(privMsg, framing.DecryptParams{
			CipherSuite:      g.CipherSuite(),
			SenderDataSecret: g.EpochSecrets().SenderDataSecret,
			SecretTree:       g.SecretTree(),
			VerifySignature:  g.VerifySenderSignature,
			GroupContext:     g.GroupContext().Marshal(),
			OwnLeafIndex:     &ownLeaf,
		})
		if err != nil {
			c.log(slog.LevelWarn, "processing private commit failed: decrypt error", "group", groupHex(groupID), "error", err)
			return fmt.Errorf("decrypting private commit: %w", err)
		}
		ac = decrypted
		ac.WireFormat = framing.WireFormatPrivateMessage
		senderLeafIdx = treesync.LeafIndex(ac.Content.Sender.LeafIndex)
	} else {
		return ErrUnexpectedMessageType
	}
	// Review the proposals carried by value before the commit is applied, so a rejected
	// commit does not advance the epoch or change the stored state.
	if err := c.reviewInlineCommitProposals(ctx, g, ac, senderLeafIdx); err != nil {
		c.log(slog.LevelWarn, "processing commit failed: proposal review", "group", groupHex(groupID), "error", err)
		return err
	}
	if err := g.ProcessReceivedCommitWithContext(ctx, ac, senderLeafIdx, g.MyLeafEncryptionKey()); err != nil {
		if errors.Is(err, group.ErrRemovedFromGroup) {
			return c.removedFromGroup(ctx, groupID, entry, g, oldEpoch)
		}
		c.log(slog.LevelWarn, "processing commit failed: group processing error", "group", groupHex(groupID), "error", err)
		return fmt.Errorf("processing received commit: %w", err)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		c.log(slog.LevelWarn, "processing commit failed: persist error", "group", groupHex(groupID), "error", err)
		return err
	}
	c.log(slog.LevelDebug, "processed commit", "group", groupHex(groupID), "from_epoch", oldEpoch, "to_epoch", g.Epoch().AsUint64())
	return nil
}

// ProcessPublicMessage applies a proposal or commit received as a public MLS message.
func (c *Client) ProcessPublicMessage(ctx context.Context, groupID, messageBytes []byte) error {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return err
	}
	defer entry.mu.Unlock()
	oldEpoch := g.Epoch().AsUint64()
	c.log(slog.LevelDebug, "processing public message", "group", groupHex(groupID), "epoch", oldEpoch, "bytes", len(messageBytes))
	msg, err := framing.UnmarshalMLSMessage(messageBytes)
	if err != nil {
		c.log(slog.LevelWarn, "processing public message failed: parse error", "group", groupHex(groupID), "error", err)
		return fmt.Errorf("parsing public message: %w", err)
	}
	pubMsg, ok := msg.AsPublic()
	if !ok {
		c.log(slog.LevelWarn, "processing public message failed: unexpected type", "group", groupHex(groupID))
		return ErrUnexpectedMessageType
	}
	if pubMsg.Content.ContentType() == framing.ContentTypeCommit {
		// A commit's proposals carried by value are reviewed before the commit is applied, as
		// ProcessCommit does. The message is authenticated first, so the ProposalPolicy never runs
		// on a message that fails verification.
		if err := g.VerifyPublicMessage(pubMsg); err != nil {
			c.log(slog.LevelWarn, "processing public message failed: verification", "group", groupHex(groupID), "error", err)
			return fmt.Errorf("processing public message: %w", err)
		}
		commitAC := &framing.AuthenticatedContent{
			WireFormat:   framing.WireFormatPublicMessage,
			Content:      pubMsg.Content,
			Auth:         pubMsg.Auth,
			GroupContext: g.GroupContext().Marshal(),
		}
		senderLeafIdx := treesync.LeafIndex(pubMsg.Content.Sender.LeafIndex)
		if err := c.reviewInlineCommitProposals(ctx, g, commitAC, senderLeafIdx); err != nil {
			c.log(slog.LevelWarn, "processing public message failed: proposal review", "group", groupHex(groupID), "error", err)
			return err
		}
	}
	stored := len(g.Proposals().Proposals)
	if err := g.ProcessPublicMessageWithContext(ctx, pubMsg); err != nil {
		if errors.Is(err, group.ErrRemovedFromGroup) {
			return c.removedFromGroup(ctx, groupID, entry, g, oldEpoch)
		}
		c.log(slog.LevelWarn, "processing public message failed: group processing error", "group", groupHex(groupID), "error", err)
		return fmt.Errorf("processing public message: %w", err)
	}
	if pubMsg.Content.ContentType() == framing.ContentTypeProposal {
		reviewable, reviewErr := c.reviewableProposalFromPublicMessage(g, pubMsg)
		if reviewErr != nil {
			return reviewErr
		}
		if err := c.reviewProposal(ctx, g, reviewable); err != nil {
			// A copy of a proposal that was already stored, as the ones that this client sends come back, was
			// not stored again, so there is nothing to undo.
			if len(g.Proposals().Proposals) > stored {
				acForRef := &framing.AuthenticatedContent{
					WireFormat: framing.WireFormatPublicMessage,
					Content:    pubMsg.Content,
					Auth:       pubMsg.Auth,
				}
				g.RevokeProposal(group.ComputeProposalRef(acForRef.Marshal(), g.CipherSuite()))
			}
			return fmt.Errorf("proposal policy rejected received proposal: %w", err)
		}
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		c.log(slog.LevelWarn, "processing public message failed: persist error", "group", groupHex(groupID), "error", err)
		return err
	}
	c.log(slog.LevelDebug, "processed public message", "group", groupHex(groupID), "from_epoch", oldEpoch, "to_epoch", g.Epoch().AsUint64())
	return nil
}

// ProposeGroupContextExtensions stores a GroupContextExtensions proposal locally
// and returns a signed PublicMessage (RFC 9420 §12.1.7).
//
// The proposal updates the group's Extensions field in the GroupContext.
// Call Commit to apply it.
func (c *Client) ProposeGroupContextExtensions(ctx context.Context, groupID, extensionsBytes []byte) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()

	// Parse extensions from TLS-encoded Extension vector.
	var extensions []group.Extension
	if len(extensionsBytes) > 0 {
		exts, err := group.ParseExtensions(extensionsBytes)
		if err != nil {
			return nil, fmt.Errorf("unmarshaling extensions: %w", err)
		}
		extensions = exts
	}

	// The extensions are checked as the group checks them at commit time, and RFC 9420 §5.3.1 requires the
	// credentials of an external_senders extension that is added or updated to be validated, so a proposal
	// the group would refuse is not stored.
	if err := group.ValidateGroupContextExtensions(extensions, g.CipherSuite()); err != nil {
		return nil, fmt.Errorf("invalid group context extensions: %w", err)
	}
	if err := c.validateExternalSenderCredentials(ctx, extensions); err != nil {
		return nil, err
	}

	proposal := group.NewGroupContextExtensionsProposal(extensions)
	// Store in the local pending-proposal store so this client's own
	// CommitPendingProposals includes it (SignProposalAsPublicMessage only
	// registers the ProposalRef for by-reference resolution).
	g.Proposals().AddProposal(proposal, g.OwnLeafIndex())
	msg, err := g.SignProposalAsPublicMessage(proposal, c.sigKey)
	if err != nil {
		return nil, fmt.Errorf("signing group context extensions proposal: %w", err)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		return nil, err
	}
	return msg, nil
}

// ProposeResumptionPSK stores a resumption PSK proposal locally and returns
// a signed PublicMessage (RFC 9420 §8.6).
//
// The proposal injects a resumption PSK from a prior epoch into the current
// commit, proving the sender's previous membership and reinforcing FS/PCS.
// The epoch must be one of the two most recent epochs (RFC §8.6 recommendation).
func (c *Client) ProposeResumptionPSK(ctx context.Context, groupID []byte, epoch uint64) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()

	gc := g.GroupContext()
	if gc == nil {
		return nil, fmt.Errorf("group context not available")
	}

	// Generate fresh nonce of length KDF.Nh.
	nonce := make([]byte, g.CipherSuite().HashLength())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generating PSK nonce: %w", err)
	}

	proposal := group.NewResumptionPSKProposal(gc.GroupID.AsSlice(), epoch, nonce)
	// Store locally so this client's own CommitPendingProposals includes it.
	g.Proposals().AddProposal(proposal, g.OwnLeafIndex())
	msg, err := g.SignProposalAsPublicMessage(proposal, c.sigKey)
	if err != nil {
		return nil, fmt.Errorf("signing resumption PSK proposal: %w", err)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		return nil, err
	}
	return msg, nil
}

// ProposeReInit stores a ReInit proposal locally and returns a signed
// PublicMessage (RFC 9420 §12.1.5).
//
// A ReInit proposal restarts the group with new parameters while preserving
// membership via resumption secrets. After committing, the new group is
// created via NewGroupFromReInit.
func (c *Client) ProposeReInit(ctx context.Context, groupID, newGroupID []byte) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()

	gc := g.GroupContext()
	if gc == nil {
		return nil, fmt.Errorf("group context not available")
	}

	proposal := group.NewReInitProposal(
		newGroupID,
		gc.Version,
		gc.CipherSuite,
		gc.Extensions,
	)
	// Store locally so this client's own CommitPendingProposals includes it.
	g.Proposals().AddProposal(proposal, g.OwnLeafIndex())
	msg, err := g.SignProposalAsPublicMessage(proposal, c.sigKey)
	if err != nil {
		return nil, fmt.Errorf("signing reinit proposal: %w", err)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		return nil, err
	}
	return msg, nil
}

// SendMessageOption configures the behavior of a single SendMessage call.
type SendMessageOption func(*sendMessageConfig)

type sendMessageConfig struct {
	aad     []byte
	padding int
}

// WithPadding sets custom padding size for the message.
func WithPadding(size int) SendMessageOption {
	return func(cfg *sendMessageConfig) {
		cfg.padding = size
	}
}

// WithAAD sets authenticated data for the message.
func WithAAD(aad []byte) SendMessageOption {
	return func(cfg *sendMessageConfig) {
		cfg.aad = cloneBytes(aad)
	}
}

// SendMessage encrypts an application message for the given group.
// Use WithAAD for authenticated data, WithPadding for custom padding.
func (c *Client) SendMessage(ctx context.Context, groupID, plaintext []byte, opts ...SendMessageOption) ([]byte, error) {
	cfg := &sendMessageConfig{padding: c.paddingSize}
	options.Apply(cfg, opts)

	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()

	var pm *framing.PrivateMessage
	var err2 error
	if len(cfg.aad) > 0 {
		pm, err2 = g.SendMessage(plaintext, c.sigKey, group.WithAAD(cfg.aad))
	} else {
		pm, err2 = g.SendMessage(plaintext, c.sigKey)
	}
	if err2 != nil {
		return nil, fmt.Errorf("sending message: %w", err2)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		return nil, err
	}
	return framing.NewMLSMessagePrivate(pm).Marshal(), nil
}

// SendMessageWithAAD encrypts an application message with authenticated associated data.
//
// Deprecated: use SendMessage with WithAAD option instead.
func (c *Client) SendMessageWithAAD(ctx context.Context, groupID, plaintext, authenticatedData []byte) ([]byte, error) {
	return c.SendMessage(ctx, groupID, plaintext, WithAAD(authenticatedData))
}

// ReceiveMessage decrypts an application message for the given group.
func (c *Client) ReceiveMessage(ctx context.Context, groupID, ciphertextBytes []byte) (*ReceivedMessage, error) {
	if len(ciphertextBytes) == 0 {
		return nil, ErrEmptyCiphertext
	}

	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	msg, err := framing.UnmarshalMLSMessage(ciphertextBytes)
	if err != nil {
		return nil, fmt.Errorf("parsing ciphertext: %w", err)
	}
	pm, ok := msg.AsPrivate()
	if !ok {
		return nil, ErrUnexpectedMessageType
	}
	plaintext, authenticatedData, senderLeafIdx, err := g.ReceiveApplicationMessage(pm)
	if err != nil {
		return nil, fmt.Errorf("receiving message: %w", err)
	}
	// A late message was sent by the member that had the leaf in its epoch, not by the one that has it now.
	senderCredential, ok := g.CredentialAtEpoch(group.NewGroupEpoch(pm.Epoch), group.LeafNodeIndex(senderLeafIdx))
	if !ok {
		return nil, fmt.Errorf("sender %d not found in epoch %d", senderLeafIdx, pm.Epoch)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		return nil, err
	}
	received := &ReceivedMessage{
		Plaintext:         cloneBytes(plaintext),
		AuthenticatedData: cloneBytes(authenticatedData),
		SenderIdentity:    c.credentialIdentity(senderCredential),
		SenderLeafIdx:     uint32(senderLeafIdx),
		Epoch:             pm.Epoch,
	}
	c.emitEvent(GroupEvent{
		Type:           EventMessageReceived,
		GroupID:        g.ID().AsSlice(),
		Epoch:          received.Epoch,
		MemberIdentity: received.SenderIdentity,
	})
	return received, nil
}

// RemoveMember removes a member by credential identity and returns the commit
// bytes to broadcast (RFC 9420 §12.1.3).
//
// The removed member can no longer decrypt messages after this epoch — this is
// the mechanism for post-compromise security when a device is lost or a member
// is revoked. The commit advances the epoch and ratchets the key material.
//
// The caller cannot remove itself with a commit: a Commit that removes its own committer is invalid
// (RFC 9420 §12.2). Use LeaveGroup to leave the group.
//
// It returns ErrAmbiguousIdentity when more than one member has memberIdentity, for example the devices of one
// user. Use RemoveMemberByLeaf to choose one.
func (c *Client) RemoveMember(ctx context.Context, groupID, memberIdentity []byte) ([]byte, error) {
	return c.removeMember(ctx, groupID, c.memberByIdentity(memberIdentity))
}

// RemoveMemberByLeaf is RemoveMember for the member at a leaf, the MemberInfo.LeafIndex of ListMembers. A later
// commit can give the leaf of a removed member to a new one, so do not keep the index from one epoch to another.
func (c *Client) RemoveMemberByLeaf(ctx context.Context, groupID []byte, leafIndex uint32) ([]byte, error) {
	return c.removeMember(ctx, groupID, memberByLeaf(leafIndex))
}

func (c *Client) removeMember(ctx context.Context, groupID []byte, find func(*group.Group) (*group.Member, error)) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	member, err := find(g)
	if err != nil {
		return nil, err
	}
	leafIndex, memberIdentity := member.LeafIndex, c.credentialIdentity(member.Credential)
	// The check runs before the proposal is stored, so no Remove of the caller stays pending and blocks
	// the next commit of this member.
	if leafIndex == g.OwnLeafIndex() {
		return nil, fmt.Errorf("removing the caller with a commit: %w (use LeaveGroup)", group.ErrInvalidProposal)
	}
	if err := c.reviewProposal(ctx, g, ReviewableProposal{
		Type:   group.ProposalTypeRemove,
		Sender: cloneBytes(c.identity),
		Remove: &RemoveProposalInfo{RemovedIndex: uint32(leafIndex), Identity: cloneBytes(memberIdentity)},
	}); err != nil {
		return nil, fmt.Errorf("proposal policy rejected remove: %w", err)
	}
	if _, err := g.RemoveMember(leafIndex); err != nil {
		return nil, fmt.Errorf("creating remove proposal: %w", err)
	}
	commit, err := c.commitCurrentState(ctx, g, entry, "creating remove commit")
	if err != nil {
		c.discardUnsavedChanges(g, entry)
		return nil, err
	}
	c.log(slog.LevelInfo, "member removed", "group", groupHex(g.ID().AsSlice()), "epoch", g.Epoch().AsUint64(), "identity", memberIdentity)
	c.emitEvent(GroupEvent{Type: EventMemberRemoved, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64(), MemberIdentity: memberIdentity})
	c.emitEvent(GroupEvent{Type: EventEpochAdvanced, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64()})
	return commit, nil
}

// SelfUpdate rotates the local member's leaf encryption key and returns the
// commit bytes to broadcast. The rotation travels in the UpdatePath of a commit
// with no proposals (RFC 9420 §12.4): an Update sent by value is not valid in a
// commit (RFC 9420 §12.2).
//
// A self-update is the primary mechanism for post-compromise security: it
// replaces the member's HPKE encryption key in the ratchet tree, forcing a
// new UpdatePath derivation that other members cannot derive from old state.
// Applications should call SelfUpdate periodically or after suspected compromise.
func (c *Client) SelfUpdate(ctx context.Context, groupID []byte) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	commit, err := c.commitCurrentState(ctx, g, entry, "creating self-update commit")
	if err != nil {
		return nil, err
	}
	c.log(slog.LevelInfo, "self update committed", "group", groupHex(g.ID().AsSlice()), "epoch", g.Epoch().AsUint64())
	c.emitEvent(GroupEvent{Type: EventSelfUpdated, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64(), MemberIdentity: cloneBytes(c.identity)})
	c.emitEvent(GroupEvent{Type: EventEpochAdvanced, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64()})
	return commit, nil
}

// LeaveGroup leaves the group and returns a signed PublicMessage that carries a Remove proposal for the
// caller's own leaf (RFC 9420 §12.1.3). The proposal must be delivered to the remaining group members via
// the Delivery Service. Another member removes the caller by committing it (for example with
// CommitPendingProposals). That Commit advances the epoch, so the caller stays a member until then. A
// member cannot commit its own removal: a Commit that removes its committer is invalid (RFC 9420 §12.2).
//
// Breaking change: earlier versions returned a Commit that removed the caller and advanced the
// epoch. LeaveGroup now returns a Remove proposal, so callers must deliver it and wait for another member
// to commit it.
//
// After the proposal is created, the local group state is deleted. The leaf HPKE keys and the signature
// key of the group are deleted too when the KeyStore implements group.LeafKeyDeleter.
//
// If the local state cannot be deleted, LeaveGroup returns the proposal together with an error that wraps
// the store error. The proposal must still be delivered, and the group is no longer usable through this
// Client in either case.
func (c *Client) LeaveGroup(ctx context.Context, groupID []byte) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	// The leaver does not commit its own removal (RFC 9420 §12.2). It signs a Remove proposal for its own
	// leaf, which another member commits. The epoch does not change here, so no epoch event is emitted.
	proposal, err := g.RemoveMember(g.OwnLeafIndex())
	if err != nil {
		return nil, fmt.Errorf("creating self-remove proposal: %w", err)
	}
	msg, err := g.SignProposalAsPublicMessage(proposal, c.sigKey)
	if err != nil {
		return nil, fmt.Errorf("signing self-remove proposal: %w", err)
	}

	// Delete local state now that the proposal has been signed. The proposal is returned even when the
	// deletion fails: the remaining members still need it, and it cannot be created again.
	forgetErr := c.forgetGroup(ctx, groupID, entry)
	if forgetErr != nil {
		c.log(slog.LevelWarn, "left group: deleting local state failed", "group", groupHex(groupID), "error", forgetErr)
	} else {
		c.log(slog.LevelInfo, "left group: remove proposal created", "group", groupHex(groupID), "epoch", g.Epoch().AsUint64())
	}
	if forgetErr != nil {
		return msg, fmt.Errorf("leaving group: %w", forgetErr)
	}
	return msg, nil
}

// Epoch returns the current epoch number of the group.
func (c *Client) Epoch(ctx context.Context, groupID []byte) (uint64, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return 0, err
	}
	defer entry.mu.Unlock()
	return g.Epoch().AsUint64(), nil
}

// OwnLeafIndex returns the caller's leaf index in the ratchet tree for the given group.
func (c *Client) OwnLeafIndex(ctx context.Context, groupID []byte) (uint32, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return 0, err
	}
	defer entry.mu.Unlock()
	return uint32(g.OwnLeafIndex()), nil
}

// CancelPendingProposals discards all locally stored proposals without committing them.
// This is useful when the application decides to abort a batch of membership changes.
func (c *Client) CancelPendingProposals(ctx context.Context, groupID []byte) error {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return err
	}
	defer entry.mu.Unlock()
	g.ClearProposals()
	return c.persistGroup(ctx, g, entry)
}

// RevokeProposals removes pending proposals identified by their ProposalRef
// (RFC 9420 §12.4). Idempotent: refs that aren't found are silently skipped.
// A ProposalRef is a public hash, not secret material, so it's safe to pass
// around and log.
func (c *Client) RevokeProposals(ctx context.Context, groupID []byte, refs [][]byte) error {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return err
	}
	defer entry.mu.Unlock()

	var removed int
	for _, ref := range refs {
		if len(ref) == 0 {
			continue
		}
		if g.RevokeProposal(ref) {
			removed++
		}
	}
	c.log(slog.LevelDebug, "revoked in-flight proposals",
		"group", groupHex(groupID), "requested", len(refs), "removed", removed)
	return c.persistGroup(ctx, g, entry)
}

// ListMembers returns all active members in the group.
func (c *Client) ListMembers(ctx context.Context, groupID []byte) ([]MemberInfo, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	members := g.GetMembers()
	out := make([]MemberInfo, 0, len(members))
	for _, member := range members {
		out = append(out, c.memberInfoFromGroup(g, member))
	}
	return out, nil
}

// Export derives exporter secret material for the current epoch using the
// MLS-Exporter (RFC 9420 §8.5).
//
// The exporter allows applications to derive shared secrets from the group's
// epoch secret for use outside of MLS — for example, to key a DTLS session,
// derive an application-layer MAC key, or negotiate a sub-protocol.
// Different (label, context) pairs produce independent secrets.
func (c *Client) Export(ctx context.Context, groupID []byte, label string, exportContext []byte, length int) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	secret, err := g.Export(label, exportContext, length)
	if err != nil {
		return nil, fmt.Errorf("exporting secret: %w", err)
	}
	return cloneBytes(secret), nil
}

// EpochAuthenticator returns the epoch authenticator for the current epoch
// (RFC 9420 §8.2).
//
// The epoch authenticator is a per-epoch shared secret that can be used to
// verify that two group members are in the same epoch — for example, by
// displaying a safety number or feeding it into a channel binding protocol.
// It changes with every commit.
func (c *Client) EpochAuthenticator(ctx context.Context, groupID []byte) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	return cloneBytes(g.EpochAuthenticator()), nil
}

// ResumptionPSK returns the resumption secret for groupID's current epoch,
// together with the cache key a joiner passes to [Client.JoinGroupWithPSKs]
// to resolve it.
//
// This is the piece [Client.JoinGroupWithPSKs] cannot derive on its own: RFC
// 9420 never transmits a resumption/branch PSK value over the wire — a
// member proves participation in a prior epoch by already holding its
// resumption_secret. Use this on a client that IS (or recently was) a member
// of oldGroupID, before calling JoinGroupWithPSKs on the Welcome for the new
// group (see [group.Branch] / [Client.Branch] for RFC §11.3 subgroup
// branching, or [Client.ProposeResumptionPSK] for §8.6 usage=application).
func (c *Client) ResumptionPSK(ctx context.Context, groupID []byte) (key string, secret []byte, err error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return "", nil, err
	}
	defer entry.mu.Unlock()
	if g.EpochSecrets() == nil || g.EpochSecrets().ResumptionSecret == nil {
		return "", nil, fmt.Errorf("resumption secret not available")
	}
	gc := g.GroupContext()
	key = group.ResumptionPskCacheKey(gc.GroupID.AsSlice(), gc.Epoch.AsUint64())
	secret = append([]byte(nil), g.EpochSecrets().ResumptionSecret.AsSlice()...)
	return key, secret, nil
}

// Branch creates a new subgroup from groupID with a fresh identity for this
// Client, per RFC 9420 §11.3, and immediately commits its first epoch.
//
// otherMemberKPBytes are the marshaled KeyPackages of the other subgroup
// members (RFC §11.3 step 1: fetch a new KeyPackage per member); each MUST
// correspond to a current member of groupID — RFC §11.3 requires the
// receiving clients to verify this via LeafNode credential matching, which
// happens on the joining side (JoinGroupWithPSKs → validateGroupMembers), not
// here. version and cipher_suite are inherited from groupID's group, matching
// the RFC's constraint that a subgroup share them with its parent.
//
// Returns the new group's ID plus the commit and Welcome bytes for the other
// members (Welcome is nil if otherMemberKPBytes is empty). Those members
// join via [Client.JoinGroupWithPSKs] — see [Client.ResumptionPSK] for how
// they obtain the PSK value that call requires.
//
// If the Client is closed while the commit is being built, Branch returns
// ErrClientClosed and does not register the new group with the Client.
func (c *Client) Branch(ctx context.Context, groupID []byte, otherMemberKPBytes [][]byte) (newGroupID, commit, welcome []byte, err error) {
	entry, oldGroup, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, nil, nil, err
	}
	// oldGroup can be the group cached in entry (CacheAlways), and other operations
	// mutate that group under entry.mu. The branch is derived from it while the entry
	// is still locked. The commit below works only on the new group.
	branchGroup, err := c.deriveBranchLocked(ctx, oldGroup, otherMemberKPBytes)
	entry.mu.Unlock()
	if err != nil {
		return nil, nil, nil, err
	}

	branchEntry := &groupEntry{}
	commit, welcome, err = c.commitPendingProposals(ctx, branchGroup, branchEntry)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("committing branch: %w", err)
	}

	// c.mu was released while the commit was built, so Close may have run since
	// the first check and set groupEntries to nil. Revalidate before writing. The
	// caller gets ErrClientClosed and no group ID; state that
	// commitPendingProposals already saved to the store is not rolled back.
	c.mu.Lock()
	if err := c.checkOpen(); err != nil {
		c.mu.Unlock()
		return nil, nil, nil, err
	}
	c.groupEntries[groupCacheKey(branchGroup.ID())] = branchEntry
	c.mu.Unlock()

	c.log(slog.LevelInfo, "group branched", "old_group", groupHex(groupID), "new_group", groupHex(branchGroup.ID().AsSlice()), "members", len(otherMemberKPBytes)+1)
	return cloneBytes(branchGroup.ID().AsSlice()), commit, welcome, nil
}

// deriveBranchLocked validates the KeyPackages of the other members and derives the
// branch group from oldGroup. The caller must hold the entry lock of oldGroup.
func (c *Client) deriveBranchLocked(ctx context.Context, oldGroup *group.Group, otherMemberKPBytes [][]byte) (*group.Group, error) {
	otherMembers := make([]*keypackages.KeyPackage, len(otherMemberKPBytes))
	for i, kpBytes := range otherMemberKPBytes {
		kp, err := keypackages.UnmarshalKeyPackage(kpBytes)
		if err != nil {
			return nil, fmt.Errorf("unmarshaling member %d key package: %w", i, err)
		}
		if err := c.validateCredential(ctx, kp.LeafNode.Credential); err != nil {
			return nil, fmt.Errorf("member %d: %w", i, err)
		}
		otherMembers[i] = kp
	}

	ownKP, ownPrivKeys, err := keypackages.Generate(c.credWithKey, c.cs)
	if err != nil {
		return nil, fmt.Errorf("generating own branch key package: %w", err)
	}

	branchGroup, err := group.Branch(oldGroup, ownKP, ownPrivKeys, otherMembers)
	if err != nil {
		return nil, fmt.Errorf("branching group: %w", err)
	}
	if err := c.configureGroup(ctx, branchGroup); err != nil {
		return nil, err
	}
	return branchGroup, nil
}

// GroupInfo returns a signed GroupInfo structure encoded as MLSMessage bytes
// (RFC 9420 §12.4.3).
//
// GroupInfo is required for External Joins (§12.4.3.2) and can optionally
// carry the full ratchet tree (§12.4.3.3) to avoid the joiner needing to
// reconstruct it from the Delivery Service. Pass the bytes out-of-band to
// a joiner who will call [Client.ExternalJoin].
func (c *Client) GroupInfo(ctx context.Context, groupID []byte) ([]byte, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	gi, err := g.GetGroupInfo(c.sigKey)
	if err != nil {
		return nil, fmt.Errorf("building group info: %w", err)
	}
	return gi.Marshal(), nil
}

// ExternalJoin performs an External Commit to join a group without a Welcome
// (RFC 9420 §12.4.3.2).
//
// An external joiner uses the ExternalPub HPKE key from the GroupInfo to inject
// fresh entropy into the key schedule without knowing any existing member's
// private keys. The returned commit bytes must be broadcast to all current
// members so they can process the new epoch.
func (c *Client) ExternalJoin(ctx context.Context, groupInfoBytes []byte) (groupID, commit []byte, err error) {
	if err := c.checkOpenCtx(ctx); err != nil {
		return nil, nil, err
	}
	if len(groupInfoBytes) == 0 {
		return nil, nil, ErrEmptyGroupInfo
	}
	groupInfo, err := group.UnmarshalGroupInfo(groupInfoBytes)
	if err != nil {
		return nil, nil, fmt.Errorf("unmarshaling group info: %w", err)
	}
	var opts []group.JoinOption
	if len(c.extensionHandlers) > 0 {
		// As for a Welcome, the handlers make their extension types supported for the joiner (RFC 9420 §13.4)
		// and validate the GroupContext before the Commit is built.
		opts = append(opts, group.WithJoinExtensionHandlers(c.extensionHandlers...))
	}
	g, staged, err := group.ExternalCommitWithOptions(
		ctx,
		groupInfo,
		groupInfo.GroupContext.CipherSuite,
		c.sigKey,
		c.sigKey.PublicKey(),
		nil,
		c.credWithKey.Credential,
		opts...,
	)
	if err != nil {
		return nil, nil, fmt.Errorf("creating external commit: %w", err)
	}
	if err := c.validateGroupMembers(ctx, g); err != nil {
		return nil, nil, err
	}
	if err := c.configureGroup(ctx, g); err != nil {
		return nil, nil, err
	}
	if err := c.saveNewGroup(ctx, g); err != nil {
		return nil, nil, err
	}
	c.emitEvent(GroupEvent{Type: EventEpochAdvanced, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64()})
	pm := &framing.PublicMessage{
		Content: staged.AuthenticatedContent().Content,
		Auth:    staged.AuthenticatedContent().Auth,
	}
	return cloneBytes(g.ID().AsSlice()), framing.NewMLSMessagePublic(pm).Marshal(), nil
}

// Close releases all resources held by the Client.
// After Close, the Client must not be used.
//
// Close waits for any outstanding PendingCommitHandles to be resolved via
// ConfirmPendingCommit or DiscardPendingCommit, and for the store writes that are
// in progress, before closing the underlying store. Operations that have not
// reached the store yet fail with ErrClientClosed, and no write starts after the
// store is closed. Close must not be called from inside a method of the
// store, because it waits for the store write that is running.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.pendingKPs = nil
	c.groupEntries = nil
	c.mu.Unlock()

	c.eventsMu.Lock()
	c.events = nil
	c.eventsMu.Unlock()

	// Confirm and Discard still run once closed is set, and Confirm persists the group it
	// resolves, so the handles are waited for before the write gate is closed. Confirm and
	// Discard acquire entry.mu and call Done() without holding c.mu.
	c.pendingHandles.Wait()

	// Setting storeClosed under the write lock waits for the writes in progress. A write that
	// starts later sees storeClosed and fails, so nothing reaches the store after it is closed.
	c.storeMu.Lock()
	c.storeClosed = true
	c.storeMu.Unlock()

	if c.store == nil {
		return nil
	}
	return c.store.Close()
}

// errStateGroupMismatch reports that the store returned the state of another group for the requested
// group ID. It is not ErrGroupNotFound: the entry holds a state, just not this group's.
var errStateGroupMismatch = errors.New("stored group state belongs to another group")

// errSenderGenerationRewind reports that a save would move the sender generation of the own leaf backwards
// within an epoch, which would reuse a key and nonce pair (RFC 9420 §9.2). persistGroup refuses such a save.
var errSenderGenerationRewind = errors.New("sender generation would move backwards")

// loadGroupEntry loads group state from storage (or the in-memory cache).
// Must be called with entry.mu held.
func (c *Client) loadGroupEntry(ctx context.Context, groupIDBytes []byte, entry *groupEntry) (*group.Group, error) {
	if len(groupIDBytes) == 0 {
		return nil, ErrEmptyGroupID
	}
	if c.cacheStrategy == CacheAlways && entry.group != nil {
		if err := c.configureGroup(ctx, entry.group); err != nil {
			return nil, fmt.Errorf("loading group %x: %w", groupIDBytes, err)
		}
		return entry.group, nil
	}
	groupID := group.NewGroupID(cloneBytes(groupIDBytes))
	state, err := c.store.LoadGroupState(ctx, groupID)
	if err != nil {
		if isGroupStateNotFound(err) {
			return nil, ErrGroupNotFound
		}
		return nil, fmt.Errorf("loading group state: %w", err)
	}
	g, err := group.UnmarshalGroupState(state)
	if err != nil {
		return nil, fmt.Errorf("unmarshaling group state: %w", err)
	}
	// A store can hand back the state of another group under this group's key. The state
	// carries its own group ID, so a mismatch is refused before any operation runs on the wrong group.
	if !bytes.Equal(g.ID().AsSlice(), groupIDBytes) {
		return nil, fmt.Errorf("%w: stored state is for group %x, requested group %x",
			errStateGroupMismatch, g.ID().AsSlice(), groupIDBytes)
	}
	// The settings are not part of the stored state, so they are applied again on every load. A state whose
	// GroupContext the extension handlers refuse is not used.
	if err := c.configureGroup(ctx, g); err != nil {
		return nil, fmt.Errorf("loading group %x: %w", groupIDBytes, err)
	}
	if c.cacheStrategy == CacheAlways {
		entry.group = g
	}
	return g, nil
}

// configureGroup applies the Client's group settings to g: the padding size, the external resync policy, the
// credential validator and the application extension handlers. None of them is part of the stored state, so it
// runs every time the Client creates, joins, branches or loads a group. It fails when the handlers refuse g's
// GroupContext.
func (c *Client) configureGroup(ctx context.Context, g *group.Group) error {
	g.SetPaddingSize(c.paddingSize)
	g.SetExternalResyncPolicy(c.resyncPolicy)
	g.SetCredentialValidator(c.groupCredentialValidator())
	return g.SetExtensionHandlers(ctx, c.extensionHandlers...)
}

// clientCredentialValidator gives the group the Client's credential checks: the validator of
// WithCredentialValidator and the handlers of WithCredentialHandler. With it the group checks the credentials
// the Client does not see itself, such as an Add or an external_senders extension received by reference.
type clientCredentialValidator struct {
	c *Client
}

func (v clientCredentialValidator) ValidateCredential(ctx context.Context, cred *credentials.Credential) error {
	return v.c.validateCredential(ctx, cred)
}

// clientCredentialUpdateValidator also forwards the successor check of a replaced credential to the
// validator of WithCredentialValidator, which implements group.CredentialUpdateValidator.
type clientCredentialUpdateValidator struct {
	clientCredentialValidator
	update group.CredentialUpdateValidator
}

func (v clientCredentialUpdateValidator) ValidateCredentialUpdate(ctx context.Context, oldCred, newCred *credentials.Credential) error {
	return v.update.ValidateCredentialUpdate(ctx, oldCred, newCred)
}

// groupCredentialValidator returns the validator configureGroup gives a group. When the validator of
// WithCredentialValidator implements group.CredentialUpdateValidator, the group uses it to decide whether a
// member's new credential is a valid successor of its current one; otherwise the group applies its default
// rule, which accepts only a credential for the same participant.
func (c *Client) groupCredentialValidator() group.CredentialValidator {
	base := clientCredentialValidator{c: c}
	if uv, ok := c.validator.(group.CredentialUpdateValidator); ok {
		return clientCredentialUpdateValidator{clientCredentialValidator: base, update: uv}
	}
	return base
}

// lockGroup locks the entry for groupID and loads its group. Every operation that
// needs an existing group calls it, reads and writes alike, so there is one
// registration rule: an entry is added to c.groupEntries only after the group has
// been loaded. An unknown, empty or otherwise unloadable group ID returns the load
// error and leaves the map unchanged, so arbitrary IDs cannot grow it.
// On success the caller must unlock the returned entry.
//
// If Close runs while the group is being loaded, lockGroup returns
// ErrClientClosed and no state, as Branch does for the same race.
func (c *Client) lockGroup(ctx context.Context, groupID []byte) (*groupEntry, *group.Group, error) {
	cacheKey := groupCacheKeyBytes(groupID)
	c.mu.Lock()
	if err := c.checkOpen(); err != nil {
		c.mu.Unlock()
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return nil, nil, err
	}
	if len(groupID) == 0 {
		c.mu.Unlock()
		return nil, nil, ErrEmptyGroupID
	}
	entry, ok := c.groupEntries[cacheKey]
	c.mu.Unlock()

	if ok {
		entry.mu.Lock()
		return c.loadLockedGroup(ctx, groupID, entry)
	}

	// No entry is registered. Load the group into a private entry that is locked
	// before any other goroutine can see it, and register it only if the load
	// succeeded.
	probe := &groupEntry{}
	probe.mu.Lock()
	g, err := c.loadGroupEntry(ctx, groupID, probe)
	if err != nil {
		probe.mu.Unlock()
		return nil, nil, err
	}

	c.mu.Lock()
	// Close may have run while the group was loaded. A closed Client has no entry
	// map to register in, and it must not hand out state loaded after Close.
	if c.closed {
		c.mu.Unlock()
		probe.mu.Unlock()
		return nil, nil, ErrClientClosed
	}
	existing, registered := c.groupEntries[cacheKey]
	if !registered {
		c.groupEntries[cacheKey] = probe
	}
	c.mu.Unlock()
	if !registered {
		return probe, g, nil
	}

	// Another operation registered an entry for this group while it was being
	// loaded. Use that entry so that operations on the group stay serialized.
	probe.mu.Unlock()
	existing.mu.Lock()
	return c.loadLockedGroup(ctx, groupID, existing)
}

// loadLockedGroup loads the group of entry, whose mutex the caller already holds.
// If Close ran during the load, it releases the entry and returns ErrClientClosed.
// The result is never a success on a closed Client.
func (c *Client) loadLockedGroup(ctx context.Context, groupID []byte, entry *groupEntry) (*groupEntry, *group.Group, error) {
	// An entry whose group was left or removed is gone, even if a stale pointer still reaches it.
	if entry.forgotten {
		entry.mu.Unlock()
		return nil, nil, ErrGroupNotFound
	}
	g, err := c.loadGroupEntry(ctx, groupID, entry)
	if err != nil {
		entry.mu.Unlock()
		return nil, nil, err
	}
	if c.isClosed() {
		entry.mu.Unlock()
		return nil, nil, ErrClientClosed
	}

	return entry, g, nil
}

// isClosed reports whether Close has run. It takes c.mu.
func (c *Client) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// persistGroup marshals and saves group state, and updates the in-memory cache.
// It is called with entry.mu held. For a group that is being created (CreateGroup,
// CreateGroupWithExtensions, JoinGroup, ExternalJoin) the entry is registered and
// locked by saveNewGroup first, so the call is still per-group. c.mu is not held.
//
// The group state is saved on every call. The signature key is written once per entry, and the
// leaf key only when it differs from the one the entry last wrote, so an operation that does not
// change the keys does not rewrite them.
//
// Under CacheAlways the cached group is the one the caller has just changed. When the save fails, that change
// is not in the store, so the cache entry is dropped and the next operation loads the last saved state.
// A group with a staged commit is the one its PendingCommitHandle resolves, so it stays cached. Dropping it would
// let other operations work on a reloaded copy, and a later Discard would then save the old copy over their
// changes.
func (c *Client) persistGroup(ctx context.Context, g *group.Group, entry *groupEntry) error {
	err := c.saveGroupState(ctx, g, entry)
	if err != nil {
		c.discardUnsavedChanges(g, entry)
	}
	return err
}

// discardUnsavedChanges drops the cached group under CacheAlways, so the next operation loads the last saved
// state. It is called when an operation fails after changing the cached group: a save that failed, or an
// InviteMember or RemoveMember whose commit failed after its proposal was stored, which a later commit would
// otherwise apply. A group with a staged commit stays cached (see persistGroup).
func (c *Client) discardUnsavedChanges(g *group.Group, entry *groupEntry) {
	if c.cacheStrategy == CacheAlways && g.State() != group.StatePendingCommit {
		entry.group = nil
	}
}

// saveGroupState writes the state of g to the store, and the keys of entry when they differ from the ones it
// last stored. It is the storage half of persistGroup, which handles the cache when the save fails.
func (c *Client) saveGroupState(ctx context.Context, g *group.Group, entry *groupEntry) error {
	state, err := g.MarshalState()
	if err != nil {
		return fmt.Errorf("marshaling group state: %w", err)
	}
	// The whole save runs under the write gate (see storeMu), so Close waits for it, and it is refused once the store is closed.
	c.storeMu.RLock()
	defer c.storeMu.RUnlock()
	if c.storeClosed {
		return ErrClientClosed
	}
	groupID := g.ID()
	// The sender generation of the own leaf never moves backwards within an epoch (RFC 9420 §9.2). A save that
	// would write a lower one than this entry last stored is refused before anything is written, so a stale
	// snapshot cannot make a generation that was already used available again.
	leafIndex := g.OwnLeafIndex()
	sender := senderGeneration{
		known: true,
		epoch: g.Epoch().AsUint64(),
		leaf:  leafIndex,
		seq:   g.SecretTree().SequenceNumber(uint32(leafIndex)),
	}
	if prev := entry.storedSender; prev.known && prev.epoch == sender.epoch && prev.leaf == sender.leaf && sender.seq < prev.seq {
		return fmt.Errorf("%w: epoch %d, leaf %d: stored sequence number %d, save would write %d",
			errSenderGenerationRewind, sender.epoch, sender.leaf, prev.seq, sender.seq)
	}
	// The keys are written first and the state last. The state is the commit point of the epoch: a save that fails part
	// way leaves the stored epoch where it was, and the state is never saved ahead of the keys it needs. The
	// entry records a key once the store has accepted it, and the sender generation only together with the state.
	if !entry.sigKeyStored {
		if err := c.store.StoreSignatureKey(ctx, groupID, c.sigKey); err != nil {
			return fmt.Errorf("saving signature key: %w", err)
		}
		entry.sigKeyStored = true
	}
	leafKey := g.MyLeafEncryptionKey()
	if len(leafKey) > 0 && (entry.storedLeafIndex != leafIndex || !bytes.Equal(entry.storedLeafKey, leafKey)) {
		if err := c.store.StoreLeafEncryptionKey(ctx, groupID, leafIndex, leafKey); err != nil {
			return fmt.Errorf("saving leaf encryption key: %w", err)
		}
		entry.storedLeafIndex = leafIndex
		entry.storedLeafKey = cloneBytes(leafKey)
	}
	if err := c.store.SaveGroupState(ctx, groupID, state); err != nil {
		return fmt.Errorf("saving group state: %w", err)
	}
	entry.storedSender = sender
	if c.cacheStrategy == CacheAlways {
		entry.group = g
	}
	return nil
}

// checkOpenCtx returns ErrClientClosed once Close has started, or the error of ctx when it is done. It takes mu only
// for that check, so the callers can run their cryptographic work without holding it.
func (c *Client) checkOpenCtx(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkOpen(); err != nil {
		return err
	}
	return ctx.Err()
}

// saveNewGroup stores g, the group of a new entry, and registers the entry. The entry is registered and locked
// before the save, so Close either refuses the group or waits for the write, and no operation reaches the group
// before it is stored. If the save fails, the entry is removed again and the one it replaced, if any, is restored.
//
// A group that already uses g's ID is an error (ErrGroupExists) instead of being replaced: RFC 9420 §12.4.3
// requires a new member, joining by Welcome or by external Commit, to verify that group_id is unique among the
// groups it participates in. A forgotten entry does not count: it is a group this Client left whose cleanup did
// not finish, and its stale stored state, if any, is overwritten.
func (c *Client) saveNewGroup(ctx context.Context, g *group.Group) error {
	key := groupCacheKeyBytes(g.ID().AsSlice())
	entry := &groupEntry{}
	entry.mu.Lock()
	defer entry.mu.Unlock()

	c.mu.Lock()
	if err := c.checkOpen(); err != nil {
		c.mu.Unlock()
		return err
	}
	replaced := c.groupEntries[key]
	c.mu.Unlock()

	if replaced != nil {
		// entry is not registered yet, so no other operation can wait on its mutex while holding replaced.mu.
		replaced.mu.Lock()
		forgotten := replaced.forgotten
		replaced.mu.Unlock()
		if !forgotten {
			return ErrGroupExists
		}
	} else if err := c.checkGroupIDFree(ctx, g.ID()); err != nil {
		return err
	}

	c.mu.Lock()
	if err := c.checkOpen(); err != nil {
		c.mu.Unlock()
		return err
	}
	// Another operation may have registered the ID meanwhile (a concurrent create or join). A forgotten entry that
	// left the map in the meantime had its state deleted, so the ID is still free.
	if current := c.groupEntries[key]; current != nil && current != replaced {
		c.mu.Unlock()
		return ErrGroupExists
	}
	c.groupEntries[key] = entry
	c.mu.Unlock()

	if err := c.persistGroup(ctx, g, entry); err != nil {
		c.mu.Lock()
		// Close may have dropped the map, and then the entry is not there to remove. A nil map never matches.
		if c.groupEntries[key] == entry {
			if replaced != nil {
				c.groupEntries[key] = replaced
			} else {
				delete(c.groupEntries, key)
			}
		}
		c.mu.Unlock()
		return err
	}
	return nil
}

// errStoreNotFoundContract explains why a group ID could not be shown to be free.
const errStoreNotFoundContract = "checking group ID (the store must report a missing group with group.ErrGroupStateNotFound)"

// checkGroupIDFree returns ErrGroupExists when the store already holds a state for groupID. With CacheNone the
// entry map does not list every group, so the store is the record of the groups this Client participates in.
func (c *Client) checkGroupIDFree(ctx context.Context, groupID *group.ID) error {
	state, err := c.store.LoadGroupState(ctx, groupID)
	switch {
	case err == nil && len(state) > 0:
		return ErrGroupExists
	case err == nil:
		// No state and no error: the store does not follow the not-found contract.
		return fmt.Errorf("%s: store returned an empty state without an error", errStoreNotFoundContract)
	case isGroupStateNotFound(err):
		return nil
	default:
		// Fail closed: without a clear "not found", the group ID cannot be shown to be free.
		return fmt.Errorf("%s: %w", errStoreNotFoundContract, err)
	}
}

// resumptionContextResolver resolves the old group named by a branch Welcome among the groups this Client
// participates in (RFC 9420 §12.4.3.1).
func (c *Client) resumptionContextResolver(ctx context.Context) group.ResumptionContextResolver {
	return func(groupID []byte, epoch uint64, usage schedule.ResumptionPSKUsage) (*group.ResumptionContext, error) {
		// The stored group state does not keep the proposals of its last Commit, so the ReInit that a reinit
		// Welcome is checked against cannot be read back: joining a reinitialized group through the Client is
		// not supported.
		if usage == schedule.ResumptionUsageReinit {
			return nil, ErrReInitJoinUnsupported
		}
		entry, old, err := c.lockGroup(ctx, groupID)
		if err != nil {
			return nil, fmt.Errorf("loading the old group %x: %w", groupID, err)
		}
		defer entry.mu.Unlock()
		// Membership is checked at the epoch the PSK names (RFC 9420 §11.3).
		if old.Epoch().AsUint64() != epoch {
			return nil, fmt.Errorf("the old group %x is at epoch %d, the PSK names epoch %d", groupID, old.Epoch().AsUint64(), epoch)
		}
		return group.NewResumptionContext(old), nil
	}
}

func parseWelcomeBytes(data []byte) (*group.Welcome, error) {
	if len(data) == 0 {
		return nil, ErrEmptyWelcome
	}
	msg, err := framing.UnmarshalMLSMessage(data)
	if err == nil {
		if len(msg.Welcome) == 0 {
			return nil, ErrUnexpectedMessageType
		}
		welcome, err := group.UnmarshalWelcome(msg.Welcome)
		if err != nil {
			return nil, fmt.Errorf("unmarshaling welcome: %w", err)
		}
		return welcome, nil
	}
	welcome, rawErr := group.UnmarshalWelcome(data)
	if rawErr != nil {
		return nil, fmt.Errorf("unmarshaling welcome: %w", rawErr)
	}
	return welcome, nil
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func keyPackageFingerprint(kpBytes []byte) string {
	sum := sha256.Sum256(kpBytes)
	return hex.EncodeToString(sum[:])
}

func groupCacheKey(groupID *group.ID) string {
	if groupID == nil {
		return ""
	}
	return groupCacheKeyBytes(groupID.AsSlice())
}

func groupCacheKeyBytes(groupID []byte) string {
	return hex.EncodeToString(groupID)
}

func (c *Client) emitEvent(event GroupEvent) {
	if c == nil {
		return
	}
	c.eventsMu.RLock()
	handler := c.events
	c.eventsMu.RUnlock()
	if handler == nil {
		return
	}
	cloned := GroupEvent{
		Type:           event.Type,
		GroupID:        cloneBytes(event.GroupID),
		Epoch:          event.Epoch,
		MemberIdentity: cloneBytes(event.MemberIdentity),
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				// The EventHandler panicked. Log it if a logger is available,
				// then swallow the panic - a misbehaving handler must not crash
				// the calling goroutine or leave the Client in an inconsistent state.
				c.log(slog.LevelWarn, "event handler panicked", "panic", r)
			}
		}()
		handler(cloned)
	}()
}

// isGroupStateNotFound reports whether a store said that it holds no state for a group. Stores signal it with an
// error matching group.ErrGroupStateNotFound; the memory, file and mlstest stores' own sentinels wrap it.
func isGroupStateNotFound(err error) bool {
	return errors.Is(err, group.ErrGroupStateNotFound)
}

// credentialIdentity returns the identity of cred: the one of a basic credential, the end-entity certificate of
// an X.509 one, and for a custom type what its CredentialHandler returns. It is nil when there is no handler or
// the handler fails.
func (c *Client) credentialIdentity(cred *credentials.Credential) []byte {
	if cred == nil {
		return nil
	}
	h := c.credentialHandlers.Get(cred.Type())
	if h == nil || !isCustomCredentialType(cred.Type()) {
		return credentialIdentityBytes(cred)
	}
	identity, err := h.Identity(cloneBytes(cred.OpaqueData))
	if err != nil {
		c.log(slog.LevelWarn, "extracting custom credential identity failed", "type", uint16(cred.Type()), "error", err)
		return nil
	}
	return cloneBytes(identity)
}

// credentialIdentityBytes is credentialIdentity for the types the library knows. It returns nil for any other.
func credentialIdentityBytes(cred *credentials.Credential) []byte {
	if cred == nil {
		return nil
	}

	switch cred.Type() {
	case credentials.BasicCredential:
		return cloneBytes(cred.Identity)
	case credentials.X509Credential:
		if len(cred.Certificates) == 0 {
			return nil
		}
		return cloneBytes(cred.Certificates[0])
	default:
		return nil
	}
}

func (c *Client) memberInfoFromGroup(g *group.Group, member *group.Member) MemberInfo {
	if member == nil {
		return MemberInfo{}
	}
	signingKey := cloneBytes(g.MemberSigningKey(member.LeafIndex))
	if len(signingKey) == 0 && member.KeyPackage != nil && member.KeyPackage.LeafNode != nil {
		signingKey = cloneBytes(member.KeyPackage.LeafNode.SignatureKeyBytes)
	}

	return MemberInfo{
		LeafIndex:  uint32(member.LeafIndex),
		Identity:   c.credentialIdentity(member.Credential),
		SigningKey: signingKey,
	}
}

func (c *Client) commitCurrentState(ctx context.Context, g *group.Group, entry *groupEntry, errContext string) ([]byte, error) {
	oldEpoch := g.Epoch().AsUint64()
	staged, err := g.CommitWithContext(ctx, c.sigKey, c.sigKey.PublicKey(), nil, framing.WireFormatPublicMessage)
	if err != nil {
		c.log(slog.LevelDebug, "commit failed", "group", groupHex(g.ID().AsSlice()), "epoch", oldEpoch, "context", errContext, "error", err)
		return nil, fmt.Errorf("%s: %w", errContext, err)
	}
	if err := g.MergeCommit(staged); err != nil {
		c.log(slog.LevelDebug, "merge commit failed", "group", groupHex(g.ID().AsSlice()), "epoch", oldEpoch, "error", err)
		return nil, fmt.Errorf("merging own commit: %w", err)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		c.log(slog.LevelWarn, "persist after commit failed", "group", groupHex(g.ID().AsSlice()), "epoch", g.Epoch().AsUint64(), "error", err)
		return nil, err
	}
	c.log(slog.LevelDebug, "commit applied", "group", groupHex(g.ID().AsSlice()), "from_epoch", oldEpoch, "to_epoch", g.Epoch().AsUint64(), "context", errContext)
	commitMsg := framing.NewMLSMessagePublic(&framing.PublicMessage{
		Content:       staged.AuthenticatedContent().Content,
		Auth:          staged.AuthenticatedContent().Auth,
		MembershipTag: staged.MembershipTag(),
	})
	return commitMsg.Marshal(), nil
}

// CommitPendingProposalsOptions controls the behavior of CommitPendingProposalsWithOptions.
type CommitPendingProposalsOptions struct {
	// GroupInfoOptions controls which extensions are included in the Welcome's GroupInfo.
	// By default, all RFC 9420 extensions are included.
	GroupInfoOptions []group.InfoOption
}

// commitPendingConfig holds the configuration for commit operations.
type commitPendingConfig struct {
	groupInfoOpts []group.InfoOption
}

// CommitPendingProposalOption configures CommitPendingProposals behavior.
type CommitPendingProposalOption func(*commitPendingConfig)

// WithGroupInfoParams controls which extensions are included in the Welcome's GroupInfo.
func WithGroupInfoParams(opts ...group.InfoOption) CommitPendingProposalOption {
	return func(cfg *commitPendingConfig) {
		cfg.groupInfoOpts = append(cfg.groupInfoOpts, opts...)
	}
}

func defaultCommitPendingConfig() commitPendingConfig {
	return commitPendingConfig{}
}

// commitPendingOptionsForCommit produces GroupInfoOption slice from CommitPendingProposalsOptions.
func commitPendingOptionsForCommit(opts CommitPendingProposalsOptions) []group.InfoOption {
	return append([]group.InfoOption(nil), opts.GroupInfoOptions...)
}

// PendingCommitHandle represents a commit that has been generated but not yet
// applied to local group state, per RFC 9420 §14.
//
// The handle is in-memory only and is not persisted across process restarts.
// The application MUST call either ConfirmPendingCommit or DiscardPendingCommit
// exactly once to release the group from StatePendingCommit. If the local member
// has left the group or been removed from it in the meantime, both return
// ErrGroupNotFound and release the handle.
type PendingCommitHandle struct {
	c                *Client
	g                *group.Group
	entry            *groupEntry
	staged           *group.StagedCommit
	commitBytes      []byte
	newMemberKPs     []*keypackages.KeyPackage
	opts             CommitPendingProposalsOptions
	joinIdentities   [][]byte
	removeIdentities [][]byte
	// baseEpoch and baseDigest identify the stored state that the commit was staged on. Only handles of
	// CacheNone set them, because only there the snapshot in the handle can fall behind the store.
	baseEpoch  uint64
	baseDigest [sha256.Size]byte
	// released records that the handle was counted out of pendingHandles. Guarded by entry.mu.
	released bool
}

// release counts the handle out of pendingHandles so that Close can proceed. It runs at most once
// per handle. The caller holds entry.mu.
func (h *PendingCommitHandle) release() {
	if h.c != nil && !h.released {
		h.released = true
		h.c.pendingHandles.Done()
	}
}

// CommitBytes returns the serialized MLS Commit message to send to the Delivery Service.
func (h *PendingCommitHandle) CommitBytes() []byte { return h.commitBytes }

// Export derives exporter secret material (RFC 9420 §8.5) for the epoch that the staged commit creates,
// before ConfirmPendingCommit applies it. The result is the value that [Client.Export] returns after
// ConfirmPendingCommit, and that the other members export once they process the commit. An application
// can use it to prepare keys for the next epoch while the Delivery Service decides on the commit.
//
// The epoch exists only if ConfirmPendingCommit succeeds, and Export does not check that it still can.
// If the Delivery Service rejects the commit, or ConfirmPendingCommit fails, for example with
// ErrStalePendingCommit, the application must drop the value. After the handle is resolved by
// ConfirmPendingCommit or DiscardPendingCommit, Export returns an error wrapping ErrNoPendingCommit.
// Under CacheAlways it also does once another commit was applied to the group, because that commit
// supersedes the staged one. If the local member left the group or was removed from it, Export returns
// ErrGroupNotFound.
func (h *PendingCommitHandle) Export(label string, exportContext []byte, length int) ([]byte, error) {
	if h == nil || h.entry == nil {
		return nil, fmt.Errorf("nil pending commit handle")
	}
	h.entry.mu.Lock()
	defer h.entry.mu.Unlock()
	if h.released {
		return nil, fmt.Errorf("pending commit handle already resolved: %w", ErrNoPendingCommit)
	}
	if h.entry.forgotten {
		return nil, ErrGroupNotFound
	}
	secret, err := h.staged.Export(label, exportContext, length)
	if err != nil {
		return nil, fmt.Errorf("exporting secret of the staged epoch: %w", err)
	}
	return secret, nil
}

// CommitPendingProposalsStaged generates a commit per RFC 9420 §14 WITHOUT applying
// it to local state. This is the RFC-compliant alternative to CommitPendingProposals.
//
// The returned handle must be passed to ConfirmPendingCommit after the Delivery
// Service accepts the commit, or to DiscardPendingCommit if it is rejected.
// While a handle is pending, the group cannot send messages or create new proposals.
//
// The Welcome message (if any) is not generated until ConfirmPendingCommit is called,
// ensuring it is never delivered before the commit is accepted.
//
// WARNING: The handle is in-memory only. If the process restarts before Confirm or
// Discard is called, the pending state is lost and the group must be re-loaded.
func (c *Client) CommitPendingProposalsStaged(ctx context.Context, groupID []byte) (*PendingCommitHandle, error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, err
	}
	defer entry.mu.Unlock()
	if err := c.reviewStoredProposals(ctx, g); err != nil {
		return nil, err
	}

	// Collect identities for events emitted on confirmation.
	joinIdentities := make([][]byte, 0)
	removeIdentities := make([][]byte, 0)
	for _, stored := range g.StoredProposals() {
		if stored.Proposal == nil {
			continue
		}
		switch stored.Proposal.Type {
		case group.ProposalTypeAdd:
			if stored.Proposal.Add != nil && stored.Proposal.Add.KeyPackage != nil && stored.Proposal.Add.KeyPackage.LeafNode != nil {
				joinIdentities = append(joinIdentities, c.credentialIdentity(stored.Proposal.Add.KeyPackage.LeafNode.Credential))
			}
		case group.ProposalTypeRemove:
			if stored.Proposal.Remove != nil {
				if member, ok := g.GetMember(stored.Proposal.Remove.Removed); ok && member != nil {
					removeIdentities = append(removeIdentities, c.credentialIdentity(member.Credential))
				}
			}
		}
	}

	// Under CacheNone the handle keeps a snapshot of the group, and the store can move past it before the handle
	// is resolved. Record the stored state that the commit is staged on, so ConfirmPendingCommit can check it.
	var baseEpoch uint64
	var baseDigest [sha256.Size]byte
	if c.cacheStrategy != CacheAlways {
		baseEpoch = g.Epoch().AsUint64()
		baseDigest, err = pendingBaseDigest(g)
		if err != nil {
			return nil, fmt.Errorf("fingerprinting staged group state: %w", err)
		}
	}

	// Generate the commit — does NOT modify the group's epoch or key material.
	// Group transitions to StatePendingCommit.
	staged, err := g.CommitWithContext(ctx, c.sigKey, c.sigKey.PublicKey(), nil, framing.WireFormatPublicMessage)
	if err != nil {
		return nil, fmt.Errorf("creating staged commit: %w", err)
	}

	commitMsg := framing.NewMLSMessagePublic(&framing.PublicMessage{
		Content:       staged.AuthenticatedContent().Content,
		Auth:          staged.AuthenticatedContent().Auth,
		MembershipTag: staged.MembershipTag(),
	})

	var newMemberKPs []*keypackages.KeyPackage
	for _, prop := range staged.Proposals() {
		if prop.Type == group.ProposalTypeAdd && prop.Add != nil {
			newMemberKPs = append(newMemberKPs, prop.Add.KeyPackage)
		}
	}

	// Track the outstanding handle so Close() can wait for it to be resolved. The check and the count are made under
	// mu, so no handle is counted once Close has started to wait for them.
	c.mu.Lock()
	if err := c.checkOpen(); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	c.pendingHandles.Add(1)
	c.mu.Unlock()

	// Pin the in-memory group in the entry so Confirm/Discard can find it
	// without re-loading from storage (which only stores StateOperational state).
	entry.group = g

	return &PendingCommitHandle{
		c:                c,
		g:                g,
		entry:            entry,
		staged:           staged,
		commitBytes:      commitMsg.Marshal(),
		newMemberKPs:     newMemberKPs,
		joinIdentities:   joinIdentities,
		removeIdentities: removeIdentities,
		baseEpoch:        baseEpoch,
		baseDigest:       baseDigest,
	}, nil
}

// ConfirmPendingCommit applies a staged commit after the Delivery Service has
// accepted it. This merges the commit into local group state, generates the
// Welcome message for any new members, persists the group, and emits events.
//
// Returns the serialized Welcome message (nil if the commit has no Add proposals).
//
// Under CacheNone, if the stored group state changed after the commit was staged (for example, a winning commit
// was applied), it returns ErrStalePendingCommit and writes nothing. Like every other outcome, this call resolves
// the handle, so Close does not wait for it. DiscardPendingCommit may still be called afterwards.
func (c *Client) ConfirmPendingCommit(ctx context.Context, handle *PendingCommitHandle) ([]byte, error) {
	if handle == nil {
		return nil, fmt.Errorf("nil pending commit handle")
	}

	handle.entry.mu.Lock()
	defer handle.entry.mu.Unlock()
	// Every outcome resolves the handle, failures included, so Close never waits for a handle that can no
	// longer be resolved. Deferred calls run last in, first out, so release runs under entry.mu.
	defer handle.release()

	// The local member left or was removed after the commit was staged. Persisting the group now
	// would write back the state that forgetGroup deleted.
	if handle.entry.forgotten {
		return nil, ErrGroupNotFound
	}

	// Under CacheNone the store may hold a newer state than the snapshot in the handle. Merging the snapshot
	// would write that state back and could fork the group, so a stale handle is refused here.
	if c.cacheStrategy != CacheAlways {
		if err := c.checkPendingBase(ctx, handle); err != nil {
			return nil, err
		}
	}

	g := handle.g

	if err := g.MergeCommit(handle.staged); err != nil {
		return nil, fmt.Errorf("merging staged commit: %w", err)
	}

	var welcomeBytes []byte
	if len(handle.newMemberKPs) > 0 {
		welcomeOpts := []group.CreateWelcomeOption{
			group.WithJoinerSecret(handle.staged.JoinerSecret()),
			group.WithPSKIDs(handle.staged.PskIDs()),
			group.WithPSKSecret(handle.staged.RawPskSecret()),
			group.WithStagedCommit(handle.staged),
		}
		if infoOpts := commitPendingOptionsForCommit(handle.opts); len(infoOpts) > 0 {
			welcomeOpts = append(welcomeOpts, group.WithGroupInfoOptions(infoOpts...))
		}
		welcomeObj, err := g.CreateWelcomeWithOpts(handle.newMemberKPs, c.sigKey, welcomeOpts...)
		if err != nil {
			// The merge is already applied to g, and under CacheAlways g is the cached group. The merged
			// state is not saved, so the cache entry is dropped.
			if c.cacheStrategy == CacheAlways {
				handle.entry.group = nil
			}
			return nil, fmt.Errorf("creating welcome: %w", err)
		}
		msg := framing.MLSMessage{Welcome: welcomeObj.Marshal()}
		welcomeBytes = msg.Marshal()
	}

	if err := c.persistGroup(ctx, g, handle.entry); err != nil {
		return nil, err
	}

	for _, identity := range handle.joinIdentities {
		c.emitEvent(GroupEvent{Type: EventMemberJoined, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64(), MemberIdentity: identity})
	}
	for _, identity := range handle.removeIdentities {
		c.emitEvent(GroupEvent{Type: EventMemberRemoved, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64(), MemberIdentity: identity})
	}
	c.emitEvent(GroupEvent{Type: EventEpochAdvanced, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64()})

	// For CacheNone strategy, clear the pinned group so subsequent loads use storage.
	if c.cacheStrategy != CacheAlways {
		handle.entry.group = nil
	}

	return welcomeBytes, nil
}

// DiscardPendingCommit rolls back a staged commit after the Delivery Service
// rejects it or a conflicting commit wins the epoch.
//
// The group returns to StateOperational. Stored proposals are preserved so the
// application can re-commit (possibly after applying the winning commit first).
// Discarding never rolls back the stored state: a commit that won the epoch
// meanwhile, and messages sent since staging, stay in effect.
func (c *Client) DiscardPendingCommit(ctx context.Context, handle *PendingCommitHandle) error {
	if handle == nil {
		return fmt.Errorf("nil pending commit handle")
	}

	handle.entry.mu.Lock()
	defer handle.entry.mu.Unlock()
	// As in ConfirmPendingCommit, the handle is resolved on every path, a failed save included.
	defer handle.release()

	// As in ConfirmPendingCommit, a forgotten group must not be persisted again.
	if handle.entry.forgotten {
		return ErrGroupNotFound
	}

	g := handle.g

	if err := g.DiscardPendingCommit(); err != nil {
		return fmt.Errorf("discarding pending commit: %w", err)
	}

	// Under CacheNone nothing is written. Staging wrote nothing, so the store already holds the operational
	// state that this handle returns to, and it may hold a newer one: a winning commit, or messages sent or
	// received since staging. Writing the snapshot would roll that state back. CacheAlways keeps the
	// group in memory, so it saves the group back in StateOperational, as before.
	if c.cacheStrategy == CacheAlways {
		if err := c.persistGroup(ctx, g, handle.entry); err != nil {
			return err
		}
	}

	if c.cacheStrategy != CacheAlways {
		handle.entry.group = nil
	}

	return nil
}

// checkPendingBase returns ErrStalePendingCommit when the stored group state is not the state that handle was
// staged on (CacheNone). The epoch is compared first, because a winning commit is the usual cause. The caller
// holds handle.entry.mu.
func (c *Client) checkPendingBase(ctx context.Context, handle *PendingCommitHandle) error {
	stored, err := c.loadGroupEntry(ctx, handle.g.ID().AsSlice(), handle.entry)
	if err != nil {
		return err
	}
	if epoch := stored.Epoch().AsUint64(); epoch != handle.baseEpoch {
		return fmt.Errorf("%w: staged on epoch %d, stored state is at epoch %d", ErrStalePendingCommit, handle.baseEpoch, epoch)
	}
	digest, err := pendingBaseDigest(stored)
	if err != nil {
		return fmt.Errorf("fingerprinting stored group state: %w", err)
	}
	if digest != handle.baseDigest {
		return fmt.Errorf("%w: stored group state changed after staging", ErrStalePendingCommit)
	}
	return nil
}

// pendingBaseDigest fingerprints the operational state of g without its secret tree. The secret tree holds the
// ratchets of the current epoch, which application sends and receives advance. Merging a staged commit replaces
// it with the tree of the next epoch, so those changes do not make the commit stale. Everything else does.
func pendingBaseDigest(g *group.Group) ([sha256.Size]byte, error) {
	raw, err := g.MarshalState()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	var state group.StateData
	if err := json.Unmarshal(raw, &state); err != nil {
		return [sha256.Size]byte{}, err
	}
	state.SecretTree = nil
	stripped, err := json.Marshal(&state)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(stripped), nil
}

// CommitPendingProposalsWithOptions commits pending proposals with fine-grained control.
// Use this when you need to customize the Welcome message (e.g., omit extensions not needed by your protocol).
func (c *Client) CommitPendingProposalsWithOptions(ctx context.Context, groupID []byte, opts CommitPendingProposalsOptions) (commit, welcome []byte, err error) {
	entry, g, err := c.lockGroup(ctx, groupID)
	if err != nil {
		return nil, nil, err
	}
	defer entry.mu.Unlock()
	return c.commitPendingProposalsWithOptions(ctx, g, entry, opts)
}

func (c *Client) commitPendingProposals(ctx context.Context, g *group.Group, entry *groupEntry) (commit, welcome []byte, err error) {
	return c.commitPendingProposalsWithConfig(ctx, g, entry, defaultCommitPendingConfig())
}

func (c *Client) commitPendingProposalsWithConfig(ctx context.Context, g *group.Group, entry *groupEntry, cfg commitPendingConfig) (commit, welcome []byte, err error) {
	opts := CommitPendingProposalsOptions{
		GroupInfoOptions: cfg.groupInfoOpts,
	}
	return c.commitPendingProposalsWithOptions(ctx, g, entry, opts)
}

func (c *Client) commitPendingProposalsWithOptions(ctx context.Context, g *group.Group, entry *groupEntry, opts CommitPendingProposalsOptions) (commit, welcome []byte, err error) {
	oldEpoch := g.Epoch().AsUint64()
	if err := c.reviewStoredProposals(ctx, g); err != nil {
		return nil, nil, err
	}
	joinIdentities := make([][]byte, 0)
	removeIdentities := make([][]byte, 0)
	for _, stored := range g.StoredProposals() {
		if stored.Proposal == nil {
			continue
		}
		switch stored.Proposal.Type {
		case group.ProposalTypeAdd:
			if stored.Proposal.Add != nil && stored.Proposal.Add.KeyPackage != nil && stored.Proposal.Add.KeyPackage.LeafNode != nil {
				joinIdentities = append(joinIdentities, c.credentialIdentity(stored.Proposal.Add.KeyPackage.LeafNode.Credential))
			}
		case group.ProposalTypeRemove:
			if stored.Proposal.Remove != nil {
				if member, ok := g.GetMember(stored.Proposal.Remove.Removed); ok && member != nil {
					removeIdentities = append(removeIdentities, c.credentialIdentity(member.Credential))
				}
			}
		}
	}

	staged, err := g.CommitWithContext(ctx, c.sigKey, c.sigKey.PublicKey(), nil, framing.WireFormatPublicMessage)
	if err != nil {
		c.log(slog.LevelDebug, "commit pending proposals failed", "group", groupHex(g.ID().AsSlice()), "epoch", oldEpoch, "error", err)
		return nil, nil, fmt.Errorf("creating commit: %w", err)
	}

	var newMemberKPs []*keypackages.KeyPackage
	for _, prop := range staged.Proposals() {
		if prop.Type == group.ProposalTypeAdd && prop.Add != nil {
			newMemberKPs = append(newMemberKPs, prop.Add.KeyPackage)
		}
	}

	joinerSecret := staged.JoinerSecret()
	if err := g.MergeCommit(staged); err != nil {
		c.log(slog.LevelDebug, "merge pending proposals commit failed", "group", groupHex(g.ID().AsSlice()), "epoch", oldEpoch, "error", err)
		return nil, nil, fmt.Errorf("merging own commit: %w", err)
	}

	c.log(slog.LevelDebug,
		"epoch advanced",
		"group", groupHex(g.ID().AsSlice()),
		"from_epoch", oldEpoch,
		"to_epoch", g.Epoch().AsUint64(),
		"proposal_count", len(staged.Proposals()),
	)

	commitMsg := framing.NewMLSMessagePublic(&framing.PublicMessage{
		Content:       staged.AuthenticatedContent().Content,
		Auth:          staged.AuthenticatedContent().Auth,
		MembershipTag: staged.MembershipTag(),
	})
	commitBytes := commitMsg.Marshal()

	if len(newMemberKPs) == 0 {
		if err := c.persistGroup(ctx, g, entry); err != nil {
			c.log(slog.LevelWarn, "persist after commit failed", "group", groupHex(g.ID().AsSlice()), "epoch", g.Epoch().AsUint64(), "error", err)
			return nil, nil, err
		}
		for _, identity := range removeIdentities {
			c.emitEvent(GroupEvent{Type: EventMemberRemoved, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64(), MemberIdentity: identity})
		}
		c.emitEvent(GroupEvent{Type: EventEpochAdvanced, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64()})
		return commitBytes, nil, nil
	}

	welcomeOpts := []group.CreateWelcomeOption{
		group.WithJoinerSecret(joinerSecret),
		group.WithPSKIDs(staged.PskIDs()),
		group.WithPSKSecret(staged.RawPskSecret()),
		group.WithStagedCommit(staged),
	}
	if infoOpts := commitPendingOptionsForCommit(opts); len(infoOpts) > 0 {
		welcomeOpts = append(welcomeOpts, group.WithGroupInfoOptions(infoOpts...))
	}
	welcomeObj, err := g.CreateWelcomeWithOpts(newMemberKPs, c.sigKey, welcomeOpts...)
	if err != nil {
		c.log(slog.LevelDebug, "creating welcome failed", "group", groupHex(g.ID().AsSlice()), "epoch", g.Epoch().AsUint64(), "error", err)
		return nil, nil, fmt.Errorf("creating welcome: %w", err)
	}
	if err := c.persistGroup(ctx, g, entry); err != nil {
		c.log(slog.LevelDebug, "persist after welcome failed", "group", groupHex(g.ID().AsSlice()), "epoch", g.Epoch().AsUint64(), "error", err)
		return nil, nil, err
	}
	for _, identity := range joinIdentities {
		c.emitEvent(GroupEvent{Type: EventMemberJoined, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64(), MemberIdentity: identity})
	}
	for _, identity := range removeIdentities {
		c.emitEvent(GroupEvent{Type: EventMemberRemoved, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64(), MemberIdentity: identity})
	}
	c.emitEvent(GroupEvent{Type: EventEpochAdvanced, GroupID: g.ID().AsSlice(), Epoch: g.Epoch().AsUint64()})
	welcomeMsg := framing.MLSMessage{Welcome: welcomeObj.Marshal()}
	return commitBytes, welcomeMsg.Marshal(), nil
}

// memberByIdentity returns a function that finds the only member with that identity. An identity does not name
// one member when a user joined with more than one device, so more than one match is ErrAmbiguousIdentity.
func (c *Client) memberByIdentity(identity []byte) func(*group.Group) (*group.Member, error) {
	return func(g *group.Group) (*group.Member, error) {
		// A credential whose identity is not known has none, so an empty identity must not match it.
		if len(identity) == 0 {
			return nil, ErrMemberNotFound
		}
		var found *group.Member
		for _, member := range g.GetMembers() {
			if !bytes.Equal(c.credentialIdentity(member.Credential), identity) {
				continue
			}
			if found != nil {
				return nil, fmt.Errorf("%w: at least leaves %d and %d", ErrAmbiguousIdentity,
					min(found.LeafIndex, member.LeafIndex), max(found.LeafIndex, member.LeafIndex))
			}
			found = member
		}
		if found == nil {
			return nil, ErrMemberNotFound
		}
		return found, nil
	}
}

// memberByLeaf returns a function that finds the member at that leaf.
func memberByLeaf(leafIndex uint32) func(*group.Group) (*group.Member, error) {
	return func(g *group.Group) (*group.Member, error) {
		member, ok := g.GetMember(group.LeafNodeIndex(leafIndex))
		if !ok || member == nil || !member.Active {
			return nil, ErrMemberNotFound
		}
		return member, nil
	}
}

func (c *Client) validateCredential(ctx context.Context, cred *credentials.Credential) error {
	if cred == nil {
		return nil
	}

	switch cred.Type() {
	case credentials.BasicCredential, credentials.X509Credential:
		if c.validator == nil {
			return nil
		}
		if err := c.validator.ValidateCredential(ctx, cred); err != nil {
			return fmt.Errorf("validating credential: %w", err)
		}
		return nil
	default:
		h := c.credentialHandlers.Get(cred.Type())
		if h == nil {
			return ErrUnknownCredentialType
		}
		if err := h.Validate(ctx, cloneBytes(cred.OpaqueData)); err != nil {
			return fmt.Errorf("validating custom credential type 0x%04x: %w", uint16(cred.Type()), err)
		}
		if _, err := h.Identity(cloneBytes(cred.OpaqueData)); err != nil {
			return fmt.Errorf("extracting custom credential identity for type 0x%04x: %w", uint16(cred.Type()), err)
		}
		return nil
	}
}

// validateGroupMembers validates the credentials of a group this client joins: every member and every
// external sender of the GroupContext (RFC 9420 §5.3.1).
func (c *Client) validateGroupMembers(ctx context.Context, g *group.Group) error {
	if g == nil {
		return nil
	}
	for _, member := range g.GetMembers() {
		if err := c.validateCredential(ctx, member.Credential); err != nil {
			return err
		}
	}
	if gc := g.GroupContext(); gc != nil {
		return c.validateExternalSenderCredentials(ctx, gc.Extensions)
	}
	return nil
}

// validateExternalSenderCredentials validates the credential of every external sender listed in the
// external_senders extension of exts, as validateCredential does for a member.
func (c *Client) validateExternalSenderCredentials(ctx context.Context, exts []group.Extension) error {
	senders, err := group.FindExternalSenders(exts)
	if err != nil {
		return err
	}
	for i, sender := range senders {
		if err := c.validateCredential(ctx, sender.Credential); err != nil {
			return fmt.Errorf("external sender %d: %w", i, err)
		}
	}
	return nil
}

// forgetGroup deletes the local state of a group that this client has left or been removed from
// (RFC 9420 §9.2). The group is forgotten in memory before the store is asked to delete
// anything: the entry is marked as forgotten, so no operation holding it can use or write the state
// again, and even when a store deletion fails. The persisted group state and the leaf HPKE keys
// (when the store implements group.LeafKeyDeleter) are both deleted, each attempt reporting its own
// error. The entry leaves c.groupEntries only when every deletion succeeds. Otherwise it stays as a
// tombstone, so lockGroup keeps reporting ErrGroupNotFound through this Client.
// The caller holds entry.mu.
func (c *Client) forgetGroup(ctx context.Context, groupID []byte, entry *groupEntry) error {
	gID := group.NewGroupID(cloneBytes(groupID))
	// Drop the cached group too, so that an operation waiting on entry.mu reloads from storage
	// and finds nothing, instead of reusing the removed state. Mark the entry as forgotten
	// so that no operation holding it can write the state back.
	entry.group = nil
	entry.forgotten = true
	// A forgotten entry never writes again, so its record of the stored keys is dropped too.
	entry.storedLeafKey = nil
	entry.sigKeyStored = false
	entry.storedSender = senderGeneration{}

	errs := c.deleteStoredGroup(ctx, gID)
	if len(errs) > 0 {
		// The tombstone stays in c.groupEntries, so the group cannot be loaded again from the store.
		return errors.Join(errs...)
	}
	// groupEntries is guarded by c.mu, not by the entry.mu held by the caller.
	c.mu.Lock()
	delete(c.groupEntries, groupCacheKeyBytes(groupID))
	c.mu.Unlock()
	return nil
}

// deleteStoredGroup deletes the state of gID and its leaf keys, which a store given to WithStorage
// only deletes when its KeyStore implements group.LeafKeyDeleter.
// Each deletion reports its own error. It is a store write, so it runs under the write gate (see storeMu).
func (c *Client) deleteStoredGroup(ctx context.Context, gID *group.ID) []error {
	c.storeMu.RLock()
	defer c.storeMu.RUnlock()
	if c.storeClosed {
		return []error{ErrClientClosed}
	}
	var errs []error
	if err := c.store.DeleteGroupState(ctx, gID); err != nil {
		errs = append(errs, fmt.Errorf("deleting group state: %w", err))
	}
	if err := c.store.DeleteLeafEncryptionKeys(ctx, gID); err != nil {
		errs = append(errs, fmt.Errorf("deleting leaf encryption keys: %w", err))
	}
	return errs
}

// removedFromGroup handles a commit that removes the local member. It forgets the local
// group state and keys, emits EventMemberRemoved and returns ErrRemovedFromGroup, so the member
// cannot keep using the group. epoch is the epoch the member was still in. The caller holds
// entry.mu.
func (c *Client) removedFromGroup(ctx context.Context, groupID []byte, entry *groupEntry, g *group.Group, epoch uint64) error {
	c.log(slog.LevelInfo, "removed from group", "group", groupHex(groupID), "epoch", epoch)
	err := c.forgetGroup(ctx, groupID, entry)
	c.emitEvent(GroupEvent{Type: EventMemberRemoved, GroupID: g.ID().AsSlice(), Epoch: epoch, MemberIdentity: cloneBytes(c.identity)})
	if err != nil {
		c.log(slog.LevelWarn, "removed from group: deleting local state failed", "group", groupHex(groupID), "error", err)
		return fmt.Errorf("%w: %w", ErrRemovedFromGroup, err)
	}

	return ErrRemovedFromGroup
}

type clientGroupSnapshot struct {
	epoch            uint64
	memberIdentities [][]byte
	extensions       []group.Extension
}

func (s *clientGroupSnapshot) Epoch() uint64 {
	if s == nil {
		return 0
	}
	return s.epoch
}

func (s *clientGroupSnapshot) MemberCount() int {
	if s == nil {
		return 0
	}
	return len(s.memberIdentities)
}

func (s *clientGroupSnapshot) MemberIdentities() [][]byte {
	if s == nil {
		return nil
	}
	out := make([][]byte, 0, len(s.memberIdentities))
	for _, identity := range s.memberIdentities {
		out = append(out, cloneBytes(identity))
	}
	return out
}

func (s *clientGroupSnapshot) Extensions() []group.Extension {
	if s == nil {
		return nil
	}
	out := make([]group.Extension, len(s.extensions))
	for i := range s.extensions {
		out[i] = group.Extension{Type: s.extensions[i].Type}
		out[i].Data = cloneBytes(s.extensions[i].Data)
	}
	return out
}

func (c *Client) newClientGroupSnapshot(g *group.Group) *clientGroupSnapshot {
	if g == nil {
		return nil
	}
	members := g.GetMembers()
	memberIdentities := make([][]byte, 0, len(members))
	for _, member := range members {
		memberIdentities = append(memberIdentities, c.credentialIdentity(member.Credential))
	}

	gc := g.GroupContext()
	extensions := make([]group.Extension, 0)
	if gc != nil {
		extensions = make([]group.Extension, len(gc.Extensions))
		for i := range gc.Extensions {
			extensions[i] = group.Extension{Type: gc.Extensions[i].Type}
			extensions[i].Data = cloneBytes(gc.Extensions[i].Data)
		}
	}

	return &clientGroupSnapshot{
		epoch:            g.Epoch().AsUint64(),
		memberIdentities: memberIdentities,
		extensions:       extensions,
	}
}

func (c *Client) senderIdentityForLeaf(g *group.Group, sender group.LeafNodeIndex) []byte {
	if g == nil {
		return nil
	}
	member, ok := g.GetMember(sender)
	if !ok || member == nil {
		return nil
	}
	return c.credentialIdentity(member.Credential)
}

func (c *Client) reviewableProposalFromProposal(g *group.Group, proposal *group.Proposal, senderIdentity []byte) ReviewableProposal {
	reviewable := ReviewableProposal{Sender: cloneBytes(senderIdentity)}
	if proposal == nil {
		return reviewable
	}
	reviewable.Type = proposal.Type

	if proposal.Type == group.ProposalTypeAdd && proposal.Add != nil && proposal.Add.KeyPackage != nil {
		identity := []byte(nil)
		if proposal.Add.KeyPackage.LeafNode != nil {
			identity = c.credentialIdentity(proposal.Add.KeyPackage.LeafNode.Credential)
		}
		reviewable.Add = &AddProposalInfo{Identity: identity}
		reviewable.Add.KeyPackage = cloneBytes(proposal.Add.KeyPackage.Marshal())
	}
	if proposal.Type == group.ProposalTypeRemove && proposal.Remove != nil {
		reviewable.Remove = &RemoveProposalInfo{RemovedIndex: uint32(proposal.Remove.Removed)}
		if member, ok := g.GetMember(proposal.Remove.Removed); ok && member != nil {
			reviewable.Remove.Identity = c.credentialIdentity(member.Credential)
		}
	}
	return reviewable
}

func (c *Client) reviewProposal(ctx context.Context, g *group.Group, proposal ReviewableProposal) error {
	if c.proposalPolicies == nil {
		return nil
	}
	snapshot := c.newClientGroupSnapshot(g)
	if err := c.proposalPolicies.ReviewProposal(ctx, snapshot, proposal); err != nil {
		return fmt.Errorf("reviewing proposal with policy hook: %w", err)
	}
	return nil
}

func (c *Client) reviewStoredProposals(ctx context.Context, g *group.Group) error {
	if c.proposalPolicies == nil {
		return nil
	}
	snapshot := c.newClientGroupSnapshot(g)
	for _, stored := range g.StoredProposals() {
		if stored.Proposal == nil {
			continue
		}
		reviewable := c.reviewableProposalFromProposal(g, stored.Proposal, c.senderIdentityForLeaf(g, stored.Sender))
		if err := c.proposalPolicies.ReviewProposal(ctx, snapshot, reviewable); err != nil {
			return fmt.Errorf("proposal policy rejected stored proposal: %w", err)
		}
	}
	return nil
}

func (c *Client) reviewableProposalFromPublicMessage(g *group.Group, pm *framing.PublicMessage) (ReviewableProposal, error) {
	if pm == nil {
		return ReviewableProposal{}, fmt.Errorf("public message is nil")
	}
	proposalData, ok := pm.Content.ProposalData()
	if !ok {
		return ReviewableProposal{}, fmt.Errorf("public message is not a proposal")
	}
	proposal, err := group.UnmarshalProposal(proposalData)
	if err != nil {
		return ReviewableProposal{}, fmt.Errorf("unmarshaling proposal for policy review: %w", err)
	}
	var senderIdentity []byte
	if pm.Content.Sender.Type == framing.SenderTypeMember {
		senderIdentity = c.senderIdentityForLeaf(g, group.LeafNodeIndex(pm.Content.Sender.LeafIndex))
	}
	return c.reviewableProposalFromProposal(g, proposal, senderIdentity), nil
}

// reviewInlineCommitProposals applies the ProposalPolicy to the proposals that a received commit
// carries by value (RFC 9420 §12.4). Proposals sent by reference were reviewed when they were received.
// The sender is the committer's leaf when the commit comes from a member; an external commit has no
// such leaf, so the sender stays empty. Nothing is stored here, so a rejected commit does not advance
// the epoch or change the stored state.
//
// The credentials of the commit, by value or by reference, are checked by the group with the
// validator that configureGroup gives it, once the commit is authenticated.
func (c *Client) reviewInlineCommitProposals(ctx context.Context, g *group.Group, ac *framing.AuthenticatedContent, senderLeafIdx treesync.LeafIndex) error {
	if c.proposalPolicies == nil {
		return nil
	}
	commitData, ok := ac.Content.CommitData()
	if !ok {
		return nil // ProcessReceivedCommit reports ErrNotACommit.
	}
	commit, err := group.UnmarshalCommit(commitData)
	if err != nil {
		return fmt.Errorf("unmarshaling commit: %w", err)
	}
	var senderIdentity []byte
	if ac.Content.Sender.Type == framing.SenderTypeMember {
		senderIdentity = c.senderIdentityForLeaf(g, group.LeafNodeIndex(senderLeafIdx))
	}
	for _, por := range commit.Proposals {
		proposal := por.Proposal
		if proposal == nil {
			continue
		}
		if err := c.reviewProposal(ctx, g, c.reviewableProposalFromProposal(g, proposal, senderIdentity)); err != nil {
			return fmt.Errorf("proposal policy rejected inline proposal: %w", err)
		}
	}

	return nil
}

func (c *Client) checkOpen() error {
	if c == nil || c.closed {
		return ErrClientClosed
	}
	return nil
}
