// Package secrettree implements the MLS Secret Tree according to RFC 9420 §9.
//
// The secret tree is derived from the encryption_secret (from the key schedule, RFC §8)
// and is used to derive encryption keys and nonces for application and handshake messages.
//
// RFC 9420 §9:
//
//	Each leaf in the tree corresponds to a group member. Each leaf maintains
//	two independent ratchets:
//	  - handshake_ratchet: for Proposal and Commit messages
//	  - application_ratchet: for ApplicationData messages
//
// From these ratchets, per-generation keys and nonces are derived:
//   - application_key[j], application_nonce[j]
//   - handshake_key[j], handshake_nonce[j]
package secrettree

import (
	"errors"
	"fmt"
	"slices"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/internal/tls"
)

// Tree represents the secret tree for a group epoch as defined in RFC 9420 §9.
//
// The tree is rooted at the encryption_secret and derives leaf secrets for
// each group member. Each leaf maintains independent ratchets for handshake
// and application messages.
//
// RFC 9420 §9, Figure 25:
//
//	encryption_secret
//	    │
//	    ├─► Leaf 0 ──► ratchets for member 0
//	    ├─► Leaf 1 ──► ratchets for member 1
//	    └─► ...
type Tree struct {
	cs               ciphersuite.CipherSuite
	encryptionSecret *ciphersuite.Secret
	leafCount        uint32
	generation       uint64
	leafCache        map[uint32]*LeafSecret // persisted per-leaf ratchet state
	// maxForwardDistance is the forward-jump limit copied into every LeafSecret
	// created by this tree (see DefaultMaxForwardDistance).
	maxForwardDistance uint32
	erased             bool
}

// LeafSecret holds the per-leaf ratchet state as defined in RFC 9420 §9.1.
//
// Each leaf maintains two separate ratchets for message type separation:
//   - handshakeRatchetSecret: for Proposal and Commit messages (handshake)
//   - applicationRatchetSecret: for ApplicationData messages (application)
//
// RFC 9420 §9.1 separates handshake and application ratchets so that compromising
// application keys does not affect handshake security.
//
// RFC 9420 §9.1, Figure 26:
//
//	leaf_secret
//	    │
//	    ├─ HKDF-Expand-Label("handshake") ──► handshake_ratchet_root
//	    │                                      │
//	    │                                      ├─ gen 0: key[0], nonce[0]
//	    │                                      ├─ gen 1: key[1], nonce[1]
//	    │                                      └─ ...
//	    │
//	    └─ HKDF-Expand-Label("application") ──► application_ratchet_root
//	                                           │
//	                                           ├─ gen 0: key[0], nonce[0]
//	                                           ├─ gen 1: key[1], nonce[1]
//	                                           └─ ...
//
// The ratchet advances forward-only (generation increases monotonically).
// To move to generation G, call ratchetTo(G) or use Advance() for sequential steps.
// cachedGenSecret holds the ratchet secrets for a past generation to support
// out-of-order message decryption (RFC 9420 §9.2). A nil field is a secret that was
// consumed on that ratchet, and the entry is deleted once both fields are nil.
type cachedGenSecret struct {
	application *ciphersuite.Secret
	handshake   *ciphersuite.Secret
}

// LeafState holds the serializable per-leaf ratchet state.
type LeafState struct {
	Generation        uint64 `json:"generation"`
	SequenceNumber    uint64 `json:"sequence_number"`
	LeafSecret        []byte `json:"leaf_secret"`
	ApplicationSecret []byte `json:"application_secret"`
	HandshakeSecret   []byte `json:"handshake_secret"`
	// UsedApplicationGenerations and UsedHandshakeGenerations list the generations marked as consumed
	// on each ratchet at or ahead of the ratchet position (see LeafSecret.MarkGenerationUsed). Without
	// them a restored tree would accept again a message it already decrypted.
	UsedApplicationGenerations []uint32 `json:"used_application_generations,omitempty"`
	UsedHandshakeGenerations   []uint32 `json:"used_handshake_generations,omitempty"`
}

// TreeState holds the full serializable state of a Tree, including per-leaf ratchet
// positions. Used by MarshalFull/UnmarshalFull to persist and restore the tree without
// nonce reuse on application messages.
type TreeState struct {
	EncryptionSecret []byte               `json:"encryption_secret"`
	LeafCount        uint32               `json:"leaf_count"`
	Generation       uint64               `json:"generation"`
	LeafStates       map[uint32]LeafState `json:"leaf_states,omitempty"`
}

// maxCachedGenerations is the maximum number of past generations to retain
// for out-of-order delivery. RFC 9420 §9.2 leaves this as a local decision.
const maxCachedGenerations = 2048

// DefaultMaxForwardDistance is the default limit on how many generations a
// single message may move a leaf's ratchet forward (RFC 9420 §15.3).
//
// RFC 9420 §15.3 asks applications to limit the number of steps a client takes
// in response to one message. Without a limit, a group member who knows the
// sender data secret can encode any uint32 generation, and the ratchet is
// advanced before the AEAD check. A generation near 0xffffffff would cost about
// 4 billion ratchet steps (two HKDF derivations each), and it would leave the
// leaf past every legitimate generation.
//
// 1000 caps the work one message can cause at 2000 HKDF-Expand-Label calls (two
// per step). That is well above the reordering and short loss runs expected
// within one epoch, so in-order traffic and modest gaps are not affected. A
// rejected generation does not change the ratchet, so messages inside the window
// keep decrypting. Applications that need another trade-off can change the limit
// per tree with Tree.SetMaxForwardDistance.
const DefaultMaxForwardDistance uint32 = 1000

// LeafSecret tracks the per-leaf secret ratchets used for message protection.
type LeafSecret struct {
	cs                       ciphersuite.CipherSuite
	leafIndex                uint32
	generation               uint64 // current ratchet generation (both ratchets stay in sync)
	leafSecret               *ciphersuite.Secret
	handshakeRatchetSecret   *ciphersuite.Secret
	applicationRatchetSecret *ciphersuite.Secret
	sequenceNumber           uint64 // message counter (separate from ratchet generation)
	maxForwardDistance       uint32 // largest forward jump one message may cause (see DefaultMaxForwardDistance)
	// secretCache retains ratchet secrets for past generations to support
	// out-of-order decryption. A secret is deleted once a successful decryption consumes
	// it (RFC 9420 §9.2, see consumeCachedSecret). At most maxCachedGenerations entries
	// are kept: when the cache is full, the oldest generation is evicted to make room
	// (see storeCachedSecret).
	secretCache map[uint32]*cachedGenSecret
	// secretCacheOrder lists the generations in secretCache, oldest first. Generations are
	// stored in increasing order, so the front entry is the one evicted next.
	secretCacheOrder []uint32
	// usedApplicationGenerations / usedHandshakeGenerations mark the generations that were
	// consumed on each ratchet while the ratchet still sits on them: the current generation,
	// or one that a pending decryption is about to commit to. A generation behind the ratchet
	// is never marked. Its consumed secret is gone from secretCache, so CheckGenerationUnused
	// refuses it, and the mark is pruned when the ratchet moves past it (see
	// cacheSkippedGeneration). The two ratchets are independent (each starts at generation 0),
	// so they are tracked separately to avoid false replay errors when e.g. a handshake
	// message and an application message both use generation 0.
	usedApplicationGenerations map[uint32]struct{}
	usedHandshakeGenerations   map[uint32]struct{}
}

// NewTree creates a new secret tree from an encryption secret and cipher suite.
//
// The encryption_secret is derived from the key schedule (RFC 9420 §8) using:
//
//	encryption_secret = DeriveSecret(epoch_secret, "encryption")
//
// The tree initializes with generation 0 and creates leaf secrets on-demand
// when LeafForIndex is called.
//
// Parameters:
//   - encryptionSecret: The root secret from the key schedule (MUST NOT be nil)
//   - leafCount: Number of leaves (group members) in the tree (MUST be > 0)
//   - cs: Cipher suite for HKDF operations
//
// Returns an error if encryptionSecret is nil or leafCount is zero.
func NewTree(encryptionSecret *ciphersuite.Secret, leafCount uint32, cs ciphersuite.CipherSuite) (*Tree, error) {
	if encryptionSecret == nil {
		return nil, fmt.Errorf("encryption_secret is nil")
	}
	if leafCount == 0 {
		return nil, fmt.Errorf("leaf_count must be > 0")
	}
	return &Tree{
		cs:                 cs,
		encryptionSecret:   encryptionSecret,
		leafCount:          leafCount,
		generation:         0,
		leafCache:          make(map[uint32]*LeafSecret),
		maxForwardDistance: DefaultMaxForwardDistance,
	}, nil
}

// Detach gives the tree its own copy of the encryption secret so the original can be erased independently.
func (t *Tree) Detach() {
	if t == nil || t.erased || t.encryptionSecret == nil {
		return
	}
	t.encryptionSecret = t.encryptionSecret.Clone()
}

// Zero erases the tree root and the secrets of its cached leaves (RFC 9420 §9.2).
func (t *Tree) Zero() {
	if t == nil {
		return
	}
	for _, leaf := range t.leafCache {
		if leaf != nil {
			leaf.DeleteLeaf()
		}
	}
	clear(t.leafCache)
	t.encryptionSecret.SecureZero()
	t.erased = true
}

// LeafCount returns the number of leaves in the tree.
func (t *Tree) LeafCount() uint32 { return t.leafCount }

// Generation returns the current epoch generation of the tree.
func (t *Tree) Generation() uint64 { return t.generation }

// IncrementGeneration increments the epoch generation counter.
func (t *Tree) IncrementGeneration() { t.generation++ }

// SequenceNumber returns the sequence number that the next message of leafIndex uses. A leaf whose ratchet
// is not loaded has never been used in this tree, so its sequence number is 0.
func (t *Tree) SequenceNumber(leafIndex uint32) uint64 {
	if t == nil {
		return 0
	}
	ls, ok := t.leafCache[leafIndex]
	if !ok || ls == nil {
		return 0
	}
	return ls.sequenceNumber
}

// MaxForwardDistance returns how many generations a single message may move a
// leaf's ratchet forward. The default is DefaultMaxForwardDistance.
func (t *Tree) MaxForwardDistance() uint32 { return t.maxForwardDistance }

// SetMaxForwardDistance changes the forward-jump limit for this tree and for the
// leaves it has already created. d must be at least 1: with d = 0 even the next
// in-order generation (one step ahead) would be rejected. The limit is local
// policy, so it is not part of the serialized state; UnmarshalFull restores
// DefaultMaxForwardDistance.
func (t *Tree) SetMaxForwardDistance(d uint32) error {
	if d == 0 {
		return fmt.Errorf("max forward distance must be > 0")
	}
	t.maxForwardDistance = d
	for _, leaf := range t.leafCache {
		if leaf != nil {
			leaf.maxForwardDistance = d
		}
	}
	return nil
}

// LeafForIndex returns a LeafSecret for the given leaf index (RFC 9420 §9, Figure 25).
// Each call creates a fresh LeafSecret starting at ratchet generation t.generation.
// The leaf secret is derived as:
//
//	leaf_secret = NavigateTree(encryption_secret, leaf_index)
//	handshake_ratchet = DeriveSecret(leaf_secret, "handshake")
//	application_ratchet = DeriveSecret(leaf_secret, "application")
//
// For single-member groups (leafCount == 1), the encryption_secret itself
// is used as the leaf_secret (no tree navigation needed).
//
// Parameters:
//   - leafIndex: The index of the leaf (0 <= leafIndex < leafCount)
//
// Returns an error if leafIndex is out of range.
func (t *Tree) LeafForIndex(leafIndex uint32) (*LeafSecret, error) {
	if t.erased {
		return nil, fmt.Errorf("secret tree was erased")
	}
	if leafIndex >= t.leafCount {
		return nil, fmt.Errorf("leaf index %d out of range [0, %d)", leafIndex, t.leafCount)
	}

	// Return cached leaf if available — preserves ratchet state (generation,
	// sequenceNumber) across successive encrypt/decrypt calls on the same leaf.
	if ls, ok := t.leafCache[leafIndex]; ok {
		return ls, nil
	}

	var leafSecret *ciphersuite.Secret
	if t.leafCount == 1 {
		// Give the leaf its own secret so deleting it keeps the root available for restore.
		leafSecret = t.encryptionSecret.Clone()
	} else {
		leafSecret = t.deriveLeafSecret(leafIndex)
	}

	// RFC 9420 §9, Figure 26: derive two ratchet roots from leaf_secret
	handshakeRatchetSecret, err := leafSecret.DeriveSecret(t.cs, "handshake")
	if err != nil {
		return nil, fmt.Errorf("deriving handshake ratchet secret: %w", err)
	}

	applicationRatchetSecret, err := leafSecret.DeriveSecret(t.cs, "application")
	if err != nil {
		return nil, fmt.Errorf("deriving application ratchet secret: %w", err)
	}

	// Advance both ratchets to the tree's current epoch generation.
	ls := &LeafSecret{
		cs:                       t.cs,
		leafIndex:                leafIndex,
		generation:               0,
		leafSecret:               leafSecret,
		handshakeRatchetSecret:   handshakeRatchetSecret,
		applicationRatchetSecret: applicationRatchetSecret,
		sequenceNumber:           0,
		maxForwardDistance:       t.maxForwardDistance,
	}
	if err := ls.ratchetTo(uint32(t.generation)); err != nil {
		return nil, fmt.Errorf("advancing to epoch generation %d: %w", t.generation, err)
	}
	t.leafCache[leafIndex] = ls
	return ls, nil
}

// MarshalFull exports the full persisted state of the secret tree, including
// initialized per-leaf ratchet state. Past-generation caches are intentionally
// excluded to preserve forward secrecy. The used-generation marks of each ratchet
// are included, so a restored tree still refuses a generation it already consumed.
func (t *Tree) MarshalFull() *TreeState {
	if t == nil {
		return nil
	}

	state := &TreeState{
		EncryptionSecret: append([]byte(nil), t.encryptionSecret.AsSlice()...),
		LeafCount:        t.leafCount,
		Generation:       t.generation,
		LeafStates:       make(map[uint32]LeafState, len(t.leafCache)),
	}

	for leafIndex, leaf := range t.leafCache {
		if leaf == nil {
			continue
		}
		state.LeafStates[leafIndex] = LeafState{
			Generation:                 leaf.generation,
			SequenceNumber:             leaf.sequenceNumber,
			LeafSecret:                 cloneSecretBytes(leaf.leafSecret),
			ApplicationSecret:          cloneSecretBytes(leaf.applicationRatchetSecret),
			HandshakeSecret:            cloneSecretBytes(leaf.handshakeRatchetSecret),
			UsedApplicationGenerations: sortedGenerations(leaf.usedApplicationGenerations),
			UsedHandshakeGenerations:   sortedGenerations(leaf.usedHandshakeGenerations),
		}
	}

	if len(state.LeafStates) == 0 {
		state.LeafStates = nil
	}

	return state
}

// deriveLeafSecret derives the leaf secret for a given leaf index using
// RFC 9420 §9 tree navigation on a left-balanced binary tree.
//
// The algorithm navigates from the root to the target leaf by repeatedly
// dividing the tree in half:
//   - If target leaf is in the left half (pos < 2^k): derive with "left" label
//   - If target leaf is in the right half: derive with "right" label and adjust position
//
// This produces a unique path for each leaf, ensuring leaf isolation:
//
//	Example: 8 leaves, reaching leaf 5
//	Root ──► "right" (pos=5 >= 4) ──► "right" (pos=1 >= 2) ──► "left" (pos=1 < 2) ──► Leaf 5
//
// Why left-balanced? This structure minimizes tree depth for any N, ensuring
// O(log N) HKDF operations to reach any leaf.
//
// Parameters:
//   - leafIndex: Target leaf index (0-based)
//
// Returns the derived leaf secret.
func (t *Tree) deriveLeafSecret(leafIndex uint32) *ciphersuite.Secret {
	current := t.encryptionSecret
	n := t.leafCount
	pos := leafIndex

	for n > 1 {
		k := prevPow2(n) // largest power-of-2 strictly less than n
		if pos < k {
			current, _ = current.KdfExpandLabel("tree", []byte("left"), t.cs.HashLength())
			n = k
		} else {
			current, _ = current.KdfExpandLabel("tree", []byte("right"), t.cs.HashLength())
			pos -= k
			n -= k
		}
	}
	return current
}

// prevPow2 returns the largest power of 2 strictly less than n (n > 1).
func prevPow2(n uint32) uint32 {
	p := uint32(1)
	for p*2 < n {
		p *= 2
	}
	return p
}

// ratchetTo advances both ratchets (handshake and application) to the target generation.
//
// This is the core forward secrecy mechanism. The ratchet evolves as:
//
//	ratchet_secret[j+1] = HKDF-Expand-Label(ratchet_secret[j], "secret", j, Nh)
//
// where j is the current generation and Nh is the hash output length (32 for SHA-256).
//
// RFC 9420 §9.1, Figure 27:
//
//	ratchet[0] ──► Derive("secret", 0) ──► ratchet[1]
//	                                          │
//	                                          ├─► key[1], nonce[1]
//	                                          │
//	                                          └─► Derive("secret", 1) ──► ratchet[2]
//	                                                                        │
//	                                                                        └─► key[2], nonce[2]
//
// Forward secrecy: Once advanced from generation j to j+1, the secrets for
// generation j are irrecoverably lost (unless explicitly retained).
//
// Parameters:
//   - gen: Target generation (MUST be >= current generation)
//
// Returns an error if gen < current generation (can't go backwards).
// This is a no-op if already at the target generation.
func (ls *LeafSecret) ratchetTo(gen uint32) error {
	if uint64(gen) < ls.generation {
		// Past generation: must be in the cache for out-of-order decryption.
		if _, ok := ls.secretCache[gen]; ok {
			return nil // cached — key derivation will use secretCache[gen]
		}
		return fmt.Errorf("generation %d already advanced past (current: %d)", gen, ls.generation)
	}
	nh := ls.cs.HashLength()
	for ls.generation < uint64(gen) {
		g := uint32(ls.generation)
		genBytes := uint32ToBytes(g)

		next, err := ls.applicationRatchetSecret.KdfExpandLabel("secret", genBytes, nh)
		if err != nil {
			return fmt.Errorf("advance application ratchet (gen %d): %w", g, err)
		}
		nextHs, err := ls.handshakeRatchetSecret.KdfExpandLabel("secret", genBytes, nh)
		if err != nil {
			next.SecureZero()
			return fmt.Errorf("advance handshake ratchet (gen %d): %w", g, err)
		}

		// Keep the secrets of generation g for out-of-order delivery, unless they were consumed.
		// Clone secrets before zeroing so the kept copy holds the gen-g value.
		ls.cacheSkippedGeneration(g, ls.applicationRatchetSecret.Clone(), ls.handshakeRatchetSecret.Clone())

		ls.applicationRatchetSecret.SecureZero() // RFC §9.2: delete consumed secret
		ls.applicationRatchetSecret = next
		ls.handshakeRatchetSecret.SecureZero() // RFC §9.2: delete consumed secret
		ls.handshakeRatchetSecret = nextHs

		ls.generation++
	}
	return nil
}

// storeCachedSecret keeps the secrets of generation gen for out-of-order decryption. When the
// cache already holds maxCachedGenerations entries, the oldest generation is evicted first, so the
// newest generations stay available. A cache that stopped storing once full would make every
// later reordered or skipped message undecryptable. The cache takes ownership of both secrets.
func (ls *LeafSecret) storeCachedSecret(gen uint32, application, handshake *ciphersuite.Secret) {
	if ls.secretCache == nil {
		ls.secretCache = make(map[uint32]*cachedGenSecret)
	}
	if _, already := ls.secretCache[gen]; already {
		application.SecureZero()
		handshake.SecureZero()
		return
	}
	if len(ls.secretCache) >= maxCachedGenerations {
		ls.evictOldestCachedSecret()
	}
	ls.secretCache[gen] = &cachedGenSecret{application: application, handshake: handshake}
	ls.secretCacheOrder = append(ls.secretCacheOrder, gen)
}

// evictOldestCachedSecret removes the oldest cached generation and wipes its secrets.
func (ls *LeafSecret) evictOldestCachedSecret() {
	for len(ls.secretCacheOrder) > 0 {
		oldest := ls.secretCacheOrder[0]
		ls.secretCacheOrder = ls.secretCacheOrder[1:]
		if cached, ok := ls.secretCache[oldest]; ok {
			cached.application.SecureZero()
			cached.handshake.SecureZero()
			delete(ls.secretCache, oldest)
			return
		}
	}
}

// cacheSkippedGeneration is called when the ratchet moves past generation gen. The secret of each ratchet
// is kept for out-of-order decryption only if gen was not consumed on that ratchet: a consumed secret is
// wiped instead (RFC 9420 §9.2). The mark of gen is pruned here, because gen is behind the ratchet from now
// on. A replay of gen is refused by CheckGenerationUnused, since its secret is no longer cached for a
// consumed ratchet. The cache takes ownership of both secrets.
func (ls *LeafSecret) cacheSkippedGeneration(gen uint32, application, handshake *ciphersuite.Secret) {
	if _, used := ls.usedApplicationGenerations[gen]; used {
		delete(ls.usedApplicationGenerations, gen)
		application.SecureZero()
		application = nil
	}
	if _, used := ls.usedHandshakeGenerations[gen]; used {
		delete(ls.usedHandshakeGenerations, gen)
		handshake.SecureZero()
		handshake = nil
	}
	if application == nil && handshake == nil {
		return
	}
	ls.storeCachedSecret(gen, application, handshake)
}

// consumeCachedSecret deletes the secret of one ratchet for generation gen, which a successful decryption
// has just consumed (RFC 9420 §9.2). The entry leaves the cache, and the eviction order, once neither
// ratchet has a secret left for gen. Consumed secrets are never replayable from the cache.
func (ls *LeafSecret) consumeCachedSecret(gen uint32, handshake bool) {
	cached, ok := ls.secretCache[gen]
	if !ok {
		return
	}
	if handshake {
		cached.handshake.SecureZero()
		cached.handshake = nil
	} else {
		cached.application.SecureZero()
		cached.application = nil
	}
	if cached.application != nil || cached.handshake != nil {
		return
	}
	delete(ls.secretCache, gen)
	for i, g := range ls.secretCacheOrder {
		if g == gen {
			ls.secretCacheOrder = append(ls.secretCacheOrder[:i], ls.secretCacheOrder[i+1:]...)
			break
		}
	}
}

// checkForwardDistance rejects a generation that is more than maxForwardDistance
// steps ahead of the current generation (see DefaultMaxForwardDistance).
//
// It runs before ratchetTo, so a rejected generation leaves the ratchet where it
// was and no key derivation is done. RFC 9420 §15.3 describes the same attack:
// a message with a huge generation forces billions of derivations unless the
// application limits how far the ratchet moves. Generations at or behind the
// current position are not checked here; they are served from secretCache or
// rejected by ratchetTo.
func (ls *LeafSecret) checkForwardDistance(gen uint32) error {
	if uint64(gen) > ls.generation+uint64(ls.maxForwardDistance) {
		return fmt.Errorf("generation %d is more than %d steps ahead of current generation %d",
			gen, ls.maxForwardDistance, ls.generation)
	}
	return nil
}

// Advance ratchets both secrets (handshake and application) one step forward,
// providing forward secrecy.
//
// After Advance, secrets for the previous generation are overwritten and irrecoverable.
//
// RFC 9420 §9.1:
//
//	After sending a message with generation j, the sender SHOULD advance
//	the ratchet to generation j+1 and delete the secrets for generation j.
func (ls *LeafSecret) Advance() error {
	return ls.ratchetTo(uint32(ls.generation) + 1)
}

// CurrentGeneration returns the current ratchet generation.
func (ls *LeafSecret) CurrentGeneration() uint32 {
	return uint32(ls.generation)
}

// ApplicationKey derives the application content key for generation gen.
//
// RFC 9420 §9.1:
//
//	application_key[j] = HKDF-Expand-Label(
//	    application_ratchet_secret[j],
//	    "key",
//	    j,
//	    AEAD.Nk  // 16 bytes for AES-128-GCM
//	)
//
// The generation index j is included in the derivation to ensure that
// different generations produce different keys even if the ratchet state
// is somehow duplicated.
//
// Parameters:
//   - gen: Target generation. A generation more than the forward limit
//     (DefaultMaxForwardDistance) ahead of the current one is rejected
//     without advancing the ratchet.
//
// Returns the 16-byte application encryption key, or an error if derivation fails.
func (ls *LeafSecret) ApplicationKey(generation uint32) ([]byte, error) {
	if err := ls.checkForwardDistance(generation); err != nil {
		return nil, err
	}
	if err := ls.ratchetTo(generation); err != nil {
		return nil, err
	}
	secret := ls.applicationRatchetSecret
	if uint64(generation) < ls.generation {
		if cached, ok := ls.secretCache[generation]; ok && cached.application != nil {
			secret = cached.application
		} else {
			return nil, fmt.Errorf("application key for generation %d not in cache", generation)
		}
	}
	key, err := secret.KdfExpandLabel("key", uint32ToBytes(generation), ls.cs.AEADKeyLength())
	if err != nil {
		return nil, fmt.Errorf("deriving application key: %w", err)
	}
	return key.AsSlice(), nil
}

// ApplicationNonce derives the application content nonce for generation gen.
//
// RFC 9420 §9.1:
//
//	application_nonce[j] = HKDF-Expand-Label(
//	    application_ratchet_secret[j],
//	    "nonce",
//	    j,
//	    AEAD.Nn  // 12 bytes for GCM
//	)
//
// Parameters:
//   - gen: Target generation. A generation more than the forward limit
//     (DefaultMaxForwardDistance) ahead of the current one is rejected
//     without advancing the ratchet.
//
// Returns the 12-byte nonce for AES-GCM encryption, or an error if derivation fails.
func (ls *LeafSecret) ApplicationNonce(generation uint32) ([]byte, error) {
	if err := ls.checkForwardDistance(generation); err != nil {
		return nil, err
	}
	if err := ls.ratchetTo(generation); err != nil {
		return nil, err
	}
	secret := ls.applicationRatchetSecret
	if uint64(generation) < ls.generation {
		if cached, ok := ls.secretCache[generation]; ok && cached.application != nil {
			secret = cached.application
		} else {
			return nil, fmt.Errorf("application nonce for generation %d not in cache", generation)
		}
	}
	nonce, err := secret.KdfExpandLabel("nonce", uint32ToBytes(generation), ls.cs.AEADNonceLength())
	if err != nil {
		return nil, fmt.Errorf("deriving application nonce: %w", err)
	}
	return nonce.AsSlice(), nil
}

// HandshakeKey derives the handshake content key for generation gen.
//
// RFC 9420 §9.1:
//
//	handshake_key[j] = HKDF-Expand-Label(
//	    handshake_ratchet_secret[j],
//	    "key",
//	    j,
//	    AEAD.Nk  // 16 bytes for AES-128-GCM
//	)
//
// This key is used for encrypting Proposal and Commit messages (handshake).
// It is derived from a separate ratchet than application keys to ensure
// isolation between handshake and application message security.
//
// Parameters:
//   - gen: Target generation. A generation more than the forward limit
//     (DefaultMaxForwardDistance) ahead of the current one is rejected
//     without advancing the ratchet.
//
// Returns the 16-byte handshake encryption key, or an error if derivation fails.
func (ls *LeafSecret) HandshakeKey(generation uint32) ([]byte, error) {
	if err := ls.checkForwardDistance(generation); err != nil {
		return nil, err
	}
	if err := ls.ratchetTo(generation); err != nil {
		return nil, err
	}
	secret := ls.handshakeRatchetSecret
	if uint64(generation) < ls.generation {
		if cached, ok := ls.secretCache[generation]; ok && cached.handshake != nil {
			secret = cached.handshake
		} else {
			return nil, fmt.Errorf("handshake key for generation %d not in cache", generation)
		}
	}
	key, err := secret.KdfExpandLabel("key", uint32ToBytes(generation), ls.cs.AEADKeyLength())
	if err != nil {
		return nil, fmt.Errorf("deriving handshake key: %w", err)
	}
	return key.AsSlice(), nil
}

// HandshakeNonce derives the handshake content nonce for generation gen.
//
// RFC 9420 §9.1:
//
//	handshake_nonce[j] = HKDF-Expand-Label(
//	    handshake_ratchet_secret[j],
//	    "nonce",
//	    j,
//	    AEAD.Nn  // 12 bytes for GCM
//	)
//
// Parameters:
//   - gen: Target generation. A generation more than the forward limit
//     (DefaultMaxForwardDistance) ahead of the current one is rejected
//     without advancing the ratchet.
//
// Returns the 12-byte nonce for handshake message encryption, or an error if derivation fails.
func (ls *LeafSecret) HandshakeNonce(generation uint32) ([]byte, error) {
	if err := ls.checkForwardDistance(generation); err != nil {
		return nil, err
	}
	if err := ls.ratchetTo(generation); err != nil {
		return nil, err
	}
	secret := ls.handshakeRatchetSecret
	if uint64(generation) < ls.generation {
		if cached, ok := ls.secretCache[generation]; ok && cached.handshake != nil {
			secret = cached.handshake
		} else {
			return nil, fmt.Errorf("handshake nonce for generation %d not in cache", generation)
		}
	}
	nonce, err := secret.KdfExpandLabel("nonce", uint32ToBytes(generation), ls.cs.AEADNonceLength())
	if err != nil {
		return nil, fmt.Errorf("deriving handshake nonce: %w", err)
	}
	return nonce.AsSlice(), nil
}

// EncryptionKey derives a content encryption key for generation seqNum using
// the application ratchet.
//
// This is a convenience method that delegates to ApplicationKey for backward
// compatibility with the framing package interface.
//
// Note: RFC 9420 §9 distinguishes handshake vs application ratchets by content_type.
// This method always uses the application ratchet. For handshake messages, use
// HandshakeKey directly.
//
// Parameters:
//   - seqNum: Sequence number (used as generation index)
//
// Returns the 16-byte encryption key, or an error if derivation fails.
func (ls *LeafSecret) EncryptionKey(seqNum uint64) ([]byte, error) {
	if err := checkSequence(seqNum); err != nil {
		return nil, err
	}
	return ls.ApplicationKey(uint32(seqNum))
}

// Nonce derives a content encryption nonce for generation seqNum using
// the application ratchet.
//
// This is a convenience method that delegates to ApplicationNonce for backward
// compatibility with the framing package interface.
//
// Parameters:
//   - seqNum: Sequence number (used as generation index)
//
// Returns the 12-byte nonce for AES-GCM, or an error if derivation fails.
func (ls *LeafSecret) Nonce(seqNum uint64) ([]byte, error) {
	if err := checkSequence(seqNum); err != nil {
		return nil, err
	}
	return ls.ApplicationNonce(uint32(seqNum))
}

// maxAEADSequence is the maximum AEAD nonce counter for AES-GCM (2^32 − 1).
// Exceeding this risks nonce reuse per NIST SP 800-38D and RFC 9420 §15.2.
const maxAEADSequence uint64 = (1 << 32) - 1

// errSequenceBeyondLimit is returned for a sequence number that does not fit the 32-bit generation.
var errSequenceBeyondLimit = errors.New("sequence number exceeds the AEAD limit")

// checkSequence validates the sequence number before converting it to a 32-bit generation
// (RFC 9420 §9.1).
func checkSequence(seqNum uint64) error {
	if seqNum > maxAEADSequence {
		return fmt.Errorf("%w: %d > %d, advance the epoch before sending", errSequenceBeyondLimit, seqNum, maxAEADSequence)
	}
	return nil
}

// IsSequenceExhausted reports whether the next send would exceed the AEAD
// nonce limit, which would cause nonce reuse and break security guarantees.
// Callers must advance the epoch (commit) before sending if this returns true.
func (ls *LeafSecret) IsSequenceExhausted() bool {
	return ls.sequenceNumber > maxAEADSequence
}

// NextSequenceNumber returns the current sequence number and increments it.
//
// The generation it returns is one this leaf sends with. Nobody decrypts it with this leaf, so it is marked as
// consumed on both ratchets, and its secrets are deleted when the ratchet moves past it instead of being cached
// for out-of-order decryption (RFC 9420 §9.1, §9.2).
func (ls *LeafSecret) NextSequenceNumber() uint64 {
	seq := ls.sequenceNumber
	ls.sequenceNumber++
	ls.markSent(seq)
	return seq
}

// FinishSend moves the ratchets past generation seq once the sender has derived the key and nonce it sends
// with. The generation is marked as consumed, so its secrets are deleted now instead of staying in memory, and
// in the saved state, until the next send (RFC 9420 §9.2). The last generation of the epoch, 2^32-1, has no
// successor and stays until the epoch ends.
func (ls *LeafSecret) FinishSend(seq uint64) error {
	if seq >= maxAEADSequence || seq != ls.generation {
		return nil
	}
	ls.markSent(seq)
	return ls.ratchetTo(uint32(seq) + 1)
}

// SettleSentGenerations deletes the secrets of the generations that leafIndex already sent with, in a state
// saved before senders moved their ratchet after each send. Such a state keeps the ratchet at the last generation
// sent, with the sequence number one past it. The generations from the ratchet up to the sequence number are
// marked as consumed and the ratchet moves past them. A leaf the tree has not derived is left alone.
func (t *Tree) SettleSentGenerations(leafIndex uint32) error {
	ls, ok := t.leafCache[leafIndex]
	if !ok || ls == nil || ls.applicationRatchetSecret == nil || ls.sequenceNumber <= ls.generation {
		return nil
	}
	target := min(ls.sequenceNumber, maxAEADSequence)
	if target-ls.generation > uint64(ls.maxForwardDistance) {
		return fmt.Errorf("leaf %d: sequence number %d is more than %d generations ahead of the ratchet (%d)",
			leafIndex, ls.sequenceNumber, ls.maxForwardDistance, ls.generation)
	}
	for g := ls.generation; g < target; g++ {
		ls.markSent(g)
	}
	return ls.ratchetTo(uint32(target))
}

// markSent marks generation seq, one this leaf sends with, as consumed on both ratchets.
func (ls *LeafSecret) markSent(seq uint64) {
	if seq > maxAEADSequence || seq < ls.generation {
		return
	}
	gen := uint32(seq)
	if ls.usedApplicationGenerations == nil {
		ls.usedApplicationGenerations = make(map[uint32]struct{})
	}
	ls.usedApplicationGenerations[gen] = struct{}{}
	if ls.usedHandshakeGenerations == nil {
		ls.usedHandshakeGenerations = make(map[uint32]struct{})
	}
	ls.usedHandshakeGenerations[gen] = struct{}{}
}

// MarkGenerationUsed records that generation gen has been consumed for decryption
// on the given ratchet (handshake=true or application=false).
// Returns an error if the generation was already used on that ratchet (replay detected).
// RFC 9420 §9.2: receivers MUST NOT accept a message with a generation that was
// already processed, and the secret of a consumed generation must be deleted. The two
// ratchets are independent, so their generations are consumed separately.
//
// A generation behind the ratchet is consumed by deleting its cached secret for this
// ratchet, so no mark is kept for it. The current generation, or one that a pending
// decryption is about to commit to, is marked instead, and the mark is pruned when the
// ratchet moves past it (see cacheSkippedGeneration). This keeps the marks bounded.
func (ls *LeafSecret) MarkGenerationUsed(gen uint32, handshake bool) error {
	if err := ls.CheckGenerationUnused(gen, handshake); err != nil {
		return err
	}
	if uint64(gen) < ls.generation {
		ls.consumeCachedSecret(gen, handshake)
		return nil
	}
	if err := ls.checkForwardDistance(gen); err != nil {
		return err
	}
	if handshake {
		if ls.usedHandshakeGenerations == nil {
			ls.usedHandshakeGenerations = make(map[uint32]struct{})
		}
		ls.usedHandshakeGenerations[gen] = struct{}{}
	} else {
		if ls.usedApplicationGenerations == nil {
			ls.usedApplicationGenerations = make(map[uint32]struct{})
		}
		ls.usedApplicationGenerations[gen] = struct{}{}
	}
	return nil
}

// CheckGenerationUnused returns the replay error if generation gen was already consumed on the
// given ratchet. It records nothing, so a decryption can check for a replay before it verifies
// the message and consumes the generation with MarkGenerationUsed only once the message is accepted.
//
// A generation behind the ratchet can be used only while its secret is still cached. A consumed or
// evicted secret is gone, so such a generation is refused here, however long ago it was pruned. A
// generation at or after the current position is refused only when it is marked as used.
func (ls *LeafSecret) CheckGenerationUnused(gen uint32, handshake bool) error {
	if uint64(gen) < ls.generation {
		cached, ok := ls.secretCache[gen]
		if ok && ((handshake && cached.handshake != nil) || (!handshake && cached.application != nil)) {
			return nil
		}
		return fmt.Errorf("replay detected: generation %d already consumed or no longer cached for leaf %d", gen, ls.leafIndex)
	}
	if handshake {
		if _, already := ls.usedHandshakeGenerations[gen]; already {
			return fmt.Errorf("replay detected: generation %d already processed for leaf %d (handshake)", gen, ls.leafIndex)
		}
		return nil
	}
	if _, already := ls.usedApplicationGenerations[gen]; already {
		return fmt.Errorf("replay detected: generation %d already processed for leaf %d", gen, ls.leafIndex)
	}
	return nil
}

// SetSequenceNumber sets the sequence number.
func (ls *LeafSecret) SetSequenceNumber(seq uint64) {
	ls.sequenceNumber = seq
}

// DeleteLeaf zeroes all ratchet secrets for a removed or destroyed leaf (RFC 9420 §9.2).
//
// RFC 9420 §9.2 (Deletion Schedule):
//
//	When a member leaves the group (or is removed), the secrets for that
//	member's leaf SHOULD be deleted to prevent decryption of future messages.
//
// After DeleteLeaf, the leaf cannot be used to encrypt or decrypt messages.
// Any subsequent key derivation will use zeroed secrets and produce invalid keys.
func (ls *LeafSecret) DeleteLeaf() {
	if ls.leafSecret != nil {
		ls.leafSecret.SecureZero() // RFC §9.2: MUST delete secret values from memory
		ls.leafSecret = nil
	}
	if ls.handshakeRatchetSecret != nil {
		ls.handshakeRatchetSecret.SecureZero()
		ls.handshakeRatchetSecret = nil
	}
	if ls.applicationRatchetSecret != nil {
		ls.applicationRatchetSecret.SecureZero()
		ls.applicationRatchetSecret = nil
	}
	for _, cached := range ls.secretCache {
		if cached.application != nil {
			cached.application.SecureZero()
		}
		if cached.handshake != nil {
			cached.handshake.SecureZero()
		}
	}
	ls.secretCache = nil
	ls.secretCacheOrder = nil
	ls.usedApplicationGenerations = nil
	ls.usedHandshakeGenerations = nil
	ls.sequenceNumber = 0
}

// Encrypt encrypts plaintext for the given sequence number using the application ratchet.
//
// RFC 9420 §9.1:
//
//	ciphertext = AEAD-Seal(application_key[seqNum], application_nonce[seqNum], plaintext, aad)
//
//nolint:gocritic // Keep separate []byte parameters for clarity
func (ls *LeafSecret) Encrypt(plaintext []byte, aad []byte, seqNum uint64) ([]byte, error) {
	if err := checkSequence(seqNum); err != nil {
		return nil, err
	}
	key, err := ls.ApplicationKey(uint32(seqNum))
	if err != nil {
		return nil, fmt.Errorf("getting encryption key: %w", err)
	}
	nonce, err := ls.ApplicationNonce(uint32(seqNum))
	if err != nil {
		return nil, fmt.Errorf("getting nonce: %w", err)
	}
	if err := ls.FinishSend(seqNum); err != nil {
		return nil, err
	}
	return ciphersuite.EncryptWithCipherSuite(key, nonce, plaintext, aad, ls.cs)
}

// Decrypt decrypts a message for the given sequence number using the application ratchet.
//   - seqNum: Sequence number for key/nonce derivation
//
// Returns the decrypted plaintext, or an error if decryption fails (e.g., wrong key,
// tampered ciphertext, or mismatched AAD).
//
// The generation is consumed only after the message is authenticated (RFC 9420 §9.2). A
// generation that was already consumed is refused before any key is derived, and a message
// that fails authentication leaves the ratchet and the cache as they were.
//
// RFC 9420 §9.1:
//
//	plaintext = AEAD-Open(application_key[seqNum], application_nonce[seqNum], ciphertext, aad)
//
//nolint:gocritic // Keep separate []byte parameters for clarity
func (ls *LeafSecret) Decrypt(ciphertext []byte, aad []byte, seqNum uint64) ([]byte, error) {
	if err := checkSequence(seqNum); err != nil {
		return nil, err
	}
	gen := uint32(seqNum)
	if err := ls.CheckGenerationUnused(gen, false); err != nil {
		return nil, err
	}
	pending, err := ls.BeginDecryption(gen)
	if err != nil {
		return nil, fmt.Errorf("getting encryption key: %w", err)
	}
	// Unless the message is authenticated and Commit runs below, the derived secrets are wiped here.
	defer pending.Discard()

	key, err := pending.Key(false)
	if err != nil {
		return nil, fmt.Errorf("getting encryption key: %w", err)
	}
	nonce, err := pending.Nonce(false)
	if err != nil {
		return nil, fmt.Errorf("getting nonce: %w", err)
	}
	plaintext, err := ciphersuite.DecryptWithCipherSuite(key, nonce, ciphertext, aad, ls.cs)
	if err != nil {
		return nil, err
	}
	if err := ls.MarkGenerationUsed(gen, false); err != nil {
		return nil, err
	}
	pending.Commit()

	return plaintext, nil
}

// Helper functions

func uint32ToBytes(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

// Marshal serializes the tree state to TLS presentation language format.
//
// The serialized format is:
//
//	struct {
//	    opaque encryption_secret<V>;
//	    uint32 leaf_count;
//	    uint64 generation;
//	} SecretTree;
//
// This allows the tree state to be persisted or transmitted for state synchronization.
// Note: Only the tree-level state is serialized. Leaf-specific ratchet state
// is NOT included and must be managed separately if needed.
func (t *Tree) Marshal() []byte {
	w := tls.NewWriter()
	w.WriteVLBytes(t.encryptionSecret.AsSlice())
	w.WriteUint32(t.leafCount)
	w.WriteUint64(t.generation)
	return w.Bytes()
}

// Unmarshal deserializes the tree state from TLS presentation language format.
//
// Parameters:
//   - data: The serialized tree data
//   - cs: Cipher suite for HKDF operations (must match the one used for serialization)
//
// Returns the reconstructed Tree, or an error if the data is malformed.
//
// Note: The deserialized tree will have the same encryption_secret and generation
// as the original, but leaf-specific ratchet state is NOT restored. Leaf secrets
// must be re-derived using LeafForIndex after unmarshaling.
func Unmarshal(data []byte, cs ciphersuite.CipherSuite) (*Tree, error) {
	if !cs.IsSupported() {
		return nil, fmt.Errorf("%w: %d", ciphersuite.ErrUnsupportedSuite, cs)
	}
	r := tls.NewReader(data)

	encSecretBytes, err := r.ReadVLBytes()
	if err != nil {
		return nil, err
	}
	leafCount, err := r.ReadUint32()
	if err != nil {
		return nil, err
	}
	generation, err := r.ReadUint64()
	if err != nil {
		return nil, err
	}
	// The same checks as UnmarshalFull: the whole input is one tree, with at least one leaf and a secret
	// that this package could have produced.
	if r.Remaining() != 0 {
		return nil, fmt.Errorf("secret tree: %d trailing bytes", r.Remaining())
	}
	if leafCount == 0 {
		return nil, fmt.Errorf("secret tree leaf_count must be > 0")
	}
	if err := checkRestoredSecret("encryption_secret", encSecretBytes, cs); err != nil {
		return nil, err
	}
	if allZero(encSecretBytes) {
		return nil, fmt.Errorf("secret tree encryption_secret is all zeros")
	}

	return &Tree{
		cs:                 cs,
		encryptionSecret:   ciphersuite.NewSecretForCS(cs, encSecretBytes),
		leafCount:          leafCount,
		generation:         generation,
		leafCache:          make(map[uint32]*LeafSecret),
		maxForwardDistance: DefaultMaxForwardDistance,
	}, nil
}

// UnmarshalFull restores a Tree from a fully persisted TreeState.
func UnmarshalFull(state *TreeState, cs ciphersuite.CipherSuite) (*Tree, error) {
	if state == nil {
		return nil, fmt.Errorf("tree state is nil")
	}
	if len(state.EncryptionSecret) == 0 {
		return nil, fmt.Errorf("tree state encryption_secret is empty")
	}
	if state.LeafCount == 0 {
		return nil, fmt.Errorf("tree state leaf_count must be > 0")
	}
	if !cs.IsSupported() {
		return nil, fmt.Errorf("%w: %d", ciphersuite.ErrUnsupportedSuite, cs)
	}
	// Validate the saved root before reconstructing the tree.
	if err := checkRestoredSecret("encryption_secret", state.EncryptionSecret, cs); err != nil {
		return nil, err
	}
	if allZero(state.EncryptionSecret) {
		return nil, fmt.Errorf("tree state encryption_secret is all zeros")
	}
	tree := &Tree{
		cs:                 cs,
		encryptionSecret:   ciphersuite.NewSecretForCS(cs, state.EncryptionSecret),
		leafCount:          state.LeafCount,
		generation:         state.Generation,
		leafCache:          make(map[uint32]*LeafSecret),
		maxForwardDistance: DefaultMaxForwardDistance,
	}
	for leafIndex, leafState := range state.LeafStates {
		if leafIndex >= state.LeafCount {
			return nil, fmt.Errorf("leaf state index %d out of range [0, %d)", leafIndex, state.LeafCount)
		}
		leafSecret, handshakeSecret, applicationSecret, err := restoreLeafSecrets(leafIndex, leafState, cs)
		if err != nil {
			return nil, err
		}
		leaf := &LeafSecret{
			cs:                         cs,
			leafIndex:                  leafIndex,
			generation:                 leafState.Generation,
			leafSecret:                 leafSecret,
			handshakeRatchetSecret:     handshakeSecret,
			applicationRatchetSecret:   applicationSecret,
			sequenceNumber:             leafState.SequenceNumber,
			maxForwardDistance:         tree.maxForwardDistance,
			secretCache:                make(map[uint32]*cachedGenSecret),
			usedApplicationGenerations: restoreGenerationMarks(leafState.UsedApplicationGenerations, leafState.Generation),
			usedHandshakeGenerations:   restoreGenerationMarks(leafState.UsedHandshakeGenerations, leafState.Generation),
		}
		tree.leafCache[leafIndex] = leaf
	}
	return tree, nil
}

// restoreLeafSecrets validates the three secrets of a persisted leaf. Three empty fields represent
// a deleted leaf. An active leaf must have a complete, nonzero set of secrets.
func restoreLeafSecrets(leafIndex uint32, ls LeafState, cs ciphersuite.CipherSuite) (leaf, handshake, application *ciphersuite.Secret, err error) {
	if len(ls.LeafSecret) == 0 && len(ls.HandshakeSecret) == 0 && len(ls.ApplicationSecret) == 0 {
		return nil, nil, nil, nil
	}

	for _, f := range []struct {
		name string
		val  []byte
	}{
		{"leaf_secret", ls.LeafSecret},
		{"handshake_secret", ls.HandshakeSecret},
		{"application_secret", ls.ApplicationSecret},
	} {
		if err := checkRestoredSecret(fmt.Sprintf("leaf %d %s", leafIndex, f.name), f.val, cs); err != nil {
			return nil, nil, nil, err
		}
		if allZero(f.val) {
			return nil, nil, nil, fmt.Errorf("tree state leaf %d %s is all zeros", leafIndex, f.name)
		}
	}

	return ciphersuite.NewSecretForCS(cs, ls.LeafSecret), ciphersuite.NewSecretForCS(cs, ls.HandshakeSecret),
		ciphersuite.NewSecretForCS(cs, ls.ApplicationSecret), nil
}

// checkRestoredSecret rejects a persisted secret that is not as long as the suite's hash (Nh), which is the
// length of every secret of the secret tree.
func checkRestoredSecret(name string, b []byte, cs ciphersuite.CipherSuite) error {
	if len(b) != cs.HashLength() {
		return fmt.Errorf("tree state %s is %d bytes, want %d", name, len(b), cs.HashLength())
	}
	return nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// sortedGenerations returns the generations marked in marks in ascending order, or nil when there are none.
func sortedGenerations(marks map[uint32]struct{}) []uint32 {
	if len(marks) == 0 {
		return nil
	}
	gens := make([]uint32, 0, len(marks))
	for gen := range marks {
		gens = append(gens, gen)
	}
	slices.Sort(gens)
	return gens
}

// restoreGenerationMarks rebuilds a set of used-generation marks from its persisted list. A mark behind
// the ratchet position is dropped, as cacheSkippedGeneration drops it once the ratchet moves past it.
func restoreGenerationMarks(gens []uint32, position uint64) map[uint32]struct{} {
	if len(gens) == 0 {
		return nil
	}

	marks := make(map[uint32]struct{}, len(gens))
	for _, gen := range gens {
		if uint64(gen) >= position {
			marks[gen] = struct{}{}
		}
	}

	return marks
}

func cloneSecretBytes(secret *ciphersuite.Secret) []byte {
	if secret == nil {
		return nil
	}
	return append([]byte(nil), secret.AsSlice()...)
}
