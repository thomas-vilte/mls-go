package group

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/thomas-vilte/mls-go/ciphersuite"
	"github.com/thomas-vilte/mls-go/credentials"
	"github.com/thomas-vilte/mls-go/keypackages"
	"github.com/thomas-vilte/mls-go/schedule"
	"github.com/thomas-vilte/mls-go/secrettree"
	"github.com/thomas-vilte/mls-go/treesync"
)

// stateVersion is the StateData format that MarshalState writes. Version 1 guarantees a confirmation tag
// and an RFC 9420 §8.2 interim transcript hash for every epoch, epoch 0 included. Version 2
// stores cached PSKs with hex-encoded keys and records the initial PSK usage of a reinit or branch group.
// Version 3 stores the resumption secrets that the group derived apart from the PSKs the application loaded.
const stateVersion = 3

// StateData represents the serialized state of an MLS group.
//
// SECURITY WARNING: This structure contains sensitive cryptographic material
// (epoch secrets, membership data, ratchet tree). It MUST be encrypted at rest
// by the application using it. Never persist this data in plaintext.
//
// Wire format: JSON with base64-encoded byte fields for compatibility and ease
// of debugging. For production use, consider a more compact binary format.
//
// Fields:
//   - ID: Unique group identifier (RFC 9420 §5.2)
//   - Epoch: Current epoch number
//   - CipherSuite: Cipher suite in use
//   - OwnLeafIndex: This member's leaf index in the tree
//   - RatchetTree: Serialized tree (RFC 9420 §12.4.3.3 extension format)
//   - GroupContext: Serialized GroupContext (RFC 9420 §5.2)
//   - InterimTranscriptHash: Hash of handshake messages (RFC 9420 §8.2)
//   - ConfirmationTag: Tag confirming epoch agreement (RFC 9420 §8.2)
//   - EpochSecrets: Serialized epoch secrets (sender_data, encryption, exporter, etc.)
//   - Members: Map of member state data
//   - CachedPsksHex: Cached pre-shared keys with hex-encoded IDs
//   - MyLeafEncryptionKey: This member's current leaf encryption key
//   - PathNodePrivKeys: Private HPKE keys for copath ancestor nodes derived from
//     past UpdatePaths (RFC 9420 §12.4.2/§12.4.3.1), needed to decrypt path
//     secrets in future commits where one of these nodes appears in the
//     resolution. Without this, callers using CacheNone (which round-trips
//     every group through Marshal/UnmarshalGroupState) lose this material and
//     ProcessCommit can fail with ErrOwnLeafNotFound.
//   - PendingUpdatePrivKey: Private HPKE key for a self-generated Update
//     proposal (SelfUpdate) not yet committed; needed to decrypt the UpdatePath
//     of the commit that merges this proposal.
type StateData struct {
	// StateVersion is the format version (stateVersion when written by MarshalState). A state without it was
	// saved by an earlier version, and UnmarshalGroupState migrates it.
	StateVersion          int                         `json:"state_version,omitempty"`
	GroupID               []byte                      `json:"group_id"`
	Epoch                 uint64                      `json:"epoch"`
	CipherSuite           uint16                      `json:"cipher_suite"`
	OwnLeafIndex          uint32                      `json:"own_leaf_index"`
	RatchetTree           []byte                      `json:"ratchet_tree"`
	GroupContext          []byte                      `json:"group_context"`
	InterimTranscriptHash []byte                      `json:"interim_transcript_hash"`
	ConfirmationTag       []byte                      `json:"confirmation_tag"`
	EpochSecrets          *schedule.EpochSecretsData  `json:"epoch_secrets"`
	SecretTree            *secrettree.TreeState       `json:"secret_tree,omitempty"`
	Members               map[uint32]*MemberStateData `json:"members"`
	StoredProposals       []*StoredProposalStateData  `json:"stored_proposals,omitempty"`
	CachedPsks            map[string][]byte           `json:"cached_psks"`
	// CachedPsksHex holds the cached PSKs with hex-encoded keys. Resumption keys are binary (group_id ||
	// epoch), and encoding/json replaces invalid UTF-8 in map keys, so binary keys are encoded before writing state.
	CachedPsksHex map[string][]byte `json:"cached_psks_hex,omitempty"`
	// InitialPSKUsage is the reinit or branch usage that the first Commit of a group at epoch 0 carries.
	InitialPSKUsage uint8 `json:"initial_psk_usage,omitempty"`
	// ResumptionPsksHex holds the resumption secrets that the group derived (its recent epochs and the source
	// epoch of a reinit or branch), with hex-encoded ResumptionPskCacheKey keys. Before stateVersion 3 they
	// were part of CachedPsksHex.
	ResumptionPsksHex    map[string][]byte             `json:"resumption_psks_hex,omitempty"`
	MyLeafEncryptionKey  []byte                        `json:"my_leaf_encryption_key"`
	PathNodePrivKeys     map[treesync.NodeIndex][]byte `json:"path_node_priv_keys,omitempty"`
	PendingUpdatePrivKey []byte                        `json:"pending_update_priv_key,omitempty"`
}

// MemberStateData represents a group member in serialized state.
//
// Only the KeyPackage bytes are stored (not decoded) to minimize memory
// footprint. The KeyPackage can be decoded on-demand when needed.
type MemberStateData struct {
	LeafIndex  uint32 `json:"leaf_index"`
	KeyPackage []byte `json:"key_package"`
	Credential []byte `json:"credential,omitempty"`
	SigningKey []byte `json:"signing_key,omitempty"`
	Active     bool   `json:"active"`
}

// StoredProposalStateData represents a pending proposal persisted across reloads.
type StoredProposalStateData struct {
	Proposal []byte `json:"proposal"`
	Sender   uint32 `json:"sender"`
	Ref      []byte `json:"ref,omitempty"`
	LocalRef []byte `json:"local_ref,omitempty"`
}

// MarshalState serializes the complete group state to JSON.
//
// SECURITY WARNING: The output contains sensitive cryptographic material
// (epoch secrets, ratchet tree, membership data). The caller MUST encrypt
// this data before persisting it to disk or transmitting it.
//
// Returns:
//   - JSON-encoded byte slice containing the full group state
//   - Error if the group is not in operational state or serialization fails
//
// Usage:
//
//	data, err := group.MarshalState()
//	if err != nil {
//	    return err
//	}
//	// Encrypt data before storing
//	encrypted := EncryptAtRest(data)
func (g *Group) MarshalState() ([]byte, error) {
	if g.state != StateOperational {
		return nil, fmt.Errorf("can only serialize group in operational state")
	}

	g.pskMu.RLock()
	cachedPsksHex := hexKeyedPsks(g.cachedPsks)
	resumptionPskHex := hexKeyedPsks(g.resumptionPsks)
	g.pskMu.RUnlock()

	state := &StateData{
		StateVersion:          stateVersion,
		GroupID:               g.groupID.AsSlice(),
		Epoch:                 g.epoch.AsUint64(),
		CipherSuite:           uint16(g.cipherSuite),
		OwnLeafIndex:          uint32(g.ownLeafIndex),
		GroupContext:          g.groupContext.Marshal(),
		InterimTranscriptHash: g.interimTranscriptHash,
		ConfirmationTag:       g.confirmationTag,
		EpochSecrets:          g.epochSecrets.MarshalData(),
		SecretTree:            g.secretTree.MarshalFull(),
		Members:               make(map[uint32]*MemberStateData),
		CachedPsksHex:         cachedPsksHex,
		ResumptionPsksHex:     resumptionPskHex,
		MyLeafEncryptionKey:   g.myLeafEncryptionKey,
		PathNodePrivKeys:      g.pathNodePrivKeys,
		PendingUpdatePrivKey:  g.pendingUpdatePrivKey,
	}

	if g.epoch.AsUint64() == 0 {
		state.InitialPSKUsage = uint8(g.initialPSKUsage)
	}

	// Serialize tree
	state.RatchetTree = g.ratchetTree.MarshalTree()

	// Serialize members
	for idx, member := range g.members {
		if member == nil {
			continue
		}
		mState := &MemberStateData{
			LeafIndex: uint32(member.LeafIndex),
			Active:    member.Active,
		}
		if member.KeyPackage != nil {
			mState.KeyPackage = member.KeyPackage.Marshal()
		}
		if member.Credential != nil {
			mState.Credential = member.Credential.Marshal()
		}
		leaf := g.ratchetTree.GetLeaf(treesync.LeafIndex(idx))
		if leaf != nil && leaf.LeafData != nil {
			mState.SigningKey = append([]byte(nil), leaf.LeafData.SigKeyBytes()...)
		}
		state.Members[uint32(idx)] = mState
	}

	for _, stored := range g.proposals.Proposals {
		if stored.Proposal == nil {
			continue
		}
		state.StoredProposals = append(state.StoredProposals, &StoredProposalStateData{
			Proposal: ProposalMarshal(stored.Proposal),
			Sender:   uint32(stored.Sender),
			Ref:      append([]byte(nil), stored.Ref...),
			LocalRef: append([]byte(nil), stored.LocalRef...),
		})
	}

	return json.Marshal(state)
}

// UnmarshalGroupState deserializes a previously saved group state from JSON.
//
// SECURITY WARNING: The input data contains sensitive cryptographic material.
// Ensure the data is decrypted from a trusted source before calling this function.
//
// Parameters:
//   - data: JSON-encoded byte slice from MarshalState()
//
// Returns:
//   - Restored Group instance ready for use
//   - Error if deserialization fails or tree restoration fails
//
// Usage:
//
//	// Decrypt data from storage first
//	decrypted := DecryptFromStorage(encryptedData)
//	group, err := UnmarshalGroupState(decrypted)
//	if err != nil {
//	    return err
//	}
func UnmarshalGroupState(data []byte) (*Group, error) {
	var state StateData
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("unmarshaling group state: %w", err)
	}

	cs := ciphersuite.CipherSuite(state.CipherSuite)
	if !cs.IsSupported() {
		return nil, fmt.Errorf("unmarshaling group state: %w: %d", ciphersuite.ErrUnsupportedSuite, cs)
	}

	// Restore RatchetTree
	tree, err := treesync.UnmarshalTree(state.RatchetTree, cs)
	if err != nil {
		// Try UnmarshalTreeFromExtension for backwards compatibility
		tree, err = treesync.UnmarshalTreeFromExtension(state.RatchetTree, cs)
		if err != nil {
			return nil, fmt.Errorf("unmarshaling ratchet tree: %w", err)
		}
	}

	// Restore GroupContext
	gc, err := UnmarshalGroupContext(state.GroupContext)
	if err != nil {
		return nil, fmt.Errorf("unmarshaling group context: %w", err)
	}

	// Restore EpochSecrets with the suite's own hash (SHA-512 for CS5). NewSecret defaults to
	// SHA-256, so a restored group would derive different exporter, sender data and ratchet values.
	var epochSecrets *schedule.EpochSecrets
	if state.EpochSecrets != nil {
		nh := cs.HashLength()
		zero := make([]byte, nh)
		for _, secret := range [...]struct {
			name  string
			value []byte
		}{
			{"sender_data_secret", state.EpochSecrets.SenderDataSecret},
			{"encryption_secret", state.EpochSecrets.EncryptionSecret},
			{"exporter_secret", state.EpochSecrets.ExporterSecret},
			{"authentication_secret", state.EpochSecrets.AuthenticationSecret},
			{"confirmation_key", state.EpochSecrets.ConfirmationKey},
			{"membership_key", state.EpochSecrets.MembershipKey},
			{"external_secret", state.EpochSecrets.ExternalSecret},
			{"resumption_secret", state.EpochSecrets.ResumptionSecret},
			{"init_secret", state.EpochSecrets.InitSecret},
		} {
			if len(secret.value) != nh {
				return nil, fmt.Errorf("epoch secret %s is %d bytes, want %d: %w", secret.name, len(secret.value), nh, ErrInvalidGroupState)
			}
			if bytes.Equal(secret.value, zero) {
				return nil, fmt.Errorf("epoch secret %s is all zeros: %w", secret.name, ErrInvalidGroupState)
			}
		}

		epochSecrets = &schedule.EpochSecrets{
			SenderDataSecret:     ciphersuite.NewSecretForCS(cs, state.EpochSecrets.SenderDataSecret),
			EncryptionSecret:     ciphersuite.NewSecretForCS(cs, state.EpochSecrets.EncryptionSecret),
			ExporterSecret:       ciphersuite.NewSecretForCS(cs, state.EpochSecrets.ExporterSecret),
			AuthenticationSecret: ciphersuite.NewSecretForCS(cs, state.EpochSecrets.AuthenticationSecret),
			ConfirmationKey:      ciphersuite.NewSecretForCS(cs, state.EpochSecrets.ConfirmationKey),
			MembershipKey:        ciphersuite.NewSecretForCS(cs, state.EpochSecrets.MembershipKey),
			ExternalSecret:       ciphersuite.NewSecretForCS(cs, state.EpochSecrets.ExternalSecret),
			ResumptionSecret:     ciphersuite.NewSecretForCS(cs, state.EpochSecrets.ResumptionSecret),
			InitSecret:           ciphersuite.NewSecretForCS(cs, state.EpochSecrets.InitSecret),
		}
	}

	var st *secrettree.Tree
	switch {
	case state.SecretTree != nil:
		st, err = secrettree.UnmarshalFull(state.SecretTree, cs)
		if err != nil {
			return nil, fmt.Errorf("restoring secret tree: %w", err)
		}
		// A state saved before senders moved their ratchet after each send still holds the secrets of the last
		// generation this member sent; they are deleted here.
		if err := st.SettleSentGenerations(state.OwnLeafIndex); err != nil {
			return nil, fmt.Errorf("restoring secret tree: %w", err)
		}
	case epochSecrets != nil && epochSecrets.EncryptionSecret != nil:
		st, err = secrettree.NewTree(epochSecrets.EncryptionSecret, tree.NumLeaves, cs)
		if err != nil {
			return nil, fmt.Errorf("recreating secret tree: %w", err)
		}
	default:
		return nil, fmt.Errorf("missing secret tree and encryption secret")
	}

	if epochSecrets == nil {
		return nil, fmt.Errorf("missing epoch secrets")
	}

	cachedPsks, err := restoreCachedPsks(&state)
	if err != nil {
		return nil, err
	}

	resumptionPsks, err := hexKeyedToPsks(state.ResumptionPsksHex, "resumption PSK")
	if err != nil {
		return nil, err
	}
	if state.StateVersion < 3 {
		migrateResumptionPsks(cachedPsks, resumptionPsks, state.GroupID)
	}

	// Restore Group
	g := &Group{
		groupID:               NewGroupID(state.GroupID),
		epoch:                 NewGroupEpoch(state.Epoch),
		cipherSuite:           cs,
		ownLeafIndex:          LeafNodeIndex(state.OwnLeafIndex),
		ratchetTree:           tree,
		groupContext:          gc,
		interimTranscriptHash: state.InterimTranscriptHash,
		confirmationTag:       state.ConfirmationTag,
		epochSecrets:          epochSecrets,
		keySchedule:           schedule.NewKeySchedule(cs, epochSecrets.InitSecret),
		secretTree:            st,
		members:               make(map[LeafNodeIndex]*Member),
		cachedPsks:            cachedPsks,
		resumptionPsks:        resumptionPsks,
		myLeafEncryptionKey:   state.MyLeafEncryptionKey,
		pathNodePrivKeys:      state.PathNodePrivKeys,
		pendingUpdatePrivKey:  state.PendingUpdatePrivKey,
		proposals:             NewProposalStore(),
		proposalByRef:         make(map[string]*Proposal),
		state:                 StateOperational,
	}

	// Restaurant members
	for idx, mData := range state.Members {
		if mData == nil {
			return nil, fmt.Errorf("member %d is null: %w", idx, ErrInvalidGroupState)
		}
		var kp *keypackages.KeyPackage
		if len(mData.KeyPackage) > 0 {
			kp, err = keypackages.UnmarshalKeyPackage(mData.KeyPackage)
			if err != nil {
				return nil, fmt.Errorf("unmarshaling member %d key package: %w", idx, err)
			}
		}
		var cred *credentials.Credential
		if len(mData.Credential) > 0 {
			cred, err = credentials.UnmarshalCredential(mData.Credential)
			if err != nil {
				return nil, fmt.Errorf("unmarshaling member %d credential: %w", idx, err)
			}
		}
		g.members[LeafNodeIndex(idx)] = &Member{
			LeafIndex:  LeafNodeIndex(mData.LeafIndex),
			KeyPackage: kp,
			Credential: cred,
			Active:     mData.Active,
		}
	}

	for i, pData := range state.StoredProposals {
		if pData == nil {
			continue
		}
		proposal, err := UnmarshalProposal(pData.Proposal)
		if err != nil {
			return nil, fmt.Errorf("unmarshaling stored proposal %d: %w", i, err)
		}
		ref := append([]byte(nil), pData.Ref...)
		// A state saved before repeated copies were ignored can hold one ProposalRef twice. That is one
		// proposal, so only its first copy is restored.
		if g.proposals.hasRef(ref) {
			continue
		}
		// A state saved before LocalRef was recorded can hold the echo of an own proposal next to the
		// proposal itself: a copy with a ProposalRef, sent by this member's leaf. The echo is the local
		// proposal, so the local entry takes the ref and the copy is not restored.
		if len(ref) > 0 && LeafNodeIndex(pData.Sender) == g.ownLeafIndex {
			if local := g.proposals.localWithoutRef(g.ownLeafIndex, pData.Proposal); local != nil {
				local.LocalRef = ref
				g.proposalByRef[string(ref)] = local.Proposal
				continue
			}
		}
		g.proposals.Proposals = append(g.proposals.Proposals, StoredProposal{
			Proposal: proposal,
			Sender:   LeafNodeIndex(pData.Sender),
			Ref:      ref,
			LocalRef: append([]byte(nil), pData.LocalRef...),
		})
		// Rebuild the index for commits that reference received or locally signed proposals.
		if len(ref) > 0 {
			g.proposalByRef[string(ref)] = proposal
		}
		if len(pData.LocalRef) > 0 {
			g.proposalByRef[string(pData.LocalRef)] = proposal
		}
	}

	if state.Epoch == 0 {
		switch state.StateVersion {
		case 0, 1:
			if err := g.restoreLegacyBranchPSKUsage(); err != nil {
				return nil, err
			}
		case stateVersion:
			switch usage := schedule.ResumptionPSKUsage(state.InitialPSKUsage); usage {
			case schedule.ResumptionUsageReinit, schedule.ResumptionUsageBranch:
				g.initialPSKUsage = usage
			}
		}
	}

	switch {
	case state.StateVersion > stateVersion:
		return nil, fmt.Errorf("unmarshaling group state: unsupported state version %d: %w", state.StateVersion, ErrInvalidGroupState)
	case state.StateVersion == 0:
		g.migrateLegacyTranscript()
	}

	if err := g.ValidateRestoredState(); err != nil {
		return nil, err
	}

	// A state saved before the window was enforced can hold the secrets of every past epoch.
	for _, secret := range g.pruneResumptionPsks(state.GroupID, state.Epoch) {
		secureZeroBytes(secret)
	}

	return g, nil
}

// restoreLegacyBranchPSKUsage recovers the initial branch usage from the by-value
// proposal that Branch queued before the state format recorded the usage.
func (g *Group) restoreLegacyBranchPSKUsage() error {
	for _, stored := range g.proposals.Proposals {
		if stored.Sender != g.ownLeafIndex || len(stored.Ref) != 0 || stored.Proposal.Type != ProposalTypePreSharedKey {
			continue
		}
		pid := &stored.Proposal.PreSharedKey.PskID
		if schedule.PskType(pid.PskType) != schedule.PskTypeResumption ||
			schedule.ResumptionPSKUsage(pid.Usage) != schedule.ResumptionUsageBranch {
			continue
		}
		if g.initialPSKUsage != 0 || len(pid.Nonce) != g.cipherSuite.HashLength() ||
			len(pid.PskGroupID) == 0 || bytes.Equal(pid.PskGroupID, g.groupID.AsSlice()) {
			return fmt.Errorf("unmarshaling group state: invalid initial branch PSK proposal: %w", ErrInvalidGroupState)
		}
		key := ResumptionPskCacheKey(pid.PskGroupID, pid.PskEpoch)
		if psk, ok := g.resumptionPsk(key); !ok || len(psk) != g.cipherSuite.HashLength() {
			return fmt.Errorf("unmarshaling group state: legacy branch PSK is missing or invalid: %w", ErrInvalidGroupState)
		}
		g.initialPSKUsage = schedule.ResumptionUsageBranch
	}
	return nil
}

// hexKeyedPsks returns psks with hex-encoded keys, so binary keys survive JSON.
func hexKeyedPsks(psks map[string][]byte) map[string][]byte {
	if len(psks) == 0 {
		return nil
	}
	out := make(map[string][]byte, len(psks))
	for k, v := range psks {
		out[hex.EncodeToString([]byte(k))] = append([]byte(nil), v...)
	}
	return out
}

// restoreCachedPsks returns the cached PSKs of state: from CachedPsksHex when present, otherwise from the
// CachedPsks of states saved before stateVersion 2, whose binary keys may have been altered by JSON.
func restoreCachedPsks(state *StateData) (map[string][]byte, error) {
	if state.CachedPsksHex == nil {
		if state.CachedPsks == nil {
			return make(map[string][]byte), nil
		}
		return state.CachedPsks, nil
	}
	return hexKeyedToPsks(state.CachedPsksHex, "cached PSK")
}

// hexKeyedToPsks decodes the hex-encoded keys of psks. It never returns a nil map.
func hexKeyedToPsks(psks map[string][]byte, what string) (map[string][]byte, error) {
	out := make(map[string][]byte, len(psks))
	for k, v := range psks {
		key, err := hex.DecodeString(k)
		if err != nil {
			return nil, fmt.Errorf("unmarshaling group state: %s key %q is not hex: %w", what, k, ErrInvalidGroupState)
		}
		out[string(key)] = v
	}
	return out, nil
}

// migrateResumptionPsks moves the resumption secrets of groupID, which a state saved before stateVersion 3
// kept among the cached PSKs, from cached to resumption, so that the window of maxResumptionEpochs bounds them.
func migrateResumptionPsks(cached, resumption map[string][]byte, groupID []byte) {
	for k, v := range cached {
		if len(k) == len(groupID)+8 && k[:len(groupID)] == string(groupID) {
			resumption[k] = v
			delete(cached, k)
		}
	}
}

// migrateLegacyTranscript completes a state saved before stateVersion 1. Such a state can lack the
// confirmation tag (groups still at epoch 0, external joiners saved before ExternalCommit kept it) and, at
// epoch 0, hold an interim transcript hash computed from an empty tag. The tag follows from the epoch's own
// secrets. A group at epoch 0 has not used its interim hash yet, so that one is recomputed as RFC 9420 §11
// specifies. In later epochs the stored interim hash already came from the real tag and is kept.
func (g *Group) migrateLegacyTranscript() {
	if len(g.confirmationTag) > 0 || g.groupContext == nil || g.epochSecrets == nil || g.epochSecrets.ConfirmationKey == nil {
		return
	}
	cth := g.groupContext.ConfirmedTranscriptHash
	g.confirmationTag = schedule.ComputeConfirmationTag(g.cipherSuite, g.epochSecrets.ConfirmationKey.AsSlice(), cth)
	if g.epoch.AsUint64() == 0 {
		g.interimTranscriptHash = schedule.ComputeInterimTranscriptHash(g.cipherSuite, cth, g.confirmationTag)
	}
}

// ValidateRestoredState verifies that a deserialized group is internally consistent
// before it is returned to callers.
func (g *Group) ValidateRestoredState() error {
	if g == nil {
		return fmt.Errorf("validating restored state: %w", ErrInvalidGroupState)
	}
	if g.groupContext == nil {
		return fmt.Errorf("validating restored state: missing group context: %w", ErrInvalidGroupState)
	}
	if g.ratchetTree == nil {
		return fmt.Errorf("validating restored state: missing ratchet tree: %w", ErrInvalidGroupState)
	}
	if g.epochSecrets == nil {
		return fmt.Errorf("validating restored state: missing epoch secrets: %w", ErrInvalidGroupState)
	}
	if g.secretTree == nil {
		return fmt.Errorf("validating restored state: missing secret tree: %w", ErrInvalidGroupState)
	}
	// GroupID is public protocol metadata, not secret material.
	if g.groupContext.GroupID == nil || !bytes.Equal(g.groupID.AsSlice(), g.groupContext.GroupID.AsSlice()) {
		return fmt.Errorf("validating restored state: group ID mismatch: %w", ErrInvalidGroupState)
	}
	if g.groupContext.CipherSuite != g.cipherSuite {
		return fmt.Errorf("validating restored state: cipher suite mismatch: %w", ErrInvalidGroupState)
	}
	if g.groupContext.Epoch != g.epoch {
		return fmt.Errorf("validating restored state: epoch mismatch: %w", ErrInvalidGroupState)
	}
	if uint32(g.ownLeafIndex) >= g.ratchetTree.NumLeaves {
		return fmt.Errorf("validating restored state: own leaf index %d out of bounds for tree with %d leaves: %w", g.ownLeafIndex, g.ratchetTree.NumLeaves, ErrInvalidGroupState)
	}

	ownLeaf := g.ratchetTree.GetLeaf(treesync.LeafIndex(g.ownLeafIndex))
	if ownLeaf == nil || ownLeaf.State != treesync.NodeStatePresent || ownLeaf.LeafData == nil {
		return fmt.Errorf("validating restored state: own leaf %d is not active: %w", g.ownLeafIndex, ErrInvalidGroupState)
	}

	// The secret tree has one leaf per leaf of the ratchet tree (RFC 9420 §9). A different count derives
	// other keys than the rest of the group.
	if g.secretTree.LeafCount() != g.ratchetTree.NumLeaves {
		return fmt.Errorf("validating restored state: secret tree has %d leaves, ratchet tree %d: %w", g.secretTree.LeafCount(), g.ratchetTree.NumLeaves, ErrInvalidGroupState)
	}
	// Every member sits at its own index, and an active member's leaf is in the tree. A removed member may
	// stay in the map, marked inactive, after the tree was truncated.
	for idx, m := range g.members {
		if m == nil || m.LeafIndex != idx {
			return fmt.Errorf("validating restored state: member entry %d does not match its leaf index: %w", idx, ErrInvalidGroupState)
		}
		if !m.Active {
			continue
		}
		if uint32(idx) >= g.ratchetTree.NumLeaves {
			return fmt.Errorf("validating restored state: member %d out of bounds for tree with %d leaves: %w", idx, g.ratchetTree.NumLeaves, ErrInvalidGroupState)
		}
		if leaf := g.ratchetTree.GetLeaf(treesync.LeafIndex(idx)); leaf == nil || leaf.State != treesync.NodeStatePresent {
			return fmt.Errorf("validating restored state: member %d has no leaf in the tree: %w", idx, ErrInvalidGroupState)
		}
	}
	// The own leaf's HPKE private key belongs to the encryption_key of the own leaf; with another key the
	// member cannot decrypt the path secrets sent to it (RFC 9420 §12.4.2).
	if len(g.myLeafEncryptionKey) > 0 {
		curve := g.cipherSuite.Curve()
		if curve == nil {
			return fmt.Errorf("validating restored state: unsupported cipher suite: %w", ErrInvalidGroupState)
		}
		priv, err := curve.NewPrivateKey(g.myLeafEncryptionKey)
		if err != nil || !bytes.Equal(priv.PublicKey().Bytes(), ownLeaf.LeafData.EncryptionKey) {
			return fmt.Errorf("validating restored state: own leaf encryption key does not match the own leaf: %w", ErrInvalidGroupState)
		}
	}

	computedTreeHash := g.ratchetTree.TreeHash()
	// TreeHash is a public integrity value from GroupContext, not secret material.
	if !bytes.Equal(computedTreeHash, g.groupContext.TreeHash) {
		return fmt.Errorf("validating restored state: computed tree hash %x does not match stored tree hash %x: %w", computedTreeHash, g.groupContext.TreeHash, ErrTreeHashMismatch)
	}

	// Every epoch has a confirmation tag (RFC 9420 §8.2, §11), and it is the integrity check of the epoch
	// secrets, so a state without it is incomplete. UnmarshalGroupState completes states saved
	// before stateVersion 1 before this check runs.
	if len(g.confirmationTag) == 0 {
		return fmt.Errorf("validating restored state: missing confirmation tag: %w", ErrInvalidGroupState)
	}
	expectedTag := schedule.ComputeConfirmationTag(
		g.cipherSuite,
		g.epochSecrets.ConfirmationKey.AsSlice(),
		g.groupContext.ConfirmedTranscriptHash,
	)
	if !ciphersuite.EqualCT(expectedTag, g.confirmationTag) {
		return fmt.Errorf("validating restored state: stored confirmation tag %x does not match computed confirmation tag %x: %w", g.confirmationTag, expectedTag, ErrConfirmationTagMismatch)
	}
	// interim_transcript_hash = Hash(confirmed_transcript_hash || VL(confirmation_tag)) (RFC 9420 §8.2).
	expectedInterim := schedule.ComputeInterimTranscriptHash(g.cipherSuite, g.groupContext.ConfirmedTranscriptHash, g.confirmationTag)
	if !bytes.Equal(expectedInterim, g.interimTranscriptHash) {
		return fmt.Errorf("validating restored state: interim transcript hash does not follow from the confirmed transcript hash and confirmation tag: %w", ErrInvalidGroupState)
	}

	return nil
}
