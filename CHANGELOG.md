# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### New API

- `ReceivedMessage.Epoch` is the epoch in which the message was sent, and `Group.CredentialAtEpoch` returns the credential that a member had in the current epoch or in one that the group keeps for late messages.

### Fixes

- `Client.ReceiveMessage` names the right sender for a late message. With `CacheAlways`, if the sender had been removed and another member had taken its leaf, `SenderIdentity` was the identity of the new member. It is now the one the sender had in the epoch of the message. The `EventMessageReceived` event carries that epoch too, where it had the current one.
- `Group.ReceiveApplicationMessage`, and the Client with `CacheAlways`, accept a message of one of the last five epochs also when the commit that ended that epoch removed its sender, changed the sender's signature key or changed the group extensions. The group kept the tree and the GroupContext with that commit already applied.
- A member keeps the extensions of its LeafNode. `NewGroup` dropped the ones in the creator's key package but kept the signature that covers them, so nobody could join until the creator sent a commit with a path. `Group.SelfUpdate` and the commits with a path replaced the member's leaf with one without extensions. Key packages made with `keypackages.Generate` have no LeafNode extensions, so this only affects applications that add them.
- `Group.UpdateMember` works, also to change the signature key. It returned an incomplete proposal that the other members refused, and it did not keep the new private key, so its sender could not process a commit that applied it. It now needs the encryption private key of the new `LeafNode` in the private keys, makes the checks that are made on a received Update, and does not modify the one of the caller.
- `Group.SelfUpdate` and `Group.UpdateMember` return `ErrPendingProposals` while the member has a pending Update. A second `SelfUpdate` in the same epoch replaced the private key of the first one, which another member could still commit. `SelfUpdate` also refuses a key that is not the signature key of the member's leaf.
- `Group.RevokeProposal` and `Client.RevokeProposals` find a proposal of the member itself by its `ProposalRef`. An empty reference no longer removes a proposal without one. The private key of an Update that is revoked, or left out of a commit, is erased.

## [v1.11.0] - 2026-12-27

[v1.11.0]: https://github.com/thomas-vilte/mls-go/compare/v1.10.0...v1.11.0

This release adds a function to split a list of proposal messages and two functions to remove a member by its leaf. `RemoveMember` and `ProposeRemoveMember` now return an error when more than one member has the identity, where they used to remove any of them. If your users can join a group with several devices under one identity, handle `ErrAmbiguousIdentity` and choose the member with the new functions. A `CredentialHandler` now gets the content of the custom credential it has to check. There are no breaking API changes. Numbers in parentheses are pull requests.

### New API

- `Client.RemoveMemberByLeaf` and `Client.ProposeRemoveMemberByLeaf` are `RemoveMember` and `ProposeRemoveMember` for the member at a leaf, the `LeafIndex` that `ListMembers` returns. `ErrAmbiguousIdentity` is the error of `RemoveMember` and `ProposeRemoveMember` when an identity is not enough to choose (#238).
- `framing.SplitProposalMessages` splits a list of proposals sent one after another as MLSMessages with no length of their own, as in opcode 27 of Discord's DAVE protocol. It returns the bytes of each message, to pass to `UnmarshalMLSMessage`, which still takes exactly one (#239).

### Fixes

- `Client.RemoveMember` and `Client.ProposeRemoveMember` return `ErrAmbiguousIdentity` when more than one member has the identity, for example the devices of one user. They used to remove any of them, not always the same one. Use the new functions to choose. An empty identity returns `ErrMemberNotFound` (#238).
- A `CredentialHandler` now gets the body of the custom credential. It got nil for every credential received from another member or in an `external_senders` extension, so it could not refuse any of them by its content. The body is `Credential.OpaqueData`; a credential built by hand with `Identity` instead was already sent with an empty body. For a member with a custom type the Client uses the identity the handler returns, but adding such a member is still not supported: the library refuses its key package (#238).

## [v1.10.0] - 2026-12-24

[v1.10.0]: https://github.com/thomas-vilte/mls-go/compare/v1.9.0...v1.10.0

This release continues the credential validation work of v1.9.0 (RFC 9420 §5.3.1). When a member changes its credential, in an Update or in the UpdatePath of a commit, the new one now goes through the credential validator and has to belong to the same participant; before, a member could replace its credential with any other. If your members change identity on purpose, implement `CredentialUpdateValidator` to allow it. The rest fixes how some commits are processed: a member could lose its group because of an error from its own validator, and the creator of a group made with `NewGroupFromReInit` could not process the next commit of another member. There are no breaking API changes. Numbers in parentheses are pull requests.

### New API

- `group.CredentialUpdateValidator` can be implemented by a `CredentialValidator` to decide whether a member's new credential, in an Update proposal or the UpdatePath of a commit, is a valid successor of its current one (RFC 9420 §5.3.1). `group.ErrCredentialNotSuccessor` is the error of the default rule used when the validator does not implement it (#231).

### Fixes

- A member's new credential in an Update proposal or in the UpdatePath of a member's commit now goes through the credential validator, as RFC 9420 §5.3.1 requires; it was never checked, so a member could replace its credential with any other. The new credential is validated with `ValidateCredential` and then checked as a successor of the current one: with `ValidateCredentialUpdate` if the validator implements `CredentialUpdateValidator`, or else by requiring a credential for the same participant (the same basic identity, or the same issuer and subject for X.509, so a renewed certificate is accepted). Two X.509 certificates with an empty subject, which identify their holder only in subjectAltName, no longer count as the same participant just because they share an issuer; this also applies to the external commit that resyncs a member. An Update is checked when it is received and when a commit applies it. Groups without a validator check nothing, as before; the Client always has one, and forwards the successor check to the validator of `WithCredentialValidator` when it implements it. The LeafNode of an Update proposal, or of the UpdatePath of a member's commit, with the wrong `leaf_node_source` is refused with `ErrInvalidProposal` before its credential is checked (#231).
- The member list follows the credential of a leaf that an Update or an UpdatePath replaced. It kept the old credential, so `ListMembers`, the sender of a received message and the identity lookups of the Client showed the member's previous identity. A state saved by an earlier version whose member list already differs from the tree keeps that entry as it is, because the credential in the tree was never checked by a validator (#231).
- `Client.Close` no longer panics when the stores given to `WithStorage` are values of a type that cannot be compared, such as a struct with a slice. Two such values count as different stores, so each one that implements `io.Closer` is closed; to share one store, pass the same pointer as both (#232).
- `ciphersuite.NewEd25519PrivateKey` refuses an `ed25519.PrivateKey` that is not 64 bytes long. It used to accept it, and signing with it or asking for its public key panicked later (#232).
- `Group.MergeCommit` and `Group.ProcessCommit` process a commit staged by another member's `Group` as a received one, with every check of `ProcessReceivedCommit`. They used to apply it without the credential validator and the other receiver checks, and with the committer's own keys. This only affects applications that pass a `StagedCommit` between groups in the same process: an invalid one is now refused, and the errors are those of `ProcessReceivedCommit`, such as `ErrRemovedFromGroup` when the commit removes the receiver or `ErrUnknownProposalRef` when it refers to a proposal the receiver does not have. A group loaded from a saved state refuses a commit with a path that its own member staged before, because it does not have the new private keys (#234).
- The group returned by `NewGroupFromReInit` keeps the private key of its creator's leaf. Without it the creator could not process the first commit with a path from another member. A leaf encryption key that does not match the key package is refused (#234).
- `Group.ProcessReceivedCommit` returns `*group.ErrInvalidSignature` for a commit with a wrong signature, as `MergeCommit` does (#234).
- `Client.ProcessCommit` verifies the signature of a public commit before it calls the `ProposalPolicy`, as `ProcessPublicMessage` already did. The policy used to run on the proposals of a commit whose signature was wrong; the commit was still refused afterwards. With a policy set, a public commit for another group or epoch is also refused before the policy sees it (#233).
- A member no longer loses its group when a callback of the application, such as a `CredentialValidator` or an extension handler, returns an error that wraps `ErrRemovedFromGroup`. The Client took it for a real removal and deleted the group state and keys. The methods of `Group` that process a received message now return `ErrRemovedFromGroup` only when a commit removes the member. The callback's error is still returned, and matches everything it wraps except `ErrRemovedFromGroup` (#235).

### Other changes

- Internal cleanup with no change in behavior or in the encoding: message bodies are read with the `framing` accessors instead of type assertions, the capability vectors are written and read with shared generic helpers, and the functional options of every package are applied by one helper. The interop server keeps its state in typed maps instead of `sync.Map` (#232).
- The interop workflow no longer runs on pull requests that only change docs (#236).

## [v1.9.0] - 2026-12-20

[v1.9.0]: https://github.com/thomas-vilte/mls-go/compare/v1.8.0...v1.9.0

Most of this release is about credential validation (RFC 9420 §5.3.1). External senders are now checked when an `external_senders` extension enters a group, and the Client's credential validator also sees the proposals sent by reference, which it used to miss. Both fixes make a member refuse input it used to accept, so a group, proposal, commit or GroupInfo that broke these rules now fails; groups saved by an earlier version are not checked again when they are loaded. There are no breaking API changes. Numbers in parentheses are pull requests.

### New API

- `CipherSuite.KEM` returns the suite's KEM as a `crypto/hpke` `hpke.KEM`, or an error wrapping `ErrUnsupportedSuite`. HPKE encryption and decryption now go through that interface, which crypto/hpke also uses for post-quantum KEMs, instead of an `ecdh.Curve` (#134). The wire format and the errors of `EncryptWithLabel` and `DecryptWithLabel` stay the same (#214).
- `group.WithJoinCredentialValidator` gives a joiner, by Welcome or by external commit, the credential validator that `WithCredentialValidator` gives a new group. Before the join succeeds it checks the credentials of every member and every external sender in the GroupInfo (RFC 9420 §5.3.1), and the joined group keeps using it (#226).
- `group.ValidateGroupContextExtensions` checks a list of GroupContext extensions as a group of a given cipher suite does when it admits them. `group.FindExternalSenders` returns the senders of an `external_senders` extension. `SignatureScheme.ValidatePublicKey` checks that a key is a signature key of the scheme, and `Credential.ValidateKeyBinding` checks that an X.509 certificate is for a given key without looking at its validity period (#226).
- `Group.SetCredentialValidator` sets the credential validator of a group, which is not part of the saved state, for example on a group returned by `UnmarshalGroupState`. `Group.ProcessReceivedCommitWithContext`, `Group.ProcessPublicMessageWithContext` and `Group.ProcessPrivateMessageWithContext` pass a context to the validator, as `CommitWithContext` already did (#228).

### Fixes

- External senders are checked wherever an `external_senders` extension enters a group: at creation, in a GroupContextExtensions proposal, in a Welcome, in an external commit and in a ReInit, where the new group's cipher suite applies. Their `signature_key` must be a key of the group's signature scheme, and an X.509 credential must be for that key. Any non-empty key used to be accepted; a key of another scheme only showed up as a problem when the sender's first proposal failed to verify. A list of GroupContext extensions with two extensions of the same type is refused too (RFC 9420 §13.4). A group, proposal or GroupInfo that breaks these rules is now refused. Groups saved by an earlier version are not checked again when they are loaded (#226).
- The credentials of external senders go through the credential validator, as RFC 9420 §5.3.1 requires. The group's `WithCredentialValidator` checks them at creation, in a GroupContextExtensions proposal that is received, committed or applied, and in the group created from a ReInit. The Client's `WithCredentialValidator` checks them in `CreateGroupWithExtensions`, `ProposeGroupContextExtensions`, the inline proposals of a received commit and when joining. When `Client.JoinGroup` refuses a Welcome because an extension of its GroupInfo is invalid, it now returns that error instead of `ErrNoPendingKeyPackage` (#226).
- The Client's `WithCredentialValidator` and credential handlers now check the proposals a member receives on their own, not only the ones a commit carries by value. An Add, or an `external_senders` extension in a GroupContextExtensions proposal, sent by reference used to be committed and applied without the validator seeing it, so a credential refused by value was accepted by reference. The Client now gives its groups its validator every time it creates, joins, branches or loads one, and the group checks an Add proposal when it is received, before it is stored, as it already did for GroupContextExtensions. The credentials of a received commit are checked once the commit is authenticated, and with the caller's context. With `CacheAlways`, an `InviteMember` or `RemoveMember` whose commit fails no longer leaves its proposal in the cached group, where a later commit would have applied it (#228).

### Other changes

- The interop server no longer runs out of memory in the weekly stress run. It kept every PSK it saw in one cache and gave all of it to every joiner, and the join keeps the PSKs it gets, so each joined group carried a copy of all of them. The test runner also left the states replaced by a branch or an external join alive until the end of the run. Now a joiner gets only the PSKs stored for it, the runner frees the replaced states, and a failed Free no longer hides the error of the step that failed (#225).

## [v1.8.0] - 2026-12-11

[v1.8.0]: https://github.com/thomas-vilte/mls-go/compare/v1.7.1...v1.8.0

A Client with extension handlers can now join by external commit, not only by Welcome. The rest is interop and CI work: the intermittent mlspp failure is fixed and the interop tests also run cipher suite 5. Numbers in parentheses are pull requests.

### New API

- `group.ExternalCommitWithOptions` takes join options. With `WithJoinExtensionHandlers`, an external joiner accepts a GroupContext extension of a type it has a handler for, as a joiner by Welcome already did (RFC 9420 §13.4): the handlers validate the GroupContext before the Commit is built, the LeafNode lists the type in its capabilities, and the new group keeps the handlers. The options that only apply to a Welcome return an error. `Client.ExternalJoin` passes the handlers of `WithExtensionHandler`, so a Client can now join by external commit a group with an application extension it handles (#212).

### Other changes

- The mlspp interop image gives every entry of the interop client's caches its own ID. The client took the ID from the first 4 bytes of a hash and kept the old entry when two shared one. Its caches grow for the whole cross run, so now and then one scenario went on with another group's state and failed; in a test of 8 runs, 2 failed. With the fix, 24 runs out of 24 passed. This was the intermittent mlspp failure the interop workflow had shown since October (#213).
- mlspp is built at a pinned revision, and an image change is built and tested on main as well as on pull requests (#210).
- The interop tests also run cipher suite 5 (P-521) against mls-go and mlspp, on main, nightly and on manual runs. Pull requests run suites 1 to 3 because suite 5 adds about 25 minutes (#211).
- No more emoji in the docs, code comments and CI output (#209).

## [v1.7.1] - 2026-12-11

[v1.7.1]: https://github.com/thomas-vilte/mls-go/compare/v1.7.0...v1.7.1

An interoperability fix found by running the interop tests against the current OpenMLS. No API changes.

### Fixes

- A GroupInfo, the one from `GetGroupInfo` and the one inside a Welcome, no longer repeats the GroupContext extensions in `GroupInfo.Extensions`. RFC 9420 §17.3 only allows the GroupInfo extensions there (`ratchet_tree`, `external_pub`); the GroupContext ones are still in `GroupInfo.GroupContext.Extensions`. OpenMLS refused the GroupInfo of a group with `external_senders` or `required_capabilities`, so it could not join such a group from mls-go or send it an external proposal (#204).

### Other changes

- The interop tests run all seven scenarios against OpenMLS, built at a pinned revision, as they already did against mlspp (#201).

## [v1.7.0] - 2026-12-11

[v1.7.0]: https://github.com/thomas-vilte/mls-go/compare/v1.6.0...v1.7.0

Most of this release comes from a security review of the library against RFC 9420. The fixes mostly make a member reject input it used to accept, leave the group untouched when it does, or erase secrets it no longer needs. Some of them change the public API or the stored state, so check the breaking changes before upgrading. Numbers in parentheses are pull requests.

This is a minor version even though it breaks compatibility. Most of the breaking changes fix behavior that did not follow RFC 9420 and could not interoperate with other implementations, and only the latest release gets security fixes, so a new major version would have left v1 users on the vulnerable code.

### Breaking changes

- `Client.LeaveGroup` returns a signed Remove proposal for the caller's own leaf instead of a Commit, because a Commit cannot remove its own committer (RFC 9420 §12.2). Deliver the proposal to the group; another member commits it, for example with `ProcessPublicMessage` followed by `CommitPendingProposals`. `LeaveGroup` still deletes the local state, and it no longer emits `EventMemberRemoved` or `EventEpochAdvanced`. `Client.RemoveMember` refuses the caller's own identity (#131).
- `RequiredCapabilitiesExtension` has only the three vectors of RFC 9420 §11.1. The `ProtocolVersions` and `CipherSuites` fields and the `AddProtocolVersion`, `AddCipherSuite`, `HasProtocolVersion` and `HasCipherSuite` methods are removed; they had no effect on the encoding or on the checks (#135). A `required_capabilities` extension written by an earlier version, with five vectors, is refused (#122).
- Every epoch has a confirmation tag, epoch 0 included (RFC 9420 §11). `UnmarshalGroupInfo` refuses a GroupInfo with an empty tag, such as an epoch 0 GroupInfo published by an earlier version, so it must be generated again (#149).
- The serialized group state has a format version (`StateData.StateVersion`), now 3. States saved by earlier versions are migrated when they are loaded, but older releases cannot read a state written by this one. A state without a confirmation tag, or whose interim transcript hash does not follow from it, is refused (#149, #153, #181).
- `CreateGroup`, `CreateGroupWithExtensions`, `JoinGroup`, `JoinGroupWithPSKs` and `ExternalJoin` return `ErrGroupExists` for a group ID that the Client already uses, instead of replacing that group (RFC 9420 §12.4.3). A `GroupStorage` must report a missing group with an error that matches `group.ErrGroupStateNotFound`; with a custom store that does not, creating and joining groups fail. The memory, file and `mlstest` stores already do. `group.Branch` and `Client.Branch` give the subgroup a new random group ID (#150).
- A Welcome with a reinit or branch resumption PSK has to be checked against the old group (RFC 9420 §11.2, §11.3). `JoinFromWelcome` refuses it; use `JoinFromWelcomeWithOptions` with `WithResumptionContext` (see `NewResumptionContext`). `Client.JoinGroupWithPSKs` resolves a branch from its own store and returns `ErrReInitJoinUnsupported` for a reinitialized group. The first Commit of a reinit or branch group carries its PSK (#153).
- Joining from a Welcome requires the ratchet tree, so the joiner can verify the tree hash and the GroupInfo signature (RFC 9420 §12.4.3.1). When the tree is delivered apart from the Welcome, use `Client.JoinGroupWithRatchetTree` or `group.WithExternalRatchetTree`. A Welcome without a tree fails with an error that wraps `group.ErrRatchetTreeMissing` (#163).
- A member no longer decrypts its own PrivateMessage: the sender deletes the secrets of each generation it sends (RFC 9420 §9.2). `Client.ReceiveMessage`, `Client.ProcessCommit` and the `Group` receive functions return an error that wraps `framing.ErrOwnMessage`; drop the copies that the delivery service sends back. `framing.DecryptParams` has a new `OwnLeafIndex` field (#161).
- `RatchetTreeExtension.Marshal` writes the encoding of RFC 9420 §12.4.3.3, and the decoders no longer read the old layout. Decode with `UnmarshalRatchetTreeExtensionWithCipherSuite` or `FromExtensionWithCipherSuite` (#170).
- `Commit`, `CommitWithFormat` and `CommitWithContext` return `ErrInvalidProposal` when `externalPsks` is not empty, because a PSK enters the key schedule only through a PreSharedKey proposal (RFC 9420 §8.4). Such a Commit could not be processed by any other member (#179).
- `DeriveKeyPairX25519` and `DeriveKeyPairP256` follow RFC 9180 §7.1.3 and derive other key pairs for the same input than before (#184).
- `KeyPackage.Hash` returns the KeyPackageRef of RFC 9420 §5.2 instead of a plain SHA-256 of the KeyPackage (#183).

### Security fixes

**Secrets and the key schedule**

- A new group draws a random `epoch_secret`, so its epoch 0 secrets can no longer be computed from public data (RFC 9420 §11) (#128).
- After a commit, the secrets of the epoch that was left are erased; the history of past epochs keeps only what late messages need (#162). A derivation from an erased secret fails with `ciphersuite.ErrSecretErased` instead of using zeros (#187).
- The resumption secrets of the group are kept apart from the PSKs the application loads, and only for the last five epochs (RFC 9420 §8.4, §8.6) (#181).
- A staged commit that is discarded or superseded erases the secrets of the epoch it would have created (#193).
- The confirmation tag mismatch error no longer contains `init_secret` or `commit_secret`.
- A restored cipher suite 5 group derives its secrets with SHA-512, as the group it was saved from (#140).

**Messages**

- A ratchet jump is capped (`DefaultMaxForwardDistance`, 1000) before the AEAD is checked, and the sender signature is verified before a generation is consumed, so a forged message cannot burn the generation of the honest one (#117).
- A consumed generation cannot be replayed, also after a reload (#127). A sequence number above 2^32-1 is refused instead of selecting generation 0 again (#160).
- The sender leaf of a PrivateMessage is tied to the keys that decrypt it (#164). Public messages from external and `new_member_proposal` senders are checked against the group ID and epoch, and a member sender without a `membership_key` is refused (RFC 9420 §6, §6.2) (#166).
- Padded handshake messages are parsed, and bytes after a message are refused (RFC 9420 §6.3.1) (#165). The body of an unauthenticated message is found in linear time (#126).

**Commits and proposals**

- A Commit that is rejected leaves the group unchanged; the private keys of its path are installed only when it is merged (RFC 9420 §12.4.2) (#132).
- The proposal list rules of RFC 9420 §12.2 are enforced when a Commit is built and when it is received: no Update of the committer (#118), ReInit alone (#151), no Update and Remove of the same leaf and at most one GroupContextExtensions (#173), full PSK IDs (#152), and the key rules of Updates (#169) and Adds (#172).
- An UpdatePath is required unless every proposal is add, psk or reinit (RFC 9420 §12.4) (#130). Its keys must not repeat a key of the tree (#177), every node key must be an HPKE public key (#168), and its leaf is checked like the leaf of an Update (#144).
- An external Commit may only remove a leaf with the joiner's identity, and its proposals are validated (RFC 9420 §12.4.3.2) (#119). The joiner's leaf is checked like any new leaf (#180).
- Received proposals are parsed strictly, an external sender may only send the types of RFC 9420 §12.1.8, and a proposal received twice is stored once (#141).
- `required_capabilities` of a GroupContextExtensions proposal are checked against the members after the Commit (#174), and the payloads of `external_senders` and `required_capabilities` are validated (#178).
- Adds and joins require the group cipher suite and `mls10` (#175, #114), and leaf capabilities have to cover the credential types and extensions in use (#176).
- The X.509 certificate of an Add is bound to its `signature_key` on every path (RFC 9420 §5.3) (#120). `WithCredentialValidator` is applied (#142), and the Client's proposal policy and credential validator also review the proposals a Commit carries by value (#121).
- `ValidateProposal` errors wrap `ErrInvalidProposal` (#192).

**Joining and ratchet trees**

- The ratchet tree received on join is validated: node types, parent keys, `unmerged_leaves` (#167), unique leaf keys (#144), parent hashes through blank ancestors (#159), the Welcome signer (#143) and the path keys derived from the Welcome (#177).
- Tree sizes and leaf indexes are bounded before allocation (#133, #115), and parent hash verification no longer clones the tree per leaf (#171).
- Top-level parsers refuse trailing bytes and malformed entries (#122). GREASE credential types are matched exactly, and unknown credential bodies are kept (#154).

**Client and storage**

- Leaving a group or being removed from it deletes the group state and, when the store implements `group.LeafKeyDeleter`, the leaf and signature keys (RFC 9420 §9.2). A removal returns `ErrRemovedFromGroup` (#124).
- `storage.EncryptedStore` binds each blob to its group ID (#123).
- A staged commit does not write a stale snapshot over newer state: `ConfirmPendingCommit` returns `ErrStalePendingCommit` (#145). Handles are resolved on every path (#146). Keys are written before the state, and `Close` waits for writes in progress (#147).
- A restored state is checked against its ratchet tree, epoch secrets, secret tree and members (#156, #157, #158, #182), and references to locally signed proposals are restored (#155).
- Group access is synchronized and a concurrent `Close` is handled (#113).

### New API

- `PendingCommitHandle.Export` and `group.StagedCommit.Export` derive an exporter secret of the epoch a staged commit creates, before it is confirmed (#193).
- `mls.WithExtensionHandler` applies application extension handlers to every group of a Client; `Group.SetExtensionHandlers`, `group.WithJoinExtensionHandlers` and `ErrExtensionRejected` (#190).
- `group.ExternalResyncPolicy` lets an application refuse an external commit that replaces a member, with `mls.WithExternalResyncPolicy`, `group.WithExternalResyncPolicy` and `Group.SetExternalResyncPolicy` (#189).
- `Client.JoinGroupWithRatchetTree`, `group.WithExternalRatchetTree` (#163), `group.JoinFromWelcomeWithOptions`, `WithResumptionContext`, `NewResumptionContext` and `Group.BeginBranch` (#153).
- `storage.WithRejectLegacyBlobs` (#123), `group.LeafKeyDeleter` (#124), `secrettree.Tree.SetMaxForwardDistance` (#117), `messages.KeyPackageRef` (#183) and `credentials.Credential.OpaqueData` (#154).

### Other changes

- `Client.SelfUpdate` rotates the leaf with the UpdatePath of a Commit without proposals, instead of committing an Update proposal of the caller (#118). `JoinGroup` returns the error of a Welcome that is for the Client but refused, instead of `ErrNoPendingKeyPackage` (#163, #190).
- Deprecated: `extensions.UnmarshalRatchetTreeExtension` and `FromExtension` (#170), `messages.HashKeyPackage` (#183).
- Application message padding still defaults to zero. Padding is optional in RFC 9420 §15.1, and a non-zero default would change the size of every message of groups that do not configure it. Set a padding size with `mls.WithPaddingSize`, `group.WithPaddingSize` or `Group.SetPaddingSize` to hide message lengths.
- The Client writes the signature and leaf keys only when they change (#125). `storage/file` stores long group IDs and works on Windows (#182).
- `CacheNone` and `CacheAlways` document what happens to a message of a past epoch that arrives after the next commit (#190).
- CI runs the nested modules (#116), a Windows job (#182, #188) and `govulncheck` (#191). Interop tooling fixes (#129, #148, #185), the passive-client-random vector (#137), regression tests (#136), the DS example keeps its event stream open (#185), CONTRIBUTING describes the current workflow (#138), and the security issue form is replaced by the private reporting policy (#191).
- Dependencies: `golang.org/x/crypto` v0.61.0 (#186), grpc in the interop modules (#112).

## [v1.6.0] - 2026-07-10

[v1.6.0]: https://github.com/thomas-vilte/mls-go/compare/v1.5.0...v1.6.0

We have focused this release on deepening our support for the RFC 9420 standard by introducing advanced group branching and stricter validation checks. We also expanded our cryptographic capabilities with the addition of a new high-security cipher suite to ensure more robust messaging environments.

### Security & Protocol Compliance

- We implemented stricter RFC 9420 validation checks to ensure higher protocol integrity and security.
- We added support for the MLS_256_DHKEMP521_AES256GCM (CS5) cipher suite, providing more robust cryptographic options for secure communication.

### Group Management Features

- We introduced support for RFC 9420 group branching and advanced proposals, allowing for more complex and flexible group management scenarios.

### Protocol Improvements

- We enhanced the reinitialization PSK and exporter labels to align more closely with the latest RFC 9420 specifications.
- We improved public key parsing efficiency and reliability by utilizing specialized uncompressed key parsing methods.

## [v1.5.0] - 2026-07-01

[v1.5.0]: https://github.com/thomas-vilte/mls-go/compare/v1.4.0...v1.5.0

In this release, we focused on improving data accessibility within the library. We introduced new accessors for Proposal and Commit data to streamline how you interact with MLS protocol structures.

### Developer Experience

- We added new accessors for ProposalData and CommitData to provide easier access to internal protocol information.

## [v1.4.0] - 2026-07-01

[v1.4.0]: https://github.com/thomas-vilte/mls-go/compare/v1.3.1...v1.4.0

In this release, we focused on expanding the control developers have over the proposal lifecycle within the MLS protocol. We introduced new functionality to manage and revoke proposals, ensuring more flexibility in group state transitions.

### New Features

- We added the RevokeProposals method to allow for the explicit withdrawal of active proposals within the protocol.

## [v1.3.1] - 2026-06-12

[v1.3.1]: https://github.com/thomas-vilte/mls-go/compare/v1.3.0...v1.3.1

In this patch release, we focused on enhancing the stability of the library through improved concurrency handling and state persistence. We also introduced collaborative group leave functionality and aligned our API naming conventions for better consistency.

### Group Management & API

- We implemented support for collaborative group leave operations, allowing for more flexible group management.
- We refined our API naming conventions to provide a more consistent and intuitive developer experience.

### Stability & Concurrency

- We improved concurrency safety by synchronizing the events field with a dedicated read-write mutex to prevent race conditions.
- We resolved a bug that caused benchmarks to hang during execution.

### State Management

- We ensured that path-node and pending-update private keys are correctly persisted in the state, preventing data loss during updates.

### Developer Experience

- We fixed several issues related to the build process, including bake context paths and filesystem entitlements.
- We updated the CI configuration to use pinned versions of golangci-lint for more predictable build environments.

## [v1.3.0] - 2026-04-22

[v1.3.0]: https://github.com/thomas-vilte/mls-go/compare/v1.2.1...v1.3.0

In this release, we have significantly expanded the protocol's capabilities by adding full support for Cipher Suite 5 and implementing robust credential management policies. We also focused on refining the developer experience through a unified API and the adoption of the functional options pattern for core methods.

### Security & Protocol

- We added full support for Cipher Suite 5 to expand cryptographic compatibility and security options.
- We implemented proposal policies and custom credential handlers to give developers finer control over group membership and authentication.
- We introduced best-effort secret zeroing to enhance memory security by clearing sensitive data when no longer needed.
- We added credential management and policy enforcement to ensure stricter adherence to group security protocols.

### Developer Experience

- We adopted the functional options pattern for core methods to provide a more flexible and idiomatic Go API.
- We standardized error handling with specific types to make error recovery more predictable and easier to debug.
- We unified the message sending API to streamline how applications interact with the group messaging lifecycle.
- We decoupled MLS client operations to improve modularity and reduce internal complexity.

### Performance & Infrastructure

- We parallelized HPKE encryption to significantly improve performance during high-volume cryptographic operations.
- We introduced a reference implementation for a delivery service to provide a clear blueprint for protocol integration.
- We added new configuration options to control GroupInfo and Welcome extensions for better protocol customization.

### Bug Fixes

- We fixed a bug where leaf encryption keys were not correctly preserved after a MergeCommit operation.
- We improved group stability by separating replay windows and deferring tree truncation until necessary.

### Breaking Changes

- Removed deprecated welcome options API.
- Unified message sending API and added new error types, which may require updates to existing call sites.
- Refactored core methods to use the functional options pattern, changing several method signatures.

In this release, we focused on performance, API ergonomics, and error handling. The headline change is parallel HPKE encryption during commit path construction, which significantly reduces commit latency in large groups.

### Performance

- We parallelized HPKE encryption of path secrets in `createUpdatePath`, one goroutine per filtered copath level. Tree derivation and mutation remain sequential to preserve data-race safety. For large groups, this converts an O(log N) sequential chain of HPKE Seal operations into a parallel fan-out.
- We parameterized the benchmark suite with `members={2, 10, 50, 100, 500}` sub-benchmarks for `Commit`, `SendMessage`, `ReceiveMessage`, and `JoinFromWelcome`, making scaling curves comparable with `benchstat`.

### API

- We added `group.WithAAD(aad)` as a functional option on `Group.SendMessage`, and `mls.WithAAD(aad)` on `Client.SendMessage`. The standalone `SendMessageWithAAD` methods are deprecated but remain as shims for backward compatibility.

### Error handling

- We added five new sentinel errors to `group/errors.go`: `ErrNoPendingCommit`, `ErrNotACommit`, `ErrMissingAuthenticatedContent`, `ErrUnknownProposalRef`, and `ErrOwnLeafNotFound`. Callers can now distinguish these failure modes with `errors.Is`.
- We replaced anonymous `fmt.Errorf` calls in `group/group.go` with existing sentinel errors (`ErrGroupNotOperational`, `ErrNilLeafNode`, `ErrNilSignaturePrivateKey`), improving observability for downstream applications.

## [v1.2.1] - 2026-04-12

[v1.2.1]: https://github.com/thomas-vilte/mls-go/compare/v1.2.0...v1.2.1

In this patch release, we focused on improving the stability of state restoration and commit management. We also enhanced the developer experience by cleaning up the codebase and standardizing documentation.

### Stability & Reliability

- We fixed an issue where the proposal by-reference index was not correctly rebuilt during state restoration.
- We resolved bugs affecting staged commit rollbacks and proposal references to ensure consistent state management.

### Developer Experience

- We improved codebase maintainability by translating all comments to English and removing unnecessary boilerplate.

## [v1.2.0] - 2026-04-07

[v1.2.0]: https://github.com/thomas-vilte/mls-go/compare/v1.1.0...v1.2.0

In this release, we focused on achieving strict compliance with the RFC 9420 specification for Messaging Layer Security. We introduced a staged commit workflow and strengthened validation across the protocol to ensure higher security and interoperability.

### RFC 9420 Compliance & Security

- We implemented the staged commit workflow as defined in RFC 9420 §14 to improve session state management.
- We introduced strict validation and replay protection to enhance the security of the protocol implementation.
- We added comprehensive validation for Welcome messages and TLS variable-length integers to ensure protocol integrity.
- We enforced strict RFC 9420 compliance across the library to guarantee better interoperability.

### Protocol Refinements

- We refined leaf node capabilities and validation logic for more robust group management.
- We aligned Pre-Shared Key (PSK) types and added usage validation to prevent configuration errors.
- We updated the joiner secret derivation process to maintain alignment with the latest security standards.

## [v1.1.0] - 2026-04-04

[v1.1.0]: https://github.com/thomas-vilte/mls-go/compare/v1.0.0...v1.1.0

In this release, we focused on aligning our implementation with the RFC 9420 standard and expanding group management capabilities. We have introduced more flexibility for external senders and streamlined the core MLS logic for better performance and compliance.

### New Features

- We added support for creating groups with raw external senders, providing more flexibility in group initialization.
- We introduced GroupInfo customization options to better align with the RFC 9420 specification.

### Protocol & Implementation

- We streamlined the MLS implementation to ensure full compliance with RFC 9420 standards.
- We improved code clarity regarding protocol generality to assist developers in understanding the core logic.

## [v1.0.0] - 2026-04-01

[v1.0.0]: https://github.com/thomas-vilte/mls-go/compare/v0.3.0...v1.0.0

We are proud to announce the v1.0.0 release of mls-go, marking its transition to a production-ready Messaging Layer Security implementation. This milestone introduces full RFC 9420 compliance, robust encrypted storage options, and advanced group management features to provide a secure and scalable foundation for group communications.

### Security & Protocol Compliance

- We achieved full RFC 9420 compliance to ensure seamless cross-implementation compatibility.
- We added support for X.509 credentials to allow integration with standard public key infrastructure.
- We enhanced messaging security by implementing Authenticated Additional Data (AAD) and detailed sender information.
- We introduced robust state validation during deserialization to prevent the loading of corrupted or malicious group data.
- We improved message signature verification across different epochs to maintain security consistency.

### Group Management & Lifecycle

- We introduced external group join capabilities, enabling new members to join groups via public commits.
- We added support for multi-stage group proposals and the ability to cancel or revoke pending proposals.
- We implemented self-update functionality and refined member re-joining through enhanced external commits.
- We added a comprehensive event handler system to track and respond to group lifecycle changes in real-time.

### Storage & Persistence

- We introduced encrypted and file-based storage providers to secure sensitive group data at rest.
- We implemented secret tree state persistence to ensure session continuity across application restarts.
- We added group state caching to significantly reduce overhead when accessing frequently used group data.

### Performance & Reliability

- We implemented lock striping to enable safe and efficient concurrent group operations.
- We added epoch history support to handle out-of-order decryption of messages from previous timeframes.
- We optimized performance through secret caching and refined path derivation logic.

### Developer Experience

- We launched an MLS interoperability server and expanded test vector generation for multi-suite support.
- We introduced a Docker-first testing environment to simplify cross-platform verification and interop testing.
- We added a new client API with context support and flexible configuration options for improved developer ergonomics.

### Breaking Changes

- Refactored group and staged commit states into encapsulated types, requiring updates to code that previously accessed internal state directly.
- Consolidated extension and group context types, which may require updates to custom protocol implementations.
- Updated varint prefix decoding and proposal encoding to strictly align with RFC 9420, potentially breaking compatibility with non-compliant legacy data.


We are proud to announce the v1.0.0 release of mls-go, marking its transition to a production-ready Messaging Layer Security implementation. This milestone introduces full RFC 9420 compliance, robust encrypted storage options, and advanced group management features to provide a secure and scalable foundation for group communications.

## [v0.3.0] - 2026-03-13

[v0.3.0]: https://github.com/thomas-vilte/mls-go/compare/v0.2.0...v0.3.0

- Added multi-suite support for the currently targeted cipher suites.
- Expanded interoperability coverage for self-interop, `mlspp`, and the supported OpenMLS scenario subset.
- Improved RFC 9420 compliance around TreeKEM, Welcome handling, transcript hashing, and message framing.
- Added broader fuzzing, benchmarking, and property-style coverage across core packages.

## [v0.2.0] - 2026-03-09

[v0.2.0]: https://github.com/thomas-vilte/mls-go/compare/v0.1.0...v0.2.0

- Brought core key schedule, framing, and tree handling closer to RFC 9420.
- Added interoperability vectors and improved serialization and proposal processing.
- Expanded group lifecycle support, including reinit-related work and stricter validation.

## [v0.1.0] - 2026-03-09

[v0.1.0]: https://github.com/thomas-vilte/mls-go/compare/v0.0.0...v0.1.0

- First working public release of `mls-go`.
- Implemented the initial MLS group, messaging, HPKE, and extension foundations.
