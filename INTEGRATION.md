# Integration Guide

## Recommended Architecture

For most applications, treat `mls.Client` as the device-local MLS state machine.

Each device should own:

- one `Client`
- one durable `GroupStorage`
- one durable `KeyStore`
- one transport binding to your delivery service

The delivery service is responsible for fan-out only. It does not need access to MLS plaintext.

## Storage

Recommended production shape:

1. `storage/file.NewStore(...)` or a custom database-backed `GroupStorage`
2. wrap group-state persistence with `storage.NewEncryptedStore(...)`
3. inject the resulting storage into `mls.NewClient(..., mls.WithStorage(gs, ks))`

Notes:

- `GroupStorage` persists serialized group state blobs
- `GroupStorage.LoadGroupState` must report a group it does not hold with an error that matches `group.ErrGroupStateNotFound` (`errors.Is`). The memory and file stores, and `storage.NewEncryptedStore` around them, already do. The `Client` uses it to check that a group ID is free before it creates or joins a group (RFC 9420 §12.4.3). With a store that returns another error, or no state and no error, creating and joining groups fail with a store-contract error.
- `KeyStore` persists signature private keys and leaf encryption private keys
- the default in-memory store is fine for tests and demos, not for durable deployments

## Delivery Service Patterns

Typical application flow:

1. sender creates a proposal, commit, welcome, or application message locally
2. sender uploads the resulting wire bytes to the delivery service
3. recipients download bytes in group order
4. recipients call the matching `Client` method locally

Recommended message classes to fan out:

- proposal `PublicMessage`s
- commit `PublicMessage`s or `PrivateMessage`s
- `Welcome` messages for new members
- application `PrivateMessage`s

A delivery service that fans a message out to every member, the sender included, makes the sender receive its own message. A sender deletes the secrets of what it sends (RFC 9420 §9.2), so for its own `PrivateMessage` `ReceiveMessage` and `ProcessCommit` return an error that wraps `framing.ErrOwnMessage`. Drop such messages, or filter them out by sender before processing.

A Welcome join requires the group's ratchet tree. If its GroupInfo carries the `ratchet_tree` extension, use `Client.JoinGroup` or `Client.JoinGroupWithPSKs`. If your delivery service sends the tree separately, pass its serialized bytes to `Client.JoinGroupWithRatchetTree`. Low-level callers can pass `group.WithExternalRatchetTree` to `group.JoinFromWelcomeWithOptions`. When the tree is missing, check for `group.ErrRatchetTreeMissing` with `errors.Is`.

## Ordering

Best results come from processing commit messages in delivery order per group.

Application messages may arrive out of order across epochs. What happens to a message of a past epoch that arrives after the commit that ended that epoch depends on the cache strategy:

- `CacheNone` (the default): the history of past epochs is not stored, because the secrets of an epoch are not kept on disk after a commit leaves it (RFC 9420 §9.2). The message fails with an error that wraps `group.ErrUnknownEpoch`.
- `CacheAlways`: the group keeps the last five epochs in memory and decrypts the message. The history is lost when the process restarts.

A late message can come from a member that was removed since then, and its leaf may belong to another member now. In the `ReceivedMessage`, `SenderIdentity` and `SenderLeafIdx` are those of the sender in `Epoch`, the epoch of the message. Do not pass the leaf index of a late message to `RemoveMemberByLeaf` or another call about the current members.

The signature of a late message proves who sent it and in which epoch, not when it was written. If a message authorizes something, check that its sender is still a member that may do it.

To avoid losing late messages with `CacheNone`, have the delivery service hand out a group's application messages before the commit that ends their epoch.

## Multiple Devices Per User

This library treats each MLS leaf as one participant instance.

In practice that means:

- one human user with three devices should usually appear as three MLS members
- your application must decide how identities are named and mapped to devices
- the library does not provide cross-device identity orchestration by itself

## External Join

For large groups, external join avoids sending a per-member `Welcome`.

Suggested flow:

1. an existing member publishes `GroupInfo`
2. the joiner calls `Client.ExternalJoin(...)`
3. existing members process the returned commit with `ProcessCommit(...)`

## Proposal-Then-Commit Flow

For batched membership changes:

1. call `ProposeAddMember(...)` or `ProposeRemoveMember(...)`
2. distribute the signed proposal if your application wants a proposal phase
3. call `CommitPendingProposals(...)` once

This is more efficient than committing after every single change.

To abort a pending batch without committing, call `CancelPendingProposals(...)`.

## Group State Inspection

The `Client` exposes read-only accessors that avoid the need to drop to the low-level `group.Group` API for common queries:

```go
epoch, err := client.Epoch(ctx, groupID)
leafIdx, err := client.OwnLeafIndex(ctx, groupID)
members, err := client.ListMembers(ctx, groupID)
epochAuth, err := client.EpochAuthenticator(ctx, groupID)
secret, err := client.Export(ctx, groupID, label, context, length)
```

## Credential Validation

If your application needs an allowlist, enterprise identity policy, or certificate policy, inject a `CredentialValidator` with `mls.WithCredentialValidator(...)`.

The validator is applied in the high-level client flows that admit new credentials, including invite and join paths.

## Suggested Server Model

Keep the server dumb:

- store opaque MLS bytes
- fan them out by group/channel
- never parse plaintext application messages
- optionally index metadata your app already knows outside MLS

That keeps MLS as a true end-to-end layer.
