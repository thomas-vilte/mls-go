# mls-go threat model

## What this project is

mls-go is a pure Go implementation of Messaging Layer Security (RFC 9420). Applications use it to run end-to-end encrypted groups: they create and join groups, commit membership changes, and encrypt and decrypt application messages. The library does not do any networking. The application moves the bytes between members through a Delivery Service (DS).

Audit the `main` branch. The library is the root module (`github.com/thomas-vilte/mls-go`). The two nested modules under `interop/` are test tooling for the MLS working group interop suite and are out of scope.

## Who the attacker is

Treat every byte that comes from outside the local member as untrusted:

- **The Delivery Service and the network.** They can drop, delay, replay, reorder and equivocate messages, and they see everything outside the ciphertexts. They must not be able to read application messages, forge a member's messages or commits, or make members disagree on the group state without the members noticing.
- **Non-members.** Anyone can send a KeyPackage, a Welcome, a GroupInfo, an external commit, or a PublicMessage or PrivateMessage for a group.
- **Malicious members.** A current member holds the group secrets and a signature key. It can send well-formed but invalid proposals, commits, UpdatePaths and ratchet trees. A member must not be able to impersonate another member, keep access after it is removed, learn secrets of epochs it is not part of, or put other members in diverging or broken state.
- **External senders** listed in the group's `external_senders` extension, limited to the proposals RFC 9420 §12.1.8 allows them.

The local application, its configuration and callbacks (credential validators, proposal policies, extension handlers, storage implementations) are trusted. The local signature and HPKE private keys and the serialized group state are trusted while they are on the device; see "Leave alone" below.

## Where untrusted input enters

High-level `Client` (root package, `client.go`):
- `JoinGroup`, `JoinGroupWithPSKs`, `JoinGroupWithRatchetTree`: a Welcome, and a ratchet tree when it is sent apart
- `ExternalJoin`: a GroupInfo
- `InviteMember`, `ProposeAddMember`: a KeyPackage
- `ProcessCommit`, `ProcessPublicMessage`, `ReceiveMessage`: messages from other members or the DS
- Loading a group from a `GroupStorage`: the stored state (see "Leave alone" for what is trusted there)

Low-level packages:
- `group`: `JoinFromWelcome*`, `ProcessReceivedCommit`, `ProcessPublicMessage`, `ReceiveMessage`, `UnmarshalGroupState`, external commits, proposal validation and the proposal filter
- `framing`, `messages`: decoding of MLSMessage, PublicMessage, PrivateMessage and AuthenticatedContent
- `treesync`, `extensions`: ratchet tree decoding and validation, parent hashes, the `ratchet_tree`, `required_capabilities` and `external_senders` extensions
- `keypackages`, `credentials`: KeyPackage and LeafNode validation, credential parsing
- `secrettree`, `schedule`, `ciphersuite`: key schedule, secret tree ratchets, HPKE, AEAD and signatures

## What matters most

In rough order:

1. Breaks of confidentiality or authentication: decrypting without the keys, forging a message, commit, proposal or Welcome that another member accepts, a removed member keeping access, secrets that can be computed from public data, key or nonce reuse.
2. Members ending up with different views of the group: a commit, Welcome or proposal that one implementation-conformant member accepts and another rejects, or that leaves the group state changed after it was rejected.
3. Missing or wrong checks that RFC 9420 requires on received data (signatures, membership tags, confirmation tags, parent hashes, tree hashes, transcript hashes, the proposal list rules of §12.2, the UpdatePath rules of §12.4, the Welcome checks of §12.4.3.1).
4. Secrets kept after RFC 9420 §9.2 says they must be deleted, or secrets in error messages and logs.
5. Panics, unbounded allocation or CPU use, deadlocks and goroutine leaks reachable from untrusted input.

## How to exercise it

The image has the checkout at `/src`, Go 1.26 and the module cache. Everything runs offline.

```sh
cd /src
export GOPROXY=off GOSUMDB=off GOFLAGS=-mod=readonly

go test -count=1 ./...
go test -count=1 -tags diagnostics ./...   # extra internal checks used by the regression tests
go test -race -count=1 ./...
go test ./framing -run='^$' -fuzz='^FuzzUnmarshalMLSMessage$' -fuzztime=60s
```

There are fuzz targets in `framing`, `messages`, `treesync`, `ciphersuite` and `group` (for example `FuzzProcessReceivedCommit`, `FuzzJoinFromWelcome`, `FuzzUnmarshalGroupState`). The official MLS test vectors are in `testdata/mls-interop-testvectors/test-vectors` and the tests that use them end in `_interop_test.go`. The test helpers in `group` and in the root package show how to build a group with several members, which is the easiest way to write a reproducer.

## How we rate severity

- **Critical:** a non-member or the DS reads application messages or group secrets, or forges messages or commits that members accept, with no unusual configuration.
- **High:** the same done by a current or removed member beyond what RFC 9420 allows; members accepting a forged or invalid Welcome, GroupInfo or ratchet tree in a way that breaks authentication or confidentiality; secrets derivable from public data in a specific case; a crash or unbounded resource use that a non-member can trigger remotely.
- **Medium:** members diverging on the group state, or a rejected message that still changes state; a required RFC 9420 check missing without a demonstrated attack; secrets kept in memory or storage longer than §9.2 allows; a crash or resource exhaustion that only a current member can trigger.
- **Low:** problems that need the local application to misuse the API, defense in depth, and non-compliance with no security effect.

A finding should show which party sends what, through which public function, and what goes wrong for whom. A finding that only holds if the attacker already controls the local device, its keys or its stored state is not in scope.

## Leave alone

These are documented in `SECURITY.md` and are known and accepted. Don't report them unless you find a way around the stated mitigation:

- Go cannot guarantee that secrets are erased from memory; zeroing is best effort.
- Padding of application messages defaults to zero (`WithPaddingSize` enables it).
- With `BasicCredential` an identity is only a name, so an external commit can replace a member with the same identity unless the application sets `WithExternalResyncPolicy`, a credential validator or a proposal policy.
- The resumption secrets of the last five epochs are kept on purpose for branch and reinit.
- `storage.EncryptedStore` does not detect a rollback to an older valid state of the same group, and accepts blobs from v1.6.0 and earlier unless `WithRejectLegacyBlobs` is set.
- ECDSA signatures are malleable, so `KeyPackageRef` and `ProposalRef` are not unique per signer.
- Cipher suites 0x0004, 0x0006 and 0x0007 are not implemented.
- `MarshalState` output is plaintext by design; protecting it at rest is the application's job.
- Anything under `interop/`, `examples/` and `docker/`, and test code (`_test.go` files, including the ones built with the `diagnostics` tag).
