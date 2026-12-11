<p align="center">
  <img src="assets/mls-go-icon-v2.png" alt="mls-go mascot" width="160">
</p>

<h1 align="center">mls-go</h1>

<p align="center">
  Pure Go implementation of Messaging Layer Security (MLS) per <a href="https://www.rfc-editor.org/rfc/rfc9420">RFC 9420</a>.
</p>

<p align="center">
  <a href="https://pkg.go.dev/github.com/thomas-vilte/mls-go"><img src="https://pkg.go.dev/badge/github.com/thomas-vilte/mls-go.svg" alt="Go Reference"></a>
  <a href="https://github.com/thomas-vilte/mls-go/releases/latest"><img src="https://img.shields.io/github/v/release/thomas-vilte/mls-go" alt="Latest release"></a>
  <a href="https://github.com/thomas-vilte/mls-go/actions/workflows/ci.yml"><img src="https://github.com/thomas-vilte/mls-go/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://codecov.io/gh/thomas-vilte/mls-go"><img src="https://codecov.io/gh/thomas-vilte/mls-go/branch/main/graph/badge.svg" alt="Coverage"></a>
  <a href="https://www.rfc-editor.org/rfc/rfc9420"><img src="https://img.shields.io/badge/RFC-9420-blue" alt="RFC 9420"></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT"></a>
</p>

## Why This Exists

I needed an RFC 9420-compliant MLS library in Go with no CGO dependency. The existing options either required C bindings or were incomplete. So I built this from scratch, testing interoperability against [mlspp](https://github.com/cisco/mlspp) and [OpenMLS](https://github.com/openmls/openmls) to make sure the implementation is correct.

Use it if you need group key exchange in Go: encrypted messaging, E2EE group chats, audio/video call encryption (DAVE protocol), or any protocol that needs a standard group ratchet.

## Overview

Main packages, organized around the RFC 9420 spec:

| Package           | Purpose                                                         |
|-------------------|-----------------------------------------------------------------|
| `mls` (root)      | High-level thread-safe `Client` API                             |
| `group`           | Low-level group lifecycle, commits, proposals, Welcome          |
| `keypackages`     | KeyPackage generation, validation, and lifetime options         |
| `credentials`     | BasicCredential and X.509 credential support                    |
| `ciphersuite`     | AEAD, HPKE, HKDF, signatures, hash references                   |
| `extensions`      | Extension types (ExternalSenders, RequiredCapabilities, …)      |
| `framing`         | MLSMessage, PublicMessage, PrivateMessage wire format           |
| `messages`        | Proposal, Commit and other MLS message structures               |
| `schedule`        | Key schedule and MLS-Exporter (RFC 9420 §8)                     |
| `secrettree`      | Per-sender secret tree ratchets                                 |
| `treesync`        | Ratchet tree and TreeKEM                                        |
| `storage`         | Pluggable storage interfaces + file, memory, encrypted backends |
| `testing/mlstest` | Testing helpers for MLS scenarios                               |

## What Works

Core RFC 9420 protocol:

- Group lifecycle: create, join (Welcome + External Join), leave
- Proposals: Add, Update, Remove, PSK, ReInit — with commit and Welcome
- Message protection: PrivateMessage (encrypted) and PublicMessage (signed)
- Post-compromise security: UpdatePath with parent-hash verification
- External Senders (RFC §12.1.8.1)
- Staged commits via `CommitPendingProposalsStaged` / `ConfirmPendingCommit` (RFC §14)
- State serialization with nonce-safe SecretTree counters
- Full LeafNode validation: lifetime, capabilities, extensions, credential types
- Per-generation replay protection — duplicate generation numbers rejected
- AEAD nonce counter limit enforced (2³²−1 per sender per epoch)
- Welcome join validates ratchet_tree structure and PSK availability

All the boring validation stuff from the RFC is implemented too (varint encodings, required_capabilities checks, parent-hash chain verification, etc.). The interop tests verify correctness against mlspp and OpenMLS.

### Cipher suites

| Suite  | Name                                                | Status          |
|--------|-----------------------------------------------------|-----------------|
| 0x0001 | MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519        | Supported       |
| 0x0002 | MLS_128_DHKEMP256_AES128GCM_SHA256_P256             | Supported       |
| 0x0003 | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 | Supported       |
| 0x0004 | MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448            | Not implemented |
| 0x0005 | MLS_256_DHKEMP521_AES256GCM_SHA512_P521             | Supported       |
| 0x0006 | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448     | Not implemented |
| 0x0007 | MLS_256_DHKEMP384_AES256GCM_SHA384_P384             | Not implemented |

Suites 0x0004 and 0x0006 need X448 and Ed448, which are not in the Go standard library or `x/crypto`, and the library avoids other dependencies. Suite 0x0007 is not implemented yet. The Docker interop runs suites 1, 2 and 3.

## Interoperability

Tested against other MLS implementations via Docker:

| Target        | Suites  | Result                                                   |
|---------------|---------|----------------------------------------------------------|
| mls-go self   | 1, 2, 3 | 21/21 PASS                                               |
| mlspp cross   | 1, 2, 3 | 21/21 PASS                                               |
| OpenMLS cross | 1, 2, 3 | 12/12 PASS (subset; sequential mode required)            |

Scenarios: `welcome_join`, `application`, `commit`, `external_join`, `external_proposals`, `reinit`, `branch`.

The unit tests also run the official MLS test vectors from [mls-implementations](https://github.com/mlswg/mls-implementations): key schedule, secret tree, message protection, TreeKEM, tree operations and validation, Welcome, transcript hashes and the passive client vectors.

### OpenMLS Note

OpenMLS cross-interop is **experimental** and limited to a subset of configs
(`welcome_join`, `application`, `external_join`, `deep_random`). The OpenMLS
Docker image tracks upstream HEAD without a pinned revision, so results can
drift after upstream changes. If the OpenMLS cross suite fails, check whether
the error originates from the OpenMLS interop client (e.g. key-store lookup
failures) before assuming a regression in mls-go.

See `interop/README.md` for details on the supported subset and known
unimplemented OpenMLS handlers.

## Quick Start

```bash
go get github.com/thomas-vilte/mls-go@latest
```

It needs Go 1.26 or later. If you are upgrading from v1.6.0 or earlier, read the breaking changes in [CHANGELOG.md](CHANGELOG.md) first.

The recommended entry point is the `mls.Client` API.

```go
package main

import (
    "context"
    "fmt"
    "log"

    mls "github.com/thomas-vilte/mls-go"
    "github.com/thomas-vilte/mls-go/ciphersuite"
)

func main() {
    ctx := context.Background()
    cs := ciphersuite.MLS128DHKEMP256

    alice, err := mls.NewClient([]byte("alice"), cs)
    if err != nil {
        log.Fatal(err)
    }
    bob, err := mls.NewClient([]byte("bob"), cs)
    if err != nil {
        log.Fatal(err)
    }

    bobKP, _ := bob.FreshKeyPackageBytes(ctx)
    groupID, _ := alice.CreateGroup(ctx)
    _, welcome, _ := alice.InviteMember(ctx, groupID, bobKP)
    bob.JoinGroup(ctx, welcome)

    ciphertext, _ := alice.SendMessage(ctx, groupID, []byte("hello"))
    msg, _ := bob.ReceiveMessage(ctx, groupID, ciphertext)
    fmt.Println(string(msg.Plaintext)) // hello
}
```

More runnable examples live under [`examples/`](examples/README.md): the low-level
`group` package flow, a Delivery Service (HTTP + SSE) with a CLI client, and a WASM
build.

## Client API

```go
// Identity
client.Epoch(ctx, groupID)          // current epoch number
client.OwnLeafIndex(ctx, groupID)   // my position in the ratchet tree
client.ListMembers(ctx, groupID)    // active members with identity + signing key

// Membership
client.CreateGroup(ctx)
client.InviteMember(ctx, groupID, memberKPBytes)        // → commit, welcome
client.JoinGroup(ctx, welcomeBytes)                     // → groupID
client.JoinGroupWithRatchetTree(ctx, welcomeBytes, tree, nil) // tree sent apart from the Welcome
client.ExternalJoin(ctx, groupInfoBytes)                // → groupID, commit
client.RemoveMember(ctx, groupID, memberIdentity)       // → commit (not the caller's own identity)
client.LeaveGroup(ctx, groupID)                         // → signed Remove proposal; local state deleted - see note below

// Proposals (batch flow)
client.ProposeAddMember(ctx, groupID, memberKPBytes)    // → signed PublicMessage
client.ProposeRemoveMember(ctx, groupID, memberIdentity)
client.CommitPendingProposals(ctx, groupID)             // → commit, welcome (auto-merge)
client.CancelPendingProposals(ctx, groupID)             // discard without committing
client.ProcessPublicMessage(ctx, groupID, msgBytes)      // proposal or commit sent as a PublicMessage

// RFC §14 staged commit (DS conflict-safe)
handle, _  := client.CommitPendingProposalsStaged(ctx, groupID) // generate only, no state change
next, _    := handle.Export(label, exportCtx, 32)               // exporter secret of the epoch it creates
welcome, _ := client.ConfirmPendingCommit(ctx, handle)          // DS accepted → merge + welcome
_           = client.DiscardPendingCommit(ctx, handle)          // DS rejected → rollback

// Maintenance
client.SelfUpdate(ctx, groupID)                         // rotate leaf encryption key
client.Branch(ctx, groupID, otherMemberKPs)             // → new subgroup with some of the members

// Messaging
client.SendMessage(ctx, groupID, plaintext)                         // → ciphertext
client.SendMessage(ctx, groupID, plaintext, mls.WithAAD(aad))       // with authenticated data
client.ReceiveMessage(ctx, groupID, ciphertext)                     // → ReceivedMessage

// Crypto material
client.Export(ctx, groupID, label, context, length)     // MLS-Exporter
client.EpochAuthenticator(ctx, groupID)
client.GroupInfo(ctx, groupID)                          // signed GroupInfo bytes

// Process incoming
client.ProcessCommit(ctx, groupID, commitBytes)
```

> **Note - `LeaveGroup` returns a Remove proposal, not a commit.** It signs a Remove proposal for
> this client's own leaf, deletes this client's persisted state and returns the proposal. Deliver the proposal
> to the other members. One of them removes this client by committing it (for example `ProcessPublicMessage`
> followed by `CommitPendingProposals`), and the epoch advances with that commit. A member cannot remove itself
> with a commit (RFC 9420 §12.2), so `RemoveMember` refuses the caller's own identity.

### Options

```go
mls.NewClient(identity, cs,
    mls.WithStorage(groupStorage, keyStore),       // durable storage
    mls.WithCredentialValidator(validator),         // allowlist / cert policy
    mls.WithX509Credential(certDER, privKey),       // X.509 instead of Basic
    mls.WithPaddingSize(32),                        // AEAD padding in bytes
    mls.WithCacheStrategy(mls.CacheAlways),         // keep state in memory
    mls.WithExtensionHandler(handler),              // your own GroupContext extensions
    mls.WithExternalResyncPolicy(policy),           // may an external join replace a member?
    mls.WithEventHandler(func(e mls.GroupEvent) {  // lifecycle callbacks
        // EventMemberJoined, EventMemberRemoved, EventEpochAdvanced,
        // EventMessageReceived, EventSelfUpdated
    }),
)
```

## KeyPackage Options

```go
// Default: now-1h / now+83d (interop-safe margin)
kp, priv, err := keypackages.Generate(credWithKey, cs)

// Custom window
kp, priv, err := keypackages.Generate(credWithKey, cs,
    keypackages.WithLifetime(notBefore, notAfter))

// No expiry (not_before=0, not_after=2^64-1)
kp, priv, err := keypackages.Generate(credWithKey, cs,
    keypackages.InfiniteLifetime())
```

## Low-Level API

For advanced use cases (custom wire protocol, external commits, group inspection) use `group.Group` directly:

```go
g, err := group.NewGroup(groupID, cs, kp, kpPriv, group.WithExtensions(extensions))
g.Export("My App v1", senderIDBytes, 16)         // derive sender key
g.EpochAuthenticator()                           // authentication tag
g.RevokeProposal(ref)                            // remove in-flight proposal
g.MarshalState() / group.UnmarshalGroupState()   // persist / restore
```

## Storage

```go
// In-memory (tests / demos - state is lost on restart)
store := memorystore.NewStore()

// File-backed (durable - see security note below)
store, err := filestore.NewStore("/var/lib/myapp/mls")

// Encrypted file-backed (required for production)
encStore, err := storage.NewEncryptedStore(store, encryptionKey) // 32-byte AES-256 key

client, err := mls.NewClient(identity, cs, mls.WithStorage(encStore, encStore))
```

> **Security - encrypt group state at rest.** `MarshalState` serializes the
> complete MLS epoch state to JSON, including epoch secrets, leaf encryption
> keys, and the ratchet tree. If this data is stored unencrypted an attacker
> with file-system access can impersonate group members and decrypt past
> messages.
>
> Always wrap the file store with `storage.NewEncryptedStore` (AES-256-GCM) in
> production. The in-memory store is safe for tests and ephemeral processes
> where state is never written to disk.

## Build and Test

```bash
go build ./...
go test ./...
go test -race ./...
golangci-lint run ./...
```

## Interop Tests

```bash
# Build the server image after local changes
docker compose -f docker/docker-compose.yml build mls-go

# Self-interop (all suites in parallel, ~8 min)
./docker/run-interop.sh self

# Cross-interop against mlspp (one suite at a time)
./docker/run-interop.sh cross

# Cross-interop against OpenMLS
CROSS_TARGET=openmls ./docker/run-interop.sh cross

# Single suite
SUITES="2" ./docker/run-interop.sh self

# Stress mode (includes deep_random, takes longer)
RUN_STRESS=1 ./docker/run-interop.sh self
```

## Performance

Measured on v1.7.0 with an Intel Core i5-12400F (6 cores), windows/amd64 and Go 1.26, using cipher suite 0x0002. Each value is the median of 5 runs.

| Operation       | 2 members | 10 members | 50 members | 100 members | 500 members |
|-----------------|-----------|------------|------------|-------------|-------------|
| Commit          | 384 us    | 972 us     | 2.76 ms    | 5.06 ms     | 24.8 ms     |
| JoinFromWelcome | 397 us    | 943 us     | 3.77 ms    | 7.45 ms     | 36.7 ms     |
| SendMessage     | 38.4 us   | 41.6 us    | 38.5 us    | 38.0 us     | 39.7 us     |
| ReceiveMessage  | 82.0 us   | 80.7 us    | 80.5 us    | 81.1 us     | 78.7 us     |

`Commit` and `JoinFromWelcome` grow with the group because they walk the ratchet tree. The UpdatePath encryption of a commit runs one goroutine per filtered copath level. `SendMessage` and `ReceiveMessage` stay flat: a message only advances the sender's own ratchet in the secret tree, no matter how many members the group has. They encrypt and decrypt a 1 KiB message.

To run them:

```bash
go test ./group -run '^$' -bench 'Benchmark(Commit|JoinFromWelcome|SendMessage|ReceiveMessage)$' -benchmem -count=5
```

## Security

See [SECURITY.md](SECURITY.md) for deployment caveats, state encryption guidance, known limitations, and how to report a vulnerability privately.

## Integration Guide

See [INTEGRATION.md](INTEGRATION.md) for storage patterns, delivery service architecture, and multi-device considerations.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). All code, comments, errors, tests, and docs must be in English.

## License

MIT. See [LICENSE](LICENSE).
