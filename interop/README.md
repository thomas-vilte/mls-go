# Interoperability Testing

Interop is Docker-first in this repository.

That is not just for convenience. It is the supported path.

Running everything in containers avoids the usual setup drift: different Go versions, missing system packages, different `mlspp` builds, or some stale binary sitting in a random directory. If you want reproducible results, use Docker.

## What is in here

- `interop/server/` contains the `mls-go` gRPC interop server
- `interop/testrunner/` contains the test runner source used to build the Docker image
- `docker/` contains the Compose file, Dockerfiles, and the helper script used to run the suite

## The supported way to run interop

### Self-interop

This runs `mls-go` against itself:

```bash
./docker/run-interop.sh self
```

### Cross-interop

This runs `mls-go` against `mlspp`:

```bash
./docker/run-interop.sh cross
```

If you want to run against OpenMLS instead:

```bash
CROSS_TARGET=openmls ./docker/run-interop.sh cross
```

OpenMLS runs the same scenarios as mlspp. The OpenMLS client is built at a pinned revision; see [OpenMLS status](#openmls-status).

### Everything

This runs self-interop first and then cross-interop:

```bash
./docker/run-interop.sh all
```

## Suites

The script supports these cipher suites:

- `1` - `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`
- `2` - `MLS_128_DHKEMP256_AES128GCM_SHA256_P256`
- `3` - `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`
- `5` - `MLS_256_DHKEMP521_AES256GCM_SHA512_P521`

Self-interop and the cross run against mlspp use all four. The OpenMLS interop client only supports `1`, `2` and `3`, so the run against OpenMLS uses those. Suite `5` adds about 25 minutes, so the interop workflow runs only `1`, `2` and `3` on pull requests and all of them on main, nightly and when started by hand.

If you only want one suite:

```bash
SUITES=2 ./docker/run-interop.sh cross
```

## Configs

The standard config set is:

- `welcome_join`
- `application`
- `commit`
- `external_join`
- `external_proposals`
- `reinit`
- `branch`

Self-interop also runs `deep_random`.

Cross-interop skips `deep_random` by default because it is a stress case. If you want the heavier run, opt in explicitly.

```bash
RUN_STRESS=1 ./docker/run-interop.sh cross
```

The same applies to OpenMLS.

You can also run a single config:

```bash
./docker/run-interop.sh cross external_proposals
SUITES=3 ./docker/run-interop.sh self reinit
```

## Output

The Docker helper prints progress in a plain `PASS` / `FAIL` format.

Examples:

- `PASS: [self] suite=2 config=external_proposals`
- `PASS: [cross] suite=3 config=branch`

If something fails, the script prints the captured log for that case and exits non-zero.

## Notes

- `docker/docker-compose.yml` starts `mlspp` with `-live 50051`, which is required for cross-interop.
- `docker/Dockerfile.mlspp` builds mlspp at a fixed revision, `MLSPP_REV`, like OpenMLS. To test a newer mlspp, move it in a PR: the interop workflow builds the image from the PR when the Dockerfile changes.
- `docker/Dockerfile.openmls` builds the OpenMLS interop client binary during the image build and runs the compiled binary directly at container startup. That keeps OpenMLS startup predictable and avoids recompiling the Rust project every time the container starts.
- `interop/testrunner/main.go` is kept in this repository so the Docker runner image is built from local source, not from an external checkout.
- The old local shell wrappers were removed on purpose. If someone needs interop results, they should get them from the Docker flow.

## OpenMLS status

Upstream OpenMLS now implements every handler of its interop client, so the cross run against OpenMLS covers the same seven scenarios as mlspp, on suites `1`, `2` and `3`.

The image builds the client at a fixed revision, `OPENMLS_REV` in `docker/Dockerfile.openmls`. It used to track upstream HEAD; when upstream changed, our patch to the client (see below) stopped applying and the weekly image build failed for two months without anyone noticing. With a pin, a change in OpenMLS only reaches the tests when someone moves it.

To move to a newer OpenMLS, change `OPENMLS_REV`, regenerate the patch if it no longer applies, and open a PR. When a PR changes the Dockerfile or the patch, the interop workflow builds the OpenMLS image from the PR, so its checks show the results against the new revision.

The image applies a small patch, `docker/openmls-interop-client-wire-format.patch`, so the client uses OpenMLS' mixed wire-format policies instead of the pure ones. Without it, `deep_random` can fail with a wire-format policy error when `encrypt_handshake` is on and the scenario mixes public and private handshake messages. The patch doesn't add protocol features.

The OpenMLS client supports `add`, `remove` and `reinit` in `external_signer_proposal`, which is what the `external_proposals` scenario needs.

## References

- [MLS WG interoperability repository](https://github.com/mlswg/mls-implementations)
- [RFC 9420 - The Messaging Layer Security (MLS) Protocol](https://www.rfc-editor.org/rfc/rfc9420)
