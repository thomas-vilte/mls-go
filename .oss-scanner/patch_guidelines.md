# How we would like patches made

## Size and scope of a fix

- Fix the root cause, as narrowly as that allows. If the same check is missing in more than one place that handles the same input, fix all of them in the same patch.
- No refactoring, renames or style changes outside the fix.
- When a received message is refused, the group state must stay as it was. Check this in the test.
- Prefer returning an error that wraps an existing sentinel error of the package (for example `group.ErrInvalidProposal`) over adding a new one.
- Keep the public API unchanged unless the fix cannot be done without changing it; if it changes, say so in the commit message.

## Code style

- Format with `gofmt`; imports grouped as `goimports` does (standard library first, then the rest).
- Comments, errors and tests in English.
- Few comments: only where the code is not obvious, for example to cite the RFC 9420 section a check comes from.
- Error messages must not contain secret values.

## Tests

- Add a regression test in the existing test file of the same area (for example `group/commit_test.go`, `group/welcome_test.go`, `client_test.go`). Don't create a new file per fix.
- Name the test after the behavior, not after a finding (for example `TestCommitWithTwoRemovesOfSameLeafIsRejected`), and start it with a doc comment of the form `// TestX checks that ...`.
- The test must fail without the fix and pass with it.
- Run `go test ./...` and `go test -tags diagnostics ./...` and `go vet ./...` in both modes.

## Branch and commit message

- Against `main`.
- Subject in the form `fix(scope): what changed`, where scope is the package, for example `fix(group): ...`, wrapped at 72 columns. The body says what was wrong and how the fix works.
