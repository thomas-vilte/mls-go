# Build image for Anthropic's OSS Scanner (https://github.com/anthropics/oss-scanner).
# The scanner builds this with the repository as the build context and then runs
# without network access, so every module the build and the tests need is
# downloaded here.
FROM golang:1.26-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

ENV GOTOOLCHAIN=local \
    GOFLAGS=-mod=readonly

COPY . /src
WORKDIR /src

# The library, and the two nested modules of the interop tooling.
RUN go mod download && go mod verify \
    && (cd interop/server && go mod download) \
    && (cd interop/testrunner && go mod download)

RUN go build ./... && go vet ./... && go vet -tags diagnostics ./... \
    && (cd interop/server && go build ./...) \
    && (cd interop/testrunner && go build ./...)

# Warm the build and test caches. A failing test must not fail the image.
RUN go test -count=1 -timeout=20m ./... || echo "WARNING: go test reported failures"
RUN go test -count=1 -timeout=20m -tags diagnostics ./... || echo "WARNING: go test -tags diagnostics reported failures"
