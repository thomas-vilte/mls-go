# Image for https://github.com/anthropics/oss-scanner. The scan runs offline,
# so all modules are downloaded here.
FROM golang:1.26-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

ENV GOTOOLCHAIN=local \
    GOFLAGS=-mod=readonly

COPY . /src
WORKDIR /src

RUN go mod download && go mod verify \
    && (cd interop/server && go mod download) \
    && (cd interop/testrunner && go mod download)

RUN go build ./... && go vet ./... && go vet -tags diagnostics ./... \
    && (cd interop/server && go build ./...) \
    && (cd interop/testrunner && go build ./...)

# A failing test should not fail the image.
RUN go test -count=1 -timeout=20m ./... || echo "WARNING: go test reported failures"
RUN go test -count=1 -timeout=20m -tags diagnostics ./... || echo "WARNING: go test -tags diagnostics reported failures"
