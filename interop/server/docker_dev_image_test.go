package main

import (
	"os"
	"strings"
	"testing"
)

// TestDevImageBuildsFromTheMountedSource checks that the dev image builds the server from the source that
// docker-compose.dev.yml mounts. The image copies no source, so the directory of its ENTRYPOINT must be the
// mount target.
func TestDevImageBuildsFromTheMountedSource(t *testing.T) {
	compose, err := os.ReadFile("../../docker/docker-compose.dev.yml")
	if err != nil {
		t.Fatalf("reading compose file: %v", err)
	}
	dockerfile, err := os.ReadFile("../../docker/Dockerfile.mls-go-dev")
	if err != nil {
		t.Fatalf("reading Dockerfile: %v", err)
	}
	mount := ""
	for _, line := range strings.Split(string(compose), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "- ..:"); ok {
			mount = strings.TrimSpace(v)
		}
	}
	if mount == "" {
		t.Fatal("docker-compose.dev.yml does not mount the repository")
	}
	if !strings.Contains(string(dockerfile), "cd "+mount+"/interop/server ") {
		t.Errorf("Dockerfile.mls-go-dev does not build from %s/interop/server, where the repository is mounted", mount)
	}
	// Compare whole lines: a checkout with CRLF line endings must not make the check fail.
	workdir := false
	for _, line := range strings.Split(string(dockerfile), "\n") {
		if strings.TrimSpace(line) == "WORKDIR "+mount {
			workdir = true
		}
	}
	if !workdir {
		t.Errorf("Dockerfile.mls-go-dev WORKDIR is not the mount target %s", mount)
	}
}
