package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The mobile library must not link SSH, desktop IPC or host execution code.
// go list needs no C toolchain, so this runs on every host.
func TestMobileDependencyGraphExcludesSSHAndDesktop(t *testing.T) {
	forbidden := []string{
		"golang.org/x/crypto/ssh",
		"github.com/MelonSmasher/noli-mesh-core/internal/sshhost",
		"github.com/MelonSmasher/noli-mesh-core/internal/desktop",
		"github.com/creack/pty",
		"github.com/pkg/sftp",
		"tailscale.com/ssh/tailssh",
	}
	for _, goos := range []string{"ios", "android"} {
		t.Run(goos, func(t *testing.T) {
			list := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "list", "-deps", ".")
			list.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=1")
			output, err := list.Output()
			if err != nil {
				t.Fatal(err)
			}
			deps := strings.Fields(string(output))
			present := map[string]bool{}
			for _, dep := range deps {
				present[dep] = true
			}
			for _, dep := range forbidden {
				if present[dep] || hasPrefixIn(deps, dep+"/") {
					t.Errorf("%s mobile ABI depends on %s", goos, dep)
				}
			}
			// Positive control: the graph is the real one.
			for _, dep := range []string{"github.com/MelonSmasher/noli-mesh-core/mesh", "tailscale.com/tsnet"} {
				if !present[dep] {
					t.Fatalf("%s graph lacks %s; go list did not resolve the ABI package", goos, dep)
				}
			}
			t.Logf("%s/arm64: %d packages", goos, len(deps))
			// The cgo ABI needs a mobile C toolchain (scripts/mobile); the Go
			// packages it wraps must still compile for the platform everywhere.
			build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "../../mesh", "../../internal/fdbridge")
			build.Env = append(os.Environ(), "GOOS="+goos, "GOARCH=arm64", "CGO_ENABLED=0")
			if output, err := build.CombinedOutput(); err != nil {
				t.Fatalf("mesh does not build for %s: %v\n%s", goos, err, output)
			}
		})
	}
	// Negative control: the desktop helper does link SSH.
	list := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "list", "-deps", "../../cmd/noli-mesh")
	list.Env = append(os.Environ(), "GOOS=darwin", "GOARCH=arm64")
	output, err := list.Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(output), "golang.org/x/crypto/ssh\n") {
		t.Fatal("negative control: desktop helper graph lacks x/crypto/ssh")
	}
}

func hasPrefixIn(values []string, prefix string) bool {
	for _, value := range values {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}
