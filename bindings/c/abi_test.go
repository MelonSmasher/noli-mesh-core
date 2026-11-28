package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/MelonSmasher/noli-mesh-core/mesh"
)

// buildArchive builds this package as a host c-archive, the same build mode as
// the iOS library.
func buildArchive(t *testing.T, race bool) string {
	t.Helper()
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no C compiler")
	}
	out := filepath.Join(t.TempDir(), "libnolimesh.a")
	args := []string{"build", "-buildmode=c-archive", "-trimpath", "-o", out}
	if race {
		args = append(args, "-race")
	}
	build := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), append(args, ".")...)
	build.Env = append(os.Environ(), "CGO_ENABLED=1")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("c-archive build failed: %v\n%s", err, output)
	}
	return out
}

// headerFunctions lists the functions the published header declares.
func headerFunctions(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile("noli_mesh.h")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, match := range regexp.MustCompile(`(?m)^(?:void|u?int32_t)\s+(noli_mesh_\w+)\(`).FindAllSubmatch(data, -1) {
		names = append(names, string(match[1]))
	}
	slices.Sort(names)
	return names
}

// Go's c-archive also carries the runtime's cgo entry points; nothing else
// may be a global text symbol.
var cgoSupport = regexp.MustCompile(`^(_?_cgo_|_cgoexp_|x_cgo_|crosscall[12]$|fatalf$|threadentry$)`)

func TestArchiveExportsOnlyTheHeader(t *testing.T) {
	// The shipped build mode; a race archive also exports the TSan runtime.
	archive := buildArchive(t, false)
	output, err := exec.Command("nm", "-g", archive).Output()
	if err != nil {
		t.Skip("nm unavailable", err)
	}
	var exported []string
	scanner := bufio.NewScanner(bytes.NewReader(output))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 3 || fields[1] != "T" {
			continue
		}
		name := fields[2]
		if runtime.GOOS == "darwin" {
			name = strings.TrimPrefix(name, "_")
		}
		if strings.HasPrefix(name, "noli_mesh_") {
			exported = append(exported, name)
		} else if !strings.Contains(name, ".") && !cgoSupport.MatchString(name) {
			t.Errorf("unexpected global C symbol %q", name)
		}
	}
	slices.Sort(exported)
	exported = slices.Compact(exported)
	declared := headerFunctions(t)
	if len(declared) < 18 || !slices.Equal(exported, declared) {
		t.Fatalf("exports %v\nheader  %v", exported, declared)
	}
}

func TestCHarnessExercisesEveryExport(t *testing.T) {
	// A race archive linked into a plain C program cannot map ThreadSanitizer's
	// shadow memory in the Linux CI container ("failed to allocate ... errno
	// 12"), so only macOS runs the native harness race-instrumented.
	archive := buildArchive(t, raceEnabled && runtime.GOOS == "darwin")
	work := t.TempDir()
	harness := filepath.Join(work, "abi_harness")
	args := []string{"-std=c11", "-Wall", "-Werror", "-I.", "-o", harness, filepath.Join("testdata", "abi_harness.c"), archive, "-pthread"}
	if runtime.GOOS == "darwin" {
		args = append(args, "-framework", "CoreFoundation", "-framework", "Security", "-lresolv")
	}
	if output, err := exec.Command("cc", args...).CombinedOutput(); err != nil {
		t.Fatalf("harness build failed: %v\n%s", err, output)
	}
	// Every export the harness calls must exist in the header list, and every
	// header function must be called at least once.
	source, err := os.ReadFile(filepath.Join("testdata", "abi_harness.c"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range headerFunctions(t) {
		if !bytes.Contains(source, []byte(name+"(")) {
			t.Errorf("harness never calls %s", name)
		}
	}
	scratch, err := os.MkdirTemp("", "noli-mesh-abi-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(scratch) })
	run := []string{scratch}
	if os.Getenv("NOLI_MESH_ABI_LIVE") == "1" {
		run = append(run, "--live")
	}
	cmd := exec.Command(harness, run...)
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatalf("harness failed: %v", err)
	}
}

// A server's refusal has its own terminal code; everything a retry can fix
// (an unreachable, stopping or not-yet-ready server) keeps NOLI_MESH_E_UNAVAILABLE.
func TestDenialHasItsOwnCode(t *testing.T) {
	data, err := os.ReadFile("noli_mesh.h")
	if err != nil {
		t.Fatal(err)
	}
	declared := map[string]int{}
	seen := map[int]string{}
	for _, match := range regexp.MustCompile(`(?m)^#define (NOLI_MESH_E_\w+) \((-\d+)\)$`).FindAllSubmatch(data, -1) {
		value, _ := strconv.Atoi(string(match[2]))
		if other, dup := seen[value]; dup {
			t.Fatalf("%s and %s share %d", match[1], other, value)
		}
		declared[string(match[1])], seen[value] = value, string(match[1])
	}
	if declared["NOLI_MESH_E_DENIED"] != int(codeDenied) || declared["NOLI_MESH_E_UNAVAILABLE"] != int(codeUnavailable) {
		t.Fatalf("header codes %v differ from the boundary's", declared)
	}
	for _, denied := range []error{mesh.ErrDenied, fmt.Errorf("dial: %w", mesh.ErrDenied)} {
		if got := codeOf(denied, codeUnavailable); got != codeDenied {
			t.Fatalf("%v: code %d, want %d", denied, got, codeDenied)
		}
	}
	for _, retryable := range []error{mesh.ErrServerNotReady, errors.New("peer did not open the RPC connection or is offline")} {
		if got := codeOf(retryable, codeUnavailable); got != codeUnavailable {
			t.Fatalf("%v: code %d, want %d", retryable, got, codeUnavailable)
		}
	}
}
