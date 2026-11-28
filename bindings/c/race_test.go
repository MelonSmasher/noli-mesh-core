//go:build race

package main

// Under go test -race on macOS, the archive the C harness links is
// race-instrumented too, so native threads racing close are checked by the
// race detector.
const raceEnabled = true
