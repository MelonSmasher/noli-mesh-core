# Changelog

## 0.1.0

Initial public release of Noli Mesh Core on GitHub.

- Shared authenticated identity, directional pairing with host-selected roles, revocation, protected mobile state and userspace Tailscale networking.
- Desktop helpers for macOS arm64/amd64, Linux amd64/arm64 and Windows amd64, with private IPC and Unix SSH execution.
- Mobile C ABI 1 with protected state, lifecycle/network hooks, status streams, terminal server-denial reporting and goroutine diagnostics; unsigned iOS XCFramework and Android 16 KiB-aligned AAR packages.
- Desktop IPC, mesh wire, state and release manifest schema 1. Development-state migration paths are removed.
- GitHub Actions verification and complete GitHub Releases with source/contract manifests, SHA-256 integrity records, SPDX SBOMs and dependency notices.
