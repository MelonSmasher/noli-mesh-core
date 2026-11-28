//go:build !android

package mesh

// iOS, macOS, Linux and other desktops enumerate interfaces and read the
// default route from the OS routing table themselves. A report may only be
// empty; Node.SetNetwork then makes a running node's monitor re-read the
// network now (iOS calls it from NWPathMonitor).
//
// The pinned Darwin override netmon.UpdateLastKnownDefaultRouteInterface
// (defaultroute_darwin.go) is deliberately not used: in v1.102.5 it ignores
// "", so a lost default route can never clear an earlier override, and
// OSDefaultRoute keeps reporting that interface while it is still up with an
// address. It exists for Network Extensions, whose routing table shows the
// tunnel; an app without a packet tunnel sees the real routing table.
var platform networkPlatform
