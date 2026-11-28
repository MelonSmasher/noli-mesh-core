package mesh

import "tailscale.com/net/netmon"

// Android denies apps the netlink calls behind Go's net.Interfaces (SDK 30+),
// so the pinned netmon reads interfaces from the app (upstream state.go
// RegisterInterfaceGetter) and takes the default route and gateway from
// LinkProperties (interfaces_android.go). The getter is registered here, at
// package initialization, so it precedes every tsnet start in the process;
// RegisterInterfaceGetter is an unsynchronized global and is never changed
// afterwards. Its netmon polls only every 10 minutes on Android: prompt
// roaming needs Node.SetNetwork's kick.
var platform = networkPlatform{
	hostInterfaces: true,
	gateway:        true,
	defaultRoute: func(ifName, gateway string) {
		netmon.UpdateLastKnownDefaultRouteInterface(ifName)
		netmon.UpdateLastKnownDefaultGateway(gateway)
	},
}

func init() { netmon.RegisterInterfaceGetter(reportedInterfaces) }
