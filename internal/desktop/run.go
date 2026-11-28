package desktop

import (
	"errors"
	"flag"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/MelonSmasher/noli-mesh-core/mesh"
)

// Run serves the desktop helper using its original CLI and supervisor contract.
func Run(args []string) error {
	if len(args) == 0 || args[0] != "serve" {
		return errors.New("usage: noli-mesh serve --state-dir DIR --control SOCKET --ingress SOCKET --name NAME --owner-stdin")
	}
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	stateDir := flags.String("state-dir", "", "persistent private mesh directory")
	control := flags.String("control", "", "private control Unix socket")
	ingress := flags.String("ingress", "", "dedicated Rust mesh ingress Unix socket")
	name := flags.String("name", "Noli", "peer display name")
	ownerStdin := flags.Bool("owner-stdin", false, "stop when supervisor closes stdin")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || *stateDir == "" || *control == "" || *ingress == "" {
		return errors.New("invalid helper arguments")
	}
	if filepath.Clean(*control) == filepath.Clean(*ingress) {
		return errors.New("control and ingress must be distinct")
	}
	// This standalone helper exclusively uses interactive enrollment. Never let
	// the supervising process's unrelated Tailscale credentials, control URL or
	// tsnet force-login toggles cause implicit enrollment or identity changes.
	for _, key := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE", "TSNET_FORCE_LOGIN", "TS_CONTROL_URL", "TS_EXTRA_ARGS"} {
		os.Unsetenv(key)
	}
	// Unix: socket creation must not have a mode-0777 exposure window.
	// Windows: refuse an elevated token.
	if err := secureProcess(); err != nil {
		return err
	}
	helper, err := mesh.Open(*stateDir, *name, NewHost(*ingress))
	if err != nil {
		return err
	}
	defer helper.Close()
	listener, err := listenControl(*control)
	if err != nil {
		return err
	}
	defer listener.Close()
	if helper.Status().Enabled {
		if err := helper.Enable(false); err != nil {
			return err
		}
	}
	stopped := make(chan error, 1)
	go func() { stopped <- ServeControl(helper, listener) }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(signals)
	ownerGone := make(chan struct{})
	if *ownerStdin {
		go func() { io.Copy(io.Discard, os.Stdin); close(ownerGone) }()
	}
	select {
	case <-signals:
		return nil
	case <-ownerGone:
		return nil
	case <-stopped:
		return errors.New("control listener stopped")
	}
}
