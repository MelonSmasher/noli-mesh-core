package mesh

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

// SSH routes check the incoming grant first, then whether this platform can
// execute SSH at all. Windows answers a granted controller 501, which it maps to
// ErrSSHUnsupported; other platforms reach the host checks (503 without a host).
// This test drives the handlers directly, so it also runs on Windows, where the
// rest of this package's suite (built on the Unix-socket control harness) does not.
func TestSSHRoutesRefuseByGrantThenPlatform(t *testing.T) {
	_, der, err := makeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spki := cert.RawSubjectPublicKeyInfo
	r := &networkRun{}
	h := &Node{state: "online", run: r, disk: diskState{Enabled: true, Incoming: map[string]incomingGrant{}}}
	routes := map[string]func(*networkRun, http.ResponseWriter, *http.Request){
		"/v1/ssh-info": h.acceptSSHInfo,
		"/v1/ssh":      h.acceptSSH,
	}
	call := func(path string) *httptest.ResponseRecorder {
		method := http.MethodGet
		if path == "/v1/ssh" {
			method = http.MethodConnect
		}
		req := httptest.NewRequest(method, path, nil)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		recorder := httptest.NewRecorder()
		routes[path](r, recorder, req)
		return recorder
	}
	for path := range routes {
		if got := call(path).Code; got != http.StatusForbidden {
			t.Fatalf("%s without a grant: status %d, want 403", path, got)
		}
	}
	h.disk.Incoming[fingerprint(spki)] = incomingGrant{SPKI: spki}
	want := http.StatusServiceUnavailable
	if !sshExecution {
		want = http.StatusNotImplemented
	}
	for path := range routes {
		recorder := call(path)
		if recorder.Code != want {
			t.Fatalf("%s with a grant: status %d, want %d", path, recorder.Code, want)
		}
		if !sshExecution && recorder.Body.String() != errSSHExecutionUnavailable+"\n" {
			t.Fatalf("%s: body %q", path, recorder.Body.String())
		}
	}
}

// 403 means only "this key has no grant": controllers report it as ErrDenied
// and stop retrying. A granted controller reaching a run that ended or a node
// that is not online (a race with serveMesh's own check) gets a transient 503.
func TestGrantedRoutesAnswer503NotForbiddenWhileOffline(t *testing.T) {
	_, der, err := makeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spki := cert.RawSubjectPublicKeyInfo
	current, ended := &networkRun{}, &networkRun{}
	h := &Node{state: "online", run: current, disk: diskState{Enabled: true, Incoming: map[string]incomingGrant{}}}
	routes := map[string]func(*networkRun, http.ResponseWriter, *http.Request){
		"/v1/rpc":      h.acceptTunnel,
		"/v1/ssh-info": h.acceptSSHInfo,
		"/v1/ssh":      h.acceptSSH,
	}
	call := func(path string, r *networkRun) int {
		method := http.MethodConnect
		if path == "/v1/ssh-info" {
			method = http.MethodGet
		}
		req := httptest.NewRequest(method, path, nil)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		recorder := httptest.NewRecorder()
		routes[path](r, recorder, req)
		return recorder.Code
	}
	for path := range routes {
		if got := call(path, ended); got != http.StatusForbidden {
			t.Fatalf("%s without a grant on an ended run: status %d, want 403", path, got)
		}
	}
	h.disk.Incoming[fingerprint(spki)] = incomingGrant{SPKI: spki}
	for path := range routes {
		if got := call(path, ended); got != http.StatusServiceUnavailable {
			t.Fatalf("%s with a grant on an ended run: status %d, want 503", path, got)
		}
	}
	h.state = "starting"
	for path := range routes {
		if got := call(path, current); got != http.StatusServiceUnavailable {
			t.Fatalf("%s with a grant while starting: status %d, want 503", path, got)
		}
	}
}

// A chat-only grant (RoleControlNoSSH) gets sshRoleRefusal from both SSH routes,
// online or not, on every platform: never 403, which controllers read as "no
// grant, pair again". A control grant never gets it.
func TestSSHRoutesRefuseChatOnlyRoleWithoutForbidden(t *testing.T) {
	_, der, err := makeIdentity()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spki := cert.RawSubjectPublicKeyInfo
	current, ended := &networkRun{}, &networkRun{}
	h := &Node{state: "online", run: current, disk: diskState{Enabled: true, Incoming: map[string]incomingGrant{}}}
	routes := map[string]func(*networkRun, http.ResponseWriter, *http.Request){
		"/v1/ssh-info": h.acceptSSHInfo,
		"/v1/ssh":      h.acceptSSH,
	}
	call := func(path string, r *networkRun) int {
		method := http.MethodGet
		if path == "/v1/ssh" {
			method = http.MethodConnect
		}
		req := httptest.NewRequest(method, path, nil)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}
		recorder := httptest.NewRecorder()
		routes[path](r, recorder, req)
		return recorder.Code
	}
	if sshRoleRefusal == http.StatusForbidden {
		t.Fatal("the role refusal must differ from 403")
	}
	h.disk.Incoming[fingerprint(spki)] = incomingGrant{Controller: Controller{Role: RoleControlNoSSH}, SPKI: spki}
	for path := range routes {
		for _, r := range []*networkRun{current, ended} {
			if got := call(path, r); got != sshRoleRefusal {
				t.Fatalf("%s for a chat-only grant: status %d, want %d", path, got, sshRoleRefusal)
			}
		}
	}
	for _, role := range []string{RoleControl, RoleControlFleetSync} {
		h.disk.Incoming[fingerprint(spki)] = incomingGrant{Controller: Controller{Role: role}, SPKI: spki}
		for path := range routes {
			if got := call(path, current); got == sshRoleRefusal || got == http.StatusForbidden {
				t.Fatalf("%s for a %s grant: status %d", path, role, got)
			}
		}
	}
}
