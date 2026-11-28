package main

import (
	"errors"
	"strings"
	"testing"
)

func TestParseNetworkIsStrict(t *testing.T) {
	n, err := parseNetwork([]byte(`{"interfaces":[{"name":"wlan0","index":30,"mtu":1500,"up":true,"broadcast":true,"loopback":false,"point_to_point":false,"multicast":true,"addrs":["192.168.1.5/24","2001:db8::5/64"]}],"default_interface":"wlan0","gateway":"192.168.1.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	in := n.Interfaces[0]
	if len(n.Interfaces) != 1 || in.Name != "wlan0" || in.Index != 30 || in.MTU != 1500 || !in.Up || !in.Broadcast || in.Loopback || !in.Multicast ||
		len(in.Addrs) != 2 || in.Addrs[1].String() != "2001:db8::5/64" || n.DefaultInterface != "wlan0" || n.Gateway != "192.168.1.1" {
		t.Fatalf("report not carried faithfully: %+v", n)
	}
	// Absent or null means "not supplied" (iOS); [] means "no interfaces".
	for _, input := range []string{`{}`, `{"interfaces":null,"default_interface":"en0"}`} {
		if n, err := parseNetwork([]byte(input)); err != nil || n.Interfaces != nil {
			t.Fatalf("%s: %+v %v", input, n, err)
		}
	}
	if n, err := parseNetwork([]byte(`{"interfaces":[]}`)); err != nil || n.Interfaces == nil || len(n.Interfaces) != 0 {
		t.Fatalf("empty list lost: %+v %v", n, err)
	}
	// Loopback's real MTU (65536) passes through the JSON boundary intact.
	if n, err := parseNetwork([]byte(`{"interfaces":[{"name":"lo","index":1,"mtu":65536,"up":true,"loopback":true,"addrs":["127.0.0.1/8"]}]}`)); err != nil || n.Interfaces[0].MTU != 65536 {
		t.Fatalf("loopback MTU lost: %+v %v", n, err)
	}
	for name, input := range map[string]string{
		"not json":      `{`,
		"not an object": `[]`,
		"unknown field": `{"interfaces":[],"vpn":true}`,
		"unknown iface": `{"interfaces":[{"name":"a","index":1,"tun":true}]}`,
		"trailing data": `{} {}`,
		"bare address":  `{"interfaces":[{"name":"a","index":1,"addrs":["192.168.1.2"]}]}`,
		"zoned address": `{"interfaces":[{"name":"a","index":1,"addrs":["fe80::1%wlan0/64"]}]}`,
		"wrong type":    `{"interfaces":[{"name":"a","index":"1"}]}`,
		"too large":     `{"default_interface":"` + strings.Repeat("a", maxNetworkJSON) + `"}`,
	} {
		_, err := parseNetwork([]byte(input))
		var boundary abiError
		if !errors.As(err, &boundary) || boundary.code != codeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
}
