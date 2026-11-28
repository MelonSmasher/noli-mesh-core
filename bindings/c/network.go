package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"

	"github.com/MelonSmasher/noli-mesh-core/mesh"
)

const maxNetworkJSON = 256 << 10

// networkReport is the JSON of noli_mesh_set_network (see noli_mesh.h).
type networkReport struct {
	Interfaces       []networkInterface `json:"interfaces"`
	DefaultInterface string             `json:"default_interface"`
	Gateway          string             `json:"gateway"`
}

type networkInterface struct {
	Name         string   `json:"name"`
	Index        int      `json:"index"`
	MTU          int      `json:"mtu"`
	Up           bool     `json:"up"`
	Broadcast    bool     `json:"broadcast"`
	Loopback     bool     `json:"loopback"`
	PointToPoint bool     `json:"point_to_point"`
	Multicast    bool     `json:"multicast"`
	Addrs        []string `json:"addrs"`
}

// parseNetwork decodes the report strictly; the core validates it against the
// platform. A null or absent "interfaces" stays nil; [] is an empty list.
func parseNetwork(data []byte) (mesh.Network, error) {
	if len(data) > maxNetworkJSON {
		return mesh.Network{}, invalid("network report is too large")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var report networkReport
	if decoder.Decode(&report) != nil {
		return mesh.Network{}, invalid("network report must be a JSON object with known fields")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return mesh.Network{}, invalid("network report has trailing data")
	}
	n := mesh.Network{DefaultInterface: report.DefaultInterface, Gateway: report.Gateway}
	if report.Interfaces != nil {
		n.Interfaces = make([]mesh.NetworkInterface, 0, len(report.Interfaces))
	}
	for _, in := range report.Interfaces {
		out := mesh.NetworkInterface{Name: in.Name, Index: in.Index, MTU: in.MTU, Up: in.Up, Broadcast: in.Broadcast,
			Loopback: in.Loopback, PointToPoint: in.PointToPoint, Multicast: in.Multicast}
		for _, value := range in.Addrs {
			prefix, err := netip.ParsePrefix(value)
			if err != nil {
				return mesh.Network{}, invalid("interface address must be an IP prefix such as 192.168.1.5/24")
			}
			out.Addrs = append(out.Addrs, prefix)
		}
		n.Interfaces = append(n.Interfaces, out)
	}
	return n, nil
}
