package detection

import (
	"testing"

	"github.com/maxim/netdoctor/pkg/models"
)

func TestVPNDetectorPolicyRoutingIsNotCalledFullTunnel(t *testing.T) {
	state := &models.NetworkState{
		Interfaces: map[string]interface{}{"parsed": map[string][]string{"wlo1": {"192.168.1.10/24"}, "tun0": {"10.0.0.1/30"}}},
		Routes:     []interface{}{"default via 192.168.1.1 dev wlo1", "10.0.0.0/30 dev tun0"},
		Routing:    models.RoutingState{PolicyRouting: true},
		Metadata:   map[string]string{"ip_route_all": "default dev tun0 table 2022\n10.0.0.0/30 dev tun0"},
	}
	got := NewVPNDetector().Detect(state)
	if got.Mode != "Policy/Unknown" || got.DefaultRouteViaVPN {
		t.Fatalf("policy-routed TUN must not be asserted as full tunnel: %#v", got)
	}
}

func TestVPNDetectorMainDefaultDevTunIsFull(t *testing.T) {
	state := &models.NetworkState{
		Interfaces: map[string]interface{}{"parsed": map[string][]string{"tun0": {"10.0.0.1/30"}}},
		Routes:     []interface{}{"default dev tun0"},
		Metadata:   map[string]string{},
	}
	got := NewVPNDetector().Detect(state)
	if got.Mode != "Full" || !got.DefaultRouteViaVPN || got.SplitTunnel {
		t.Fatalf("main default dev tun0 should be full tunnel: %#v", got)
	}
}

func TestVPNDetectorFindsIPv6OnlyTun(t *testing.T) {
	state := &models.NetworkState{
		Interfaces: map[string]interface{}{
			"parsed":      map[string][]string{},
			"parsed_ipv6": map[string][]string{"tun6": {"fd00::1/64"}},
			"link_up":     map[string]bool{"tun6": true},
		},
		Routes: []interface{}{"default dev tun6"}, Metadata: map[string]string{},
	}
	got := NewVPNDetector().Detect(state)
	if !got.IsActive || len(got.Interfaces) != 1 || got.Interfaces[0] != "tun6" || got.Mode != "Full" {
		t.Fatalf("IPv6-only tun not detected correctly: %#v", got)
	}
}

func TestVPNDetectorFindsAddresslessTunInterface(t *testing.T) {
	state := &models.NetworkState{Interfaces: map[string]interface{}{"link_up": map[string]bool{"tun0": true}}, Metadata: map[string]string{}}
	got := NewVPNDetector().Detect(state)
	if !got.IsActive || got.Mode != "InterfaceOnly/Unknown" {
		t.Fatalf("addressless tun should be detected conservatively: %#v", got)
	}
}

func TestVPNDetectorIPv6DefaultTunIsFull(t *testing.T) {
	state := &models.NetworkState{
		Interfaces: map[string]interface{}{"parsed_ipv6": map[string][]string{"tun6": {"fd00::1/64"}}, "link_up": map[string]bool{"tun6": true}},
		Routes:     []interface{}{}, Metadata: map[string]string{"ip6_route": "default dev tun6\n"},
	}
	got := NewVPNDetector().Detect(state)
	if got.Mode != "Full" || !got.DefaultRouteViaVPN {
		t.Fatalf("IPv6 main default via TUN should be Full: %#v", got)
	}
}
