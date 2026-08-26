package selftest

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestSelftestCommandInvalidInterfaceReturnsStructuredFailure(t *testing.T) {
	cmd := NewCommand()
	var out, errOut bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs([]string{"--interface", "netdoctor-interface-does-not-exist", "--json"})
	err := cmd.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "measurement selftest failed") {
		t.Fatalf("expected selftest failure, got %v", err)
	}
	var payload struct {
		Ready  bool                                     `json:"ready"`
		Checks []struct{ Name, Status, Message string } `json:"checks"`
	}
	if jsonErr := json.Unmarshal(out.Bytes(), &payload); jsonErr != nil {
		t.Fatalf("selftest did not emit valid JSON: %v\nstdout=%s\nstderr=%s", jsonErr, out.String(), errOut.String())
	}
	if strings.Contains(errOut.String(), "Usage:") {
		t.Fatalf("runtime NOT READY should not dump CLI usage: %s", errOut.String())
	}
	if payload.Ready {
		t.Fatalf("invalid interface reported ready: %#v", payload)
	}
	found := false
	for _, check := range payload.Checks {
		if check.Name == "Interface" && check.Status == "ERROR" {
			found = true
		}
	}
	if !found {
		t.Fatalf("interface ERROR missing: %#v", payload.Checks)
	}
}

func TestSelftestCommandExposesOnlyValidationFlags(t *testing.T) {
	cmd := NewCommand()
	for _, name := range []string{"interface", "json", "probe-manifest", "socket-mark", "wireguard-private-key-file", "timeout"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Fatalf("missing flag %q", name)
		}
	}
	for _, name := range []string{"fix", "dry-run", "pcap-out"} {
		if cmd.Flags().Lookup(name) != nil {
			t.Fatalf("selftest unexpectedly exposes %q", name)
		}
	}
}
