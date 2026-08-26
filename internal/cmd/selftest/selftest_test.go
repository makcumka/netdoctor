package selftest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/maxim/netdoctor/internal/i18n"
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

func TestSelftestRussianTextAndCanonicalJSON(t *testing.T) {
	ruCtx := i18n.WithLanguage(context.Background(), i18n.Russian)
	textCmd := NewCommand()
	var text bytes.Buffer
	textCmd.SetOut(&text)
	textCmd.SetErr(&text)
	textCmd.SetArgs([]string{"--interface", "netdoctor-interface-does-not-exist"})
	_ = textCmd.ExecuteContext(ruCtx)
	if !strings.Contains(text.String(), "САМОПРОВЕРКА ИЗМЕРЕНИЙ NETDOCTOR") || !strings.Contains(text.String(), "Интерфейс") {
		t.Fatalf("Russian selftest output missing localization: %s", text.String())
	}

	jsonCmd := NewCommand()
	var out bytes.Buffer
	jsonCmd.SetOut(&out)
	jsonCmd.SetErr(io.Discard)
	jsonCmd.SetArgs([]string{"--interface", "netdoctor-interface-does-not-exist", "--json"})
	_ = jsonCmd.ExecuteContext(ruCtx)
	var payload struct {
		Checks []struct{ Name, Message string } `json:"checks"`
	}
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.Checks) == 0 || payload.Checks[0].Name != "Interface" {
		t.Fatalf("JSON was localized instead of remaining canonical: %#v", payload.Checks)
	}
}
