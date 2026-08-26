package collectors

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSelfTestMark(t *testing.T) {
	if mark, err := parseSelfTestMark("0x2023"); err != nil || mark == nil || *mark != 0x2023 {
		t.Fatalf("valid mark rejected: mark=%v err=%v", mark, err)
	}
	if _, err := parseSelfTestMark("0"); err == nil {
		t.Fatal("zero mark must be rejected")
	}
	if mark, err := parseSelfTestMark(""); err != nil || mark != nil {
		t.Fatalf("empty mark should mean disabled: mark=%v err=%v", mark, err)
	}
}

func TestSelfTestWireGuardKeyValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wg.key")
	key := base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"
	if err := os.WriteFile(path, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateSelfTestWireGuardKey(path); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateSelfTestWireGuardKey(path); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("permissive key should be rejected: %v", err)
	}
}

func TestSelfTestInvalidInterface(t *testing.T) {
	if _, err := selfTestInterface("netdoctor-interface-does-not-exist"); err == nil {
		t.Fatal("invalid interface should be rejected")
	}
}

func TestRunSelfTestInvalidInterfaceIsNotReady(t *testing.T) {
	report := RunSelfTest(context.Background(), SelfTestOptions{Interface: "netdoctor-interface-does-not-exist"})
	if report.Ready {
		t.Fatalf("invalid requested interface must make selftest not ready: %#v", report)
	}
}
