package detection

import (
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/maxim/netdoctor/pkg/models"

	"golang.org/x/crypto/curve25519"
	wgdevice "golang.zx2c4.com/wireguard/device"
)

func TestAuthenticatedWireGuardControlSucceeds(t *testing.T) {
	const domain = "wg-control.test"
	clientPriv, clientPub := generateWireGuardKeyPair(t)
	serverPriv, serverPub := generateWireGuardKeyPair(t)

	cert, roots := integrationCertificate(t, []string{domain})
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := tcpLn.Addr().(*net.TCPAddr).Port
	https := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })}
	go func() {
		_ = https.Serve(tls.NewListener(tcpLn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = https.Shutdown(ctx)
	})

	serverTun := newDiagnosticDummyTUN()
	serverBind := newDiagnosticWireGuardBind(nil)
	serverDev := wgdevice.NewDevice(serverTun, serverBind, wgdevice.NewLogger(wgdevice.LogLevelSilent, ""))
	serverConfig := strings.Join([]string{
		"private_key=" + hex.EncodeToString(serverPriv[:]),
		fmt.Sprintf("listen_port=%d", port),
		"public_key=" + hex.EncodeToString(clientPub[:]),
		"",
	}, "\n")
	if err := serverDev.IpcSet(serverConfig); err != nil {
		t.Fatal(err)
	}
	if err := serverDev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(serverDev.Close)

	keyPath := filepath.Join(t.TempDir(), "wg.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(clientPriv[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	d := NewDPIDetector()
	d.TLSRootCAs = roots
	d.DirectTLSTimeout = 600 * time.Millisecond
	d.WireGuardPrivateKeyFile = keyPath
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	probe := d.probeWireGuardControl(ctx, &net.Dialer{Timeout: time.Second}, WireGuardControlInfo{
		Name: "local-wg", Endpoint: fmt.Sprintf("127.0.0.1:%d", port),
		ServerPublicKey: base64.StdEncoding.EncodeToString(serverPub[:]),
		BaselineTLSName: domain, BaselineTCPPort: port,
	})
	if !probe.BaselineOK || !probe.HandshakeOK || probe.Status != "OK" {
		t.Fatalf("authenticated WireGuard control failed: %#v", probe)
	}
	udpFlows := 0
	for _, flow := range d.ProbeFlows() {
		if flow.Protocol == "udp" && flow.ProbeKind == "wireguard" {
			udpFlows++
		}
	}
	if udpFlows != wireGuardProbeAttempts {
		t.Fatalf("WireGuard runtime UDP flows=%d want=%d flows=%#v", udpFlows, wireGuardProbeAttempts, d.ProbeFlows())
	}
}

func TestWireGuardDifferentialIsNotCalledBlanketCensorship(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{WireGuardProbes: []models.WireGuardProbe{
		{Name: "a", Endpoint: "192.0.2.1:51820", BaselineOK: true, Status: "NO_HANDSHAKE_RESPONSE"},
		{Name: "b", Endpoint: "198.51.100.1:51820", BaselineOK: true, Status: "NO_HANDSHAKE_RESPONSE"},
	}}
	d.analyzeWireGuard(&state)
	if !state.WireGuardProbeReliable || !state.WireGuardHandshakeImpairment {
		t.Fatalf("expected authenticated handshake differential: %#v", state)
	}
	if len(state.Evidence) == 0 || !strings.Contains(state.Evidence[0], "responder failure/misconfiguration") {
		t.Fatalf("evidence must preserve responder ambiguity: %v", state.Evidence)
	}
}

func TestWireGuardSuccessSuppressesImpairment(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{WireGuardProbes: []models.WireGuardProbe{
		{Name: "a", Endpoint: "192.0.2.1:51820", BaselineOK: true, HandshakeOK: true, Status: "OK"},
		{Name: "b", Endpoint: "198.51.100.1:51820", BaselineOK: true, HandshakeOK: true, Status: "OK"},
	}}
	d.analyzeWireGuard(&state)
	if !state.WireGuardProbeReliable || state.WireGuardHandshakeImpairment {
		t.Fatalf("successful authenticated controls must suppress impairment: %#v", state)
	}
}

func generateWireGuardKeyPair(t *testing.T) ([32]byte, [32]byte) {
	t.Helper()
	var priv, pub [32]byte
	if _, err := crand.Read(priv[:]); err != nil {
		t.Fatal(err)
	}
	pubBytes, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	copy(pub[:], pubBytes)
	return priv, pub
}
