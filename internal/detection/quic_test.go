package detection

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/maxim/netdoctor/pkg/models"
	"github.com/quic-go/quic-go/http3"
)

func TestQUICControlSucceedsWithLocalHTTP3(t *testing.T) {
	const (
		ip     = "127.0.0.20"
		domain = "quic-control.test"
	)
	cert, roots := integrationCertificate(t, []string{domain})
	port := startLocalHTTPSAndHTTP3(t, ip, cert)

	d := NewDPIDetector()
	d.TLSRootCAs = roots
	d.DirectTLSTimeout = 500 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	probe := d.probeQUICControl(ctx, &net.Dialer{Timeout: time.Second}, net.DefaultResolver, QUICControlInfo{
		Domain: domain, FallbackIP: ip, Resolve: false, Port: port,
	})
	if !probe.TCPHTTPSOK || !probe.HTTP3OK || probe.Status != "OK" {
		t.Fatalf("expected TCP/HTTPS and HTTP/3 success: %#v", probe)
	}
	udpFlows := 0
	for _, flow := range d.ProbeFlows() {
		if flow.Protocol == "udp" && flow.ProbeKind == "quic" {
			udpFlows++
		}
	}
	if udpFlows != quicProbeAttempts {
		t.Fatalf("QUIC runtime UDP flows=%d want=%d flows=%#v", udpFlows, quicProbeAttempts, d.ProbeFlows())
	}
}

func TestQUICInferenceRequiresIndependentControls(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{QUICProbes: []models.QUICProbe{
		{Domain: "a.test", ResolvedIP: "192.0.2.1", TCPHTTPSOK: true, Status: "QUIC_TRANSPORT_FAILURE", ErrorClass: "TIMEOUT"},
		{Domain: "b.test", ResolvedIP: "192.0.2.1", TCPHTTPSOK: true, Status: "QUIC_TRANSPORT_FAILURE", ErrorClass: "TIMEOUT"},
	}}
	d.analyzeQUIC(&state)
	if state.QUICProbeReliable || state.QUICRestricted {
		t.Fatalf("same destination IP must not be treated as independent QUIC controls: %#v", state)
	}
	if len(state.Warnings) == 0 {
		t.Fatal("expected independence warning")
	}
}

func TestQUICTransportFailureDifferential(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{QUICProbes: []models.QUICProbe{
		{Domain: "a.test", ResolvedIP: "192.0.2.1", TCPHTTPSOK: true, Status: "QUIC_TRANSPORT_FAILURE", ErrorClass: "TIMEOUT"},
		{Domain: "b.test", ResolvedIP: "198.51.100.1", TCPHTTPSOK: true, Status: "QUIC_TRANSPORT_FAILURE", ErrorClass: "REFUSED"},
	}}
	d.analyzeQUIC(&state)
	if !state.QUICProbeReliable || !state.QUICRestricted {
		t.Fatalf("expected reliable two-control QUIC transport impairment: %#v", state)
	}
}

func TestQUICProtocolErrorDoesNotBecomeTransportBlock(t *testing.T) {
	d := NewDPIDetector()
	state := models.DPIState{QUICProbes: []models.QUICProbe{
		{Domain: "a.test", ResolvedIP: "192.0.2.1", TCPHTTPSOK: true, Status: "PROTOCOL_ERROR", ErrorClass: "TLS_ERROR"},
		{Domain: "b.test", ResolvedIP: "198.51.100.1", TCPHTTPSOK: true, Status: "PROTOCOL_ERROR", ErrorClass: "PROTOCOL_ERROR"},
	}}
	d.analyzeQUIC(&state)
	if !state.QUICProbeReliable {
		t.Fatal("stable HTTPS baselines with independent controls should make the comparison usable")
	}
	if state.QUICRestricted {
		t.Fatal("HTTP/3 TLS/application errors are not transport blocking evidence")
	}
}

func startLocalHTTPSAndHTTP3(t *testing.T, ip string, cert tls.Certificate) int {
	t.Helper()
	tcpLn, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	port := tcpLn.Addr().(*net.TCPAddr).Port
	udpConn, err := net.ListenPacket("udp4", net.JoinHostPort(ip, itoa(port)))
	if err != nil {
		_ = tcpLn.Close()
		t.Fatal(err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusNoContent)
	})

	httpsServer := &http.Server{Handler: handler}
	tlsLn := tls.NewListener(tcpLn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	go func() { _ = httpsServer.Serve(tlsLn) }()

	h3Server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}},
		Handler:   handler,
	}
	go func() { _ = h3Server.Serve(udpConn) }()

	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = httpsServer.Shutdown(ctx)
		_ = h3Server.Shutdown(ctx)
		_ = udpConn.Close()
	})
	return port
}

func itoa(v int) string {
	return fmt.Sprint(v)
}
