package detection

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDetectActiveLoopbackDifferential(t *testing.T) {
	const (
		filteredIP = "127.0.0.2"
		altAIP     = "127.0.0.3"
		altBIP     = "127.0.0.4"
		dnsAIP     = "127.0.0.5"
		dnsBIP     = "127.0.0.6"
	)
	controls := []string{"control1.test", "control2.test"}
	suspected := []string{"suspected1.test", "suspected2.test", "suspected3.test"}
	allNames := append(append([]string{}, controls...), suspected...)
	cert, roots := integrationCertificate(t, allNames)

	tlsListeners, tlsPort := listenSharedTCP(t, []string{filteredIP, altAIP, altBIP}, 0)
	httpListeners, httpPort := listenSharedTCP(t, []string{filteredIP, altAIP, altBIP}, 0)
	dnsTCPListeners, dnsPort := listenSharedTCP(t, []string{dnsAIP, dnsBIP}, 0)
	dnsUDPConns := listenSharedUDP(t, []string{dnsAIP, dnsBIP}, dnsPort)

	var wg sync.WaitGroup
	for i, ln := range tlsListeners {
		filtered := i == 0
		serveIntegrationTLS(t, &wg, ln, cert, suspected, filtered)
	}
	for _, ln := range httpListeners {
		serveAcceptClose(&wg, ln)
	}
	for _, ln := range dnsTCPListeners {
		serveIntegrationDNSTCP(&wg, ln)
	}
	for _, conn := range dnsUDPConns {
		serveIntegrationDNSUDP(&wg, conn)
	}
	t.Cleanup(func() {
		for _, ln := range tlsListeners {
			_ = ln.Close()
		}
		for _, ln := range httpListeners {
			_ = ln.Close()
		}
		for _, ln := range dnsTCPListeners {
			_ = ln.Close()
		}
		for _, conn := range dnsUDPConns {
			_ = conn.Close()
		}
		wg.Wait()
	})

	d := &DPIDetector{
		SNITargets:          []TargetInfo{{IP: altAIP, Name: "Alt-A"}, {IP: altBIP, Name: "Alt-B"}},
		ReachabilityTargets: []TargetInfo{{IP: filteredIP, Name: "Filtered"}},
		DirectTargets: []DirectTargetInfo{
			{Domain: suspected[0], Family: "s-a", FallbackIP: filteredIP, Resolve: false, Suspected: true},
			{Domain: suspected[1], Family: "s-b", FallbackIP: filteredIP, Resolve: false, Suspected: true},
			{Domain: suspected[2], Family: "s-c", FallbackIP: filteredIP, Resolve: false, Suspected: true},
			{Domain: controls[0], Family: "c-a", FallbackIP: filteredIP, Resolve: false, Suspected: false},
			{Domain: controls[1], Family: "c-b", FallbackIP: filteredIP, Resolve: false, Suspected: false},
		},
		ControlSNIs: controls, SuspectedSNIs: suspected,
		DNSControls: []TargetInfo{{IP: dnsAIP, Name: "DNS-A"}, {IP: dnsBIP, Name: "DNS-B"}},
		TLSPort:     tlsPort, HTTPPort: httpPort, DNSPort: dnsPort,
		TLSRootCAs: roots, DirectTLSTimeout: 120 * time.Millisecond, SNITLSTimeout: 120 * time.Millisecond,
	}
	d.TestSNIs = append(append([]string{}, d.ControlSNIs...), d.SuspectedSNIs...)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state := d.Detect(ctx, &net.Dialer{Timeout: 500 * time.Millisecond}, net.DefaultResolver, "system_dns", "")

	if !state.ContextualTLSInterference {
		t.Fatalf("expected destination-context TLS interference, evidence=%v direct=%#v", state.Evidence, state.DirectProbes)
	}
	if state.SNIBlocking {
		t.Fatalf("alternate-destination suspected SNIs all succeed, so global SNI-only signal must be false: %#v", state.SNIResults)
	}
	if state.L4UDPRestricted {
		t.Fatalf("valid UDP DNS controls succeed: %#v", state.PortProbes)
	}
	if !state.UDPProbeReliable {
		t.Fatalf("valid UDP/TCP DNS controls should be reliable: %#v", state.PortProbes)
	}
	if state.DNSAnswerInterference {
		t.Fatal("resolve=false test targets must not produce DNS-answer interference")
	}
	if state.SelectiveIPFiltering {
		t.Fatal("filtered endpoint is TCP reachable; only its TLS behavior is differential")
	}
	if state.FilterLevel != "TLS_INTERFERENCE" {
		t.Fatalf("filter level=%s", state.FilterLevel)
	}
	for _, probe := range state.DirectProbes {
		if strings.HasPrefix(probe.Domain, "control") && !probe.HTTPCompleted {
			t.Fatalf("control probe did not complete HTTP: %#v", probe)
		}
	}
}

func integrationCertificate(t *testing.T, names []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "netdoctor-test-ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(crand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	serverDER, err := x509.CreateCertificate(crand.Reader, serverTmpl, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{serverDER, caDER}, PrivateKey: serverKey}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return cert, roots
}

func listenSharedTCP(t *testing.T, ips []string, port int) ([]net.Listener, int) {
	t.Helper()
	var listeners []net.Listener
	for i, ip := range ips {
		p := port
		if i == 0 && p == 0 {
			ln, err := net.Listen("tcp4", net.JoinHostPort(ip, "0"))
			if err != nil {
				t.Fatal(err)
			}
			p = ln.Addr().(*net.TCPAddr).Port
			port = p
			listeners = append(listeners, ln)
			continue
		}
		ln, err := net.Listen("tcp4", net.JoinHostPort(ip, fmt.Sprint(p)))
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, ln)
	}
	return listeners, port
}

func listenSharedUDP(t *testing.T, ips []string, port int) []*net.UDPConn {
	t.Helper()
	var conns []*net.UDPConn
	for _, ip := range ips {
		addr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(ip, fmt.Sprint(port)))
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.ListenUDP("udp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
	}
	return conns
}

func serveIntegrationTLS(t *testing.T, wg *sync.WaitGroup, ln net.Listener, cert tls.Certificate, suspected []string, filtered bool) {
	t.Helper()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
				if filtered {
					cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
						for _, name := range suspected {
							if hello.ServerName == name {
								time.Sleep(250 * time.Millisecond)
								break
							}
						}
						return nil, nil
					}
				}
				tlsConn := tls.Server(c, cfg)
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				_ = tlsConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				_, _ = bufio.NewReader(tlsConn).ReadString('\n')
				_, _ = tlsConn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"))
			}(conn)
		}
	}()
}

func serveAcceptClose(wg *sync.WaitGroup, ln net.Listener) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
}

func serveIntegrationDNSUDP(wg *sync.WaitGroup, conn *net.UDPConn) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 12 {
				response := append([]byte(nil), buf[:n]...)
				response[2] |= 0x80 // QR=response
				_, _ = conn.WriteToUDP(response, addr)
			}
		}
	}()
}

func serveIntegrationDNSTCP(wg *sync.WaitGroup, ln net.Listener) {
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				var size [2]byte
				if _, err := conn.Read(size[:]); err != nil {
					return
				}
				n := int(binary.BigEndian.Uint16(size[:]))
				if n < 12 || n > 65535 {
					return
				}
				q := make([]byte, n)
				if _, err := conn.Read(q); err != nil {
					return
				}
				q[2] |= 0x80 // QR=response
				var frame [2]byte
				binary.BigEndian.PutUint16(frame[:], uint16(len(q)))
				_, _ = conn.Write(frame[:])
				_, _ = conn.Write(q)
			}(c)
		}
	}()
}
