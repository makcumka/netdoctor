package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func main() {
	if len(os.Args) < 5 {
		fmt.Fprintln(os.Stderr, "usage: h3server CERT KEY PORT IP...")
		os.Exit(2)
	}
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	port := os.Args[3]
	ips := os.Args[4:]
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusNoContent)
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	type pair struct {
		https *http.Server
		h3    *http3.Server
		udp   net.PacketConn
	}
	var servers []pair
	for _, ip := range ips {
		addr := net.JoinHostPort(strings.TrimSpace(ip), port)
		tcpLn, err := net.Listen("tcp4", addr)
		if err != nil {
			panic(err)
		}
		udp, err := net.ListenPacket("udp4", addr)
		if err != nil {
			_ = tcpLn.Close()
			panic(err)
		}
		https := &http.Server{Handler: handler}
		tlsLn := tls.NewListener(tcpLn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		go func() { _ = https.Serve(tlsLn) }()
		h3 := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, NextProtos: []string{http3.NextProtoH3}}, Handler: handler}
		go func() { _ = h3.Serve(udp) }()
		servers = append(servers, pair{https: https, h3: h3, udp: udp})
	}
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.https.Shutdown(shutdownCtx)
		_ = s.h3.Shutdown(shutdownCtx)
		_ = s.udp.Close()
	}
}
