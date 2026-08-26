package detection

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestProbeFlowRegistryTracksActualTCPFourTupleAndCloseTime(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()

	started := time.Now().Add(-time.Millisecond)
	client, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	defer server.Close()

	r := newProbeFlowRegistry()
	done := r.trackTCP("direct", "example.test", client, started)
	flows := r.snapshot()
	if len(flows) != 1 {
		t.Fatalf("flows=%#v", flows)
	}
	f := flows[0]
	local := client.LocalAddr().(*net.TCPAddr)
	remote := client.RemoteAddr().(*net.TCPAddr)
	if f.ProbeKind != "direct" || f.ProbeLabel != "example.test" || !strings.HasPrefix(f.ProbeID, "direct-") {
		t.Fatalf("bad identity: %#v", f)
	}
	if f.LocalIP != local.IP.String() || f.LocalPort != uint16(local.Port) || f.RemoteIP != remote.IP.String() || f.RemotePort != uint16(remote.Port) {
		t.Fatalf("registry tuple does not match net.Conn: flow=%#v local=%v remote=%v", f, local, remote)
	}
	if f.EndedAt != "" {
		t.Fatalf("active flow already ended: %#v", f)
	}

	_ = client.Close()
	done()
	flows = r.snapshot()
	if flows[0].EndedAt == "" {
		t.Fatalf("flow close time not recorded: %#v", flows[0])
	}
	if _, err := time.Parse(time.RFC3339Nano, flows[0].StartedAt); err != nil {
		t.Fatalf("bad start time: %v", err)
	}
	if _, err := time.Parse(time.RFC3339Nano, flows[0].EndedAt); err != nil {
		t.Fatalf("bad end time: %v", err)
	}
}

func TestProbeFlowRegistryRecordsFailedTCPIntentWithoutInventingLocalTuple(t *testing.T) {
	r := newProbeFlowRegistry()
	started := time.Now().Add(-10 * time.Millisecond)
	r.recordFailedTCP("direct", "blocked.test", "203.0.113.9", 443, started, time.Now(), "dial_failed:TIMEOUT")
	intents := r.intentSnapshot()
	if len(intents) != 1 {
		t.Fatalf("intents=%#v", intents)
	}
	i := intents[0]
	if i.ProbeKind != "direct" || i.ProbeLabel != "blocked.test" || i.RemoteIP != "203.0.113.9" || i.RemotePort != 443 || i.Outcome != "dial_failed:TIMEOUT" {
		t.Fatalf("bad intent: %#v", i)
	}
	if !strings.HasPrefix(i.ProbeID, "direct-") {
		t.Fatalf("bad ID: %#v", i)
	}
}
