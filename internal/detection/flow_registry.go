package detection

import (
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/maxim/netdoctor/pkg/models"
)

type probeFlowRegistry struct {
	mu      sync.Mutex
	next    uint64
	flows   []models.ProbeFlow
	intents []models.ProbeIntent
}

func newProbeFlowRegistry() *probeFlowRegistry { return &probeFlowRegistry{} }

func (r *probeFlowRegistry) trackTCP(kind, label string, conn net.Conn, started time.Time) func() {
	if r == nil || conn == nil {
		return func() {}
	}
	local, lok := conn.LocalAddr().(*net.TCPAddr)
	remote, rok := conn.RemoteAddr().(*net.TCPAddr)
	if !lok || !rok || local.IP.To4() == nil || remote.IP.To4() == nil {
		return func() {}
	}

	r.mu.Lock()
	r.next++
	idx := len(r.flows)
	r.flows = append(r.flows, models.ProbeFlow{
		ProbeID:    fmt.Sprintf("%s-%06d", kind, r.next),
		ProbeKind:  kind,
		ProbeLabel: label,
		Protocol:   "tcp",
		LocalIP:    local.IP.To4().String(),
		LocalPort:  uint16(local.Port),
		RemoteIP:   remote.IP.To4().String(),
		RemotePort: uint16(remote.Port),
		StartedAt:  started.UTC().Format(time.RFC3339Nano),
	})
	r.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if idx < len(r.flows) {
				r.flows[idx].EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			r.mu.Unlock()
		})
	}
}

func (r *probeFlowRegistry) trackUDP(kind, label string, local, remote *net.UDPAddr, started time.Time) func() {
	if r == nil || local == nil || remote == nil || remote.IP.To4() == nil || local.Port <= 0 || remote.Port <= 0 {
		return func() {}
	}
	localIP := ""
	if ip4 := local.IP.To4(); ip4 != nil && !ip4.IsUnspecified() {
		localIP = ip4.String()
	}
	r.mu.Lock()
	r.next++
	idx := len(r.flows)
	r.flows = append(r.flows, models.ProbeFlow{
		ProbeID: fmt.Sprintf("%s-%06d", kind, r.next), ProbeKind: kind, ProbeLabel: label, Protocol: "udp",
		LocalIP: localIP, LocalPort: uint16(local.Port), RemoteIP: remote.IP.To4().String(), RemotePort: uint16(remote.Port),
		StartedAt: started.UTC().Format(time.RFC3339Nano),
	})
	r.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			r.mu.Lock()
			if idx < len(r.flows) {
				r.flows[idx].EndedAt = time.Now().UTC().Format(time.RFC3339Nano)
			}
			r.mu.Unlock()
		})
	}
}

func (d *DPIDetector) trackUDPConn(kind, label string, conn net.Conn, started time.Time) func() {
	if d == nil || d.flowRegistry == nil || conn == nil {
		return func() {}
	}
	local, lok := conn.LocalAddr().(*net.UDPAddr)
	remote, rok := conn.RemoteAddr().(*net.UDPAddr)
	if !lok || !rok {
		return func() {}
	}
	return d.flowRegistry.trackUDP(kind, label, local, remote, started)
}

func (d *DPIDetector) trackUDPPacketConn(kind, label string, conn net.PacketConn, remote *net.UDPAddr, started time.Time) func() {
	if d == nil || d.flowRegistry == nil || conn == nil || remote == nil {
		return func() {}
	}
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return func() {}
	}
	return d.flowRegistry.trackUDP(kind, label, local, remote, started)
}

func (r *probeFlowRegistry) recordFailedTCP(kind, label, remoteIP string, remotePort uint16, started, ended time.Time, outcome string) {
	if r == nil || net.ParseIP(remoteIP).To4() == nil || remotePort == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.next++
	r.intents = append(r.intents, models.ProbeIntent{
		ProbeID: fmt.Sprintf("%s-%06d", kind, r.next), ProbeKind: kind, ProbeLabel: label, Protocol: "tcp",
		RemoteIP: net.ParseIP(remoteIP).To4().String(), RemotePort: remotePort,
		StartedAt: started.UTC().Format(time.RFC3339Nano), EndedAt: ended.UTC().Format(time.RFC3339Nano), Outcome: outcome,
	})
}

func (r *probeFlowRegistry) snapshot() []models.ProbeFlow {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]models.ProbeFlow, len(r.flows))
	copy(out, r.flows)
	return out
}

func (r *probeFlowRegistry) intentSnapshot() []models.ProbeIntent {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]models.ProbeIntent, len(r.intents))
	copy(out, r.intents)
	return out
}

func (d *DPIDetector) recordFailedTCPIntent(kind, label, remoteIP string, remotePort int, started time.Time, err error) {
	if d == nil || d.flowRegistry == nil || remotePort <= 0 || remotePort > 65535 {
		return
	}
	outcome := "dial_failed"
	if err != nil {
		outcome += ":" + classifyNetworkError(err)
	}
	d.flowRegistry.recordFailedTCP(kind, label, remoteIP, uint16(remotePort), started, time.Now(), outcome)
}

func (d *DPIDetector) ProbeIntents() []models.ProbeIntent {
	if d == nil || d.flowRegistry == nil {
		return nil
	}
	return d.flowRegistry.intentSnapshot()
}

type trackedNetConn struct {
	net.Conn
	done func()
	once sync.Once
}

func (c *trackedNetConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.done)
	return err
}

func (d *DPIDetector) trackTCPConn(kind, label string, conn net.Conn, started time.Time) func() {
	if d == nil || d.flowRegistry == nil {
		return func() {}
	}
	return d.flowRegistry.trackTCP(kind, label, conn, started)
}

func (d *DPIDetector) ProbeFlows() []models.ProbeFlow {
	if d == nil || d.flowRegistry == nil {
		return nil
	}
	return d.flowRegistry.snapshot()
}
