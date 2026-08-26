package detection

import (
	"testing"

	"github.com/maxim/netdoctor/pkg/models"
)

func TestProxyDetectorProcessDoesNotImplyInterception(t *testing.T) {
	state := &models.NetworkState{Metadata: map[string]string{"ss_output": "users:((\"sing-box\",pid=123,fd=7))"}}
	got := NewProxyDetector().Detect(state)
	if got.SuspectedProxy != "sing-box" {
		t.Fatalf("proxy=%#v", got)
	}
	if got.HasRedirect || got.HasTPROXY {
		t.Fatalf("process presence must not imply transparent interception: %#v", got)
	}
}

func TestProxyDetectorPreservesCollectedTPROXY(t *testing.T) {
	state := &models.NetworkState{Proxy: models.ProxyState{HasTPROXY: true}, Metadata: map[string]string{}}
	got := NewProxyDetector().Detect(state)
	if !got.HasTPROXY || got.SuspectedProxy != "unknown transparent proxy" {
		t.Fatalf("collected proxy state was lost: %#v", got)
	}
}
