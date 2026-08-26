package diagnose

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/maxim/netdoctor/internal/mocks"
	"github.com/maxim/netdoctor/pkg/models"
)

type analyzerFunc func(context.Context, *models.NetworkState) []models.CheckResult

func (f analyzerFunc) Analyze(ctx context.Context, state *models.NetworkState) []models.CheckResult {
	return f(ctx, state)
}

type recordingReporter struct {
	called        bool
	state         *models.NetworkState
	results       []models.CheckResult
	diagnosis     models.Diagnosis
	json, verbose bool
	err           error
}

func (r *recordingReporter) Report(_ context.Context, state *models.NetworkState, results []models.CheckResult, diagnosis models.Diagnosis, jsonOut, verbose bool) error {
	r.called = true
	r.state = state
	r.results = results
	r.diagnosis = diagnosis
	r.json = jsonOut
	r.verbose = verbose
	return r.err
}

type blockingCollector struct{}

func (blockingCollector) Collect(ctx context.Context) (*models.NetworkState, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestDiagnoseServicePipelineAndExpertMetadata(t *testing.T) {
	collector := &mocks.MockCollector{State: models.NetworkState{}}
	results := []models.CheckResult{{ID: "TEST", Name: "test", Status: models.StatusOK}}
	analyzer := analyzerFunc(func(_ context.Context, state *models.NetworkState) []models.CheckResult {
		if state.Metadata == nil || state.Metadata["expert_mode"] != "true" {
			t.Fatalf("expert metadata not visible to analyzer: %#v", state.Metadata)
		}
		return results
	})
	diagnosis := models.Diagnosis{PrimaryCause: models.Cause{Title: "test diagnosis"}, EvidenceScore: 1}
	engine := &mocks.MockEngine{Diagnosis: diagnosis}
	reporter := &recordingReporter{}
	service := NewDiagnoseService(collector, analyzer, engine, reporter, discardLogger())
	if err := service.Execute(context.Background(), CommandOptions{Expert: true, JSON: true, Verbose: true, Timeout: time.Second}); err != nil {
		t.Fatal(err)
	}
	if !reporter.called || reporter.state == nil || !reporter.json || !reporter.verbose {
		t.Fatalf("reporter contract not honored: %#v", reporter)
	}
	if len(reporter.results) != 1 || reporter.results[0].ID != "TEST" || reporter.diagnosis.PrimaryCause.Title != "test diagnosis" {
		t.Fatalf("pipeline data changed: %#v", reporter)
	}
}

func TestDiagnoseServiceStopsOnCollectionError(t *testing.T) {
	reporter := &recordingReporter{}
	service := NewDiagnoseService(&mocks.MockCollector{Err: errors.New("boom")}, &mocks.MockAnalyzer{}, &mocks.MockEngine{}, reporter, discardLogger())
	err := service.Execute(context.Background(), CommandOptions{Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "collection failed") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("unexpected error: %v", err)
	}
	if reporter.called {
		t.Fatal("reporter must not run after collection failure")
	}
}

func TestDiagnoseCommandDoesNotExposeAutomaticMutationFlags(t *testing.T) {
	cmd := NewDiagnoseCmd(nil)
	for _, removed := range []string{"fix", "dry-run"} {
		if cmd.Flags().Lookup(removed) != nil {
			t.Fatalf("removed mutation flag %q is exposed", removed)
		}
	}
	for _, required := range []string{"interface", "json", "probe-manifest", "pcap-out", "socket-mark", "wireguard-private-key-file", "timeout"} {
		if cmd.Flags().Lookup(required) == nil {
			t.Fatalf("required flag %q missing", required)
		}
	}
}

func TestDiagnoseCommandTimeoutCancelsCollection(t *testing.T) {
	service := NewDiagnoseService(blockingCollector{}, &mocks.MockAnalyzer{}, &mocks.MockEngine{}, &recordingReporter{}, discardLogger())
	cmd := NewDiagnoseCmd(service)
	cmd.SetArgs([]string{"--timeout", "20ms"})
	start := time.Now()
	err := cmd.ExecuteContext(context.Background())
	if err == nil || !strings.Contains(err.Error(), "context deadline exceeded") {
		t.Fatalf("timeout did not propagate: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("timeout cancellation was unexpectedly slow: %v", time.Since(start))
	}
}
