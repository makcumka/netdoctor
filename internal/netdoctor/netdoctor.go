package netdoctor

import (
	"context"

	"github.com/maxim/netdoctor/pkg/models"
)

// Collector is the interface for different network diagnostic tools.
type Collector interface {
	Collect(ctx context.Context) (*models.NetworkState, error)
}

// Analyzer is the interface for processing collected state and generating health check results.
type Analyzer interface {
	Analyze(ctx context.Context, state *models.NetworkState) []models.CheckResult
}

// Engine is the interface for the rule-based expert system that identifies root causes.
type Engine interface {
	Diagnose(ctx context.Context, results []models.CheckResult) models.Diagnosis
}

// Reporter is the interface for displaying diagnostic results.
type Reporter interface {
	Report(ctx context.Context, state *models.NetworkState, results []models.CheckResult, diagnosis models.Diagnosis, json bool, verbose bool) error
}

// ProxyDetector is the interface for identifying transparent proxies.
type ProxyDetector interface {
	Detect(state *models.NetworkState) models.ProxyState
}
