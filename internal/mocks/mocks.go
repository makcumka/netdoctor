package mocks

import (
	"context"

	"github.com/maxim/netdoctor/pkg/models"
)

type MockCollector struct {
	State models.NetworkState
	Err   error
}

func (m *MockCollector) Collect(ctx context.Context) (*models.NetworkState, error) {
	return &m.State, m.Err
}

type MockAnalyzer struct {
	Results []models.CheckResult
}

func (m *MockAnalyzer) Analyze(ctx context.Context, state *models.NetworkState) []models.CheckResult {
	return m.Results
}

type MockEngine struct {
	Diagnosis models.Diagnosis
}

func (m *MockEngine) Diagnose(ctx context.Context, results []models.CheckResult) models.Diagnosis {
	return m.Diagnosis
}

type MockExecutor struct {
	ExecFunc     func(ctx context.Context, fixName string, args []string) error
	RollbackFunc func(ctx context.Context, fixName string) error
	DryRun       bool
}

func (m *MockExecutor) Execute(ctx context.Context, fixName string, args []string) error {
	if m.ExecFunc != nil {
		return m.ExecFunc(ctx, fixName, args)
	}
	return nil
}

func (m *MockExecutor) Rollback(ctx context.Context, fixName string) error {
	if m.RollbackFunc != nil {
		return m.RollbackFunc(ctx, fixName)
	}
	return nil
}
