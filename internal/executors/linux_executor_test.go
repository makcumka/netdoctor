package executors

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
)

func TestExecutorRejectsEveryAutomaticMutation(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := NewLinuxExecutor(logger, true)
	for _, fix := range []string{"AddDefaultRoute", "FlushIptables", "RestartInterface", "anything-else"} {
		if err := e.Execute(context.Background(), fix, []string{"eth0"}); err == nil || !strings.Contains(err.Error(), "disabled") {
			t.Fatalf("automatic mutation %q must be rejected, got %v", fix, err)
		}
	}
}

func TestExecutorRollbackIsDisabled(t *testing.T) {
	e := NewLinuxExecutor(nil, true)
	if err := e.Rollback(context.Background(), "RestartInterface"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("rollback shim must reject requests, got %v", err)
	}
}
