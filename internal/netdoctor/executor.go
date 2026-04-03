package netdoctor

import (
	"context"
)

// Executor defines the interface for fixing network issues
type Executor interface {
	Execute(ctx context.Context, fixName string, args []string) error
	Rollback(ctx context.Context, fixName string) error
}
