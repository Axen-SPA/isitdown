package dns

import (
	"context"
	"errors"
	"testing"
)

func TestCheckBlockedLiteral(t *testing.T) {
	result, err := Check(context.Background(), "127.0.0.1")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
	if result.Status != "blocked" {
		t.Fatalf("expected blocked status, got %q", result.Status)
	}
}
