package redirectcheck

import (
	"context"
	"net/url"
	"testing"
)

func TestCheckRejectsBlockedTarget(t *testing.T) {
	target, err := url.Parse("http://127.0.0.1/redirect")
	if err != nil {
		t.Fatal(err)
	}
	result := Check(context.Background(), target)
	if result.Status != "blocked" {
		t.Fatalf("expected blocked, got %q", result.Status)
	}
}

func TestValidateTargetRejectsBadPort(t *testing.T) {
	target, err := url.Parse("https://example.com:8080")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateTarget(target); err == nil || err.Error() != "invalid" {
		t.Fatalf("expected invalid, got %v", err)
	}
}
