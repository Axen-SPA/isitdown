package httpcheck

import (
	"context"
	"errors"
	"net"
	"net/url"
	"testing"
)

func TestCheckRejectsBlockedIP(t *testing.T) {
	target, err := url.Parse("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), target, net.ParseIP("127.0.0.1"))
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
	if result.Status != "blocked" {
		t.Fatalf("expected blocked, got %q", result.Status)
	}
}

func TestClassifyTimeout(t *testing.T) {
	var netErr net.Error = &timeoutError{}
	if got := classifyError(netErr); got != "timeout" {
		t.Fatalf("expected timeout, got %q", got)
	}
}

type timeoutError struct{}

func (*timeoutError) Error() string   { return "timeout" }
func (*timeoutError) Timeout() bool   { return true }
func (*timeoutError) Temporary() bool { return true }
