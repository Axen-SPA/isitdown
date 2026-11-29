package dns

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestCheckBlockedLiteral(t *testing.T) {
	result, err := Check(context.Background(), "127.0.0.1")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
	if result.Status != "blocked" {
		t.Fatalf("expected blocked status, got %q", result.Status)
	}
	if result.Reason != "dns_blocked_address" {
		t.Fatalf("expected dns_blocked_address, got %q", result.Reason)
	}
}

func TestCheckMultipleAndMixedAddresses(t *testing.T) {
	original := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = original })
	lookupIPAddr = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("93.184.216.35")},
			{IP: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")},
			{IP: net.ParseIP("2606:2800:221:1:248:1893:25c8:1947")},
		}, nil
	}

	result, err := Check(context.Background(), "example.com")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != "success" {
		t.Fatalf("expected success, got %q", result.Status)
	}
	if len(result.Records.A) != 2 || len(result.Records.AAAA) != 2 {
		t.Fatalf("expected 2 A and 2 AAAA records, got %#v", result.Records)
	}
}

func TestCheckRejectsAnyBlockedAddress(t *testing.T) {
	original := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = original })
	lookupIPAddr = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{
			{IP: net.ParseIP("93.184.216.34")},
			{IP: net.ParseIP("169.254.169.254")},
		}, nil
	}

	result, err := Check(context.Background(), "example.com")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
	if result.Status != "blocked" {
		t.Fatalf("expected blocked, got %q", result.Status)
	}
}

func TestCheckTimeout(t *testing.T) {
	original := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = original })
	lookupIPAddr = func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()

	result, err := Check(ctx, "example.com")
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if result.Status != "timeout" || result.Reason != "dns_timeout" {
		t.Fatalf("expected timeout/dns_timeout, got %q/%q", result.Status, result.Reason)
	}
}

func TestCheckRebindingSecondLookupIsBlocked(t *testing.T) {
	original := lookupIPAddr
	t.Cleanup(func() { lookupIPAddr = original })

	calls := 0
	lookupIPAddr = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		calls++
		if calls == 1 {
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		}
		return []net.IPAddr{{IP: net.ParseIP("192.168.1.10")}}, nil
	}

	first, err := Check(context.Background(), "rebind.example")
	if err != nil {
		t.Fatalf("first lookup failed: %v", err)
	}
	if first.Status != "success" {
		t.Fatalf("expected first lookup success, got %q", first.Status)
	}

	second, err := Check(context.Background(), "rebind.example")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected second lookup to be blocked, got %v", err)
	}
	if second.Status != "blocked" {
		t.Fatalf("expected second lookup blocked, got %q", second.Status)
	}
	if len(second.Records.A) != 0 && len(second.Records.AAAA) != 0 {
		t.Fatalf("blocked records should not be exposed: %#v", second.Records)
	}
}
