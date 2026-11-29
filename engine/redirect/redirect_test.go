package redirectcheck

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"testing"

	"github.com/axensystem/isitdown/engine/dns"
	httpcheck "github.com/axensystem/isitdown/engine/http"
)

func TestCheckRejectsBlockedTarget(t *testing.T) {
	target, err := url.Parse("http://127.0.0.1/redirect")
	if err != nil {
		t.Fatal(err)
	}
	result := Check(context.Background(), target)
	if result.Status != "blocked" || result.Reason != "redirect_blocked_target" {
		t.Fatalf("expected blocked/redirect_blocked_target, got %q/%q", result.Status, result.Reason)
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

func TestCheckDetectsLoopWithoutNetwork(t *testing.T) {
	restore := stubChecks(t)
	defer restore()

	checkDNS = func(_ context.Context, _ string) (dns.Result, error) {
		return dns.Result{
			Status:  "success",
			Records: dns.Records{A: []string{"93.184.216.34"}},
		}, nil
	}
	checkHTTP = func(_ context.Context, _ *url.URL, _ net.IP) (httpcheck.Result, error) {
		return httpcheck.Result{
			Status:     "redirect",
			StatusCode: 302,
			Location:   "/loop",
		}, nil
	}

	target, err := url.Parse("http://example.com/start")
	if err != nil {
		t.Fatal(err)
	}
	result := Check(context.Background(), target)
	if result.Status != "loop" || result.Reason != "redirect_loop" || result.Stage != "redirect" {
		t.Fatalf("expected loop/redirect_loop/redirect, got %#v", result)
	}
	if result.Count > MaxRedirects {
		t.Fatalf("loop should stop before the hop limit, got %d", result.Count)
	}
}

func TestCheckStopsAtRedirectLimit(t *testing.T) {
	restore := stubChecks(t)
	defer restore()

	checkDNS = func(_ context.Context, _ string) (dns.Result, error) {
		return dns.Result{
			Status:  "success",
			Records: dns.Records{A: []string{"93.184.216.34"}},
		}, nil
	}
	calls := 0
	checkHTTP = func(_ context.Context, _ *url.URL, _ net.IP) (httpcheck.Result, error) {
		calls++
		return httpcheck.Result{
			Status:     "redirect",
			StatusCode: 302,
			Location:   fmt.Sprintf("/hop-%d", calls),
		}, nil
	}

	target, err := url.Parse("http://example.com/start")
	if err != nil {
		t.Fatal(err)
	}
	result := Check(context.Background(), target)
	if result.Status != "too_many_redirects" || result.Reason != "too_many_redirects" {
		t.Fatalf("expected too_many_redirects, got %#v", result)
	}
	if result.Count != MaxRedirects {
		t.Fatalf("expected %d hops, got %d", MaxRedirects, result.Count)
	}
}

func TestCheckCarriesFinalContentClassification(t *testing.T) {
	restore := stubChecks(t)
	defer restore()

	checkDNS = func(_ context.Context, _ string) (dns.Result, error) {
		return dns.Result{
			Status:  "success",
			Records: dns.Records{A: []string{"93.184.216.34"}},
		}, nil
	}
	checkHTTP = func(_ context.Context, _ *url.URL, _ net.IP) (httpcheck.Result, error) {
		return httpcheck.Result{
			Status:       "suspicious_content",
			StatusCode:   200,
			ContentClass: "maintenance",
			Stage:        "response_body",
			Reason:       "maintenance_page",
			Note:         "HTTP 200 was returned, but the page looks like a maintenance screen.",
		}, nil
	}

	target, err := url.Parse("http://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	result := Check(context.Background(), target)
	if result.Status != "success" {
		t.Fatalf("final status should remain success, got %q", result.Status)
	}
	if result.FinalStatus != "suspicious_content" || result.FinalContentClass != "maintenance" || result.Reason != "maintenance_page" {
		t.Fatalf("expected final maintenance classification, got %#v", result)
	}
}

func stubChecks(t *testing.T) func() {
	t.Helper()
	originalDNS, originalHTTP := checkDNS, checkHTTP
	return func() {
		checkDNS = originalDNS
		checkHTTP = originalHTTP
	}
}
