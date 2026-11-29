package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/axensystem/isitdown/engine/dns"
	httpcheck "github.com/axensystem/isitdown/engine/http"
	redirectcheck "github.com/axensystem/isitdown/engine/redirect"
	sslcheck "github.com/axensystem/isitdown/engine/ssl"
)

func TestValidateURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr string
	}{
		{name: "empty", input: "", wantErr: "INVALID_URL"},
		{name: "scheme added", input: "example.com", want: "https://example.com"},
		{name: "http", input: "http://example.com", want: "http://example.com"},
		{name: "https with path", input: "https://example.com/path?q=1", want: "https://example.com/path?q=1"},
		{name: "explicit 443", input: "https://example.com:443", want: "https://example.com:443"},
		{name: "unsupported scheme", input: "ftp://example.com", wantErr: "UNSUPPORTED_SCHEME"},
		{name: "javascript", input: "javascript:alert(1)", wantErr: "UNSUPPORTED_SCHEME"},
		{name: "file", input: "file:///etc/passwd", wantErr: "UNSUPPORTED_SCHEME"},
		{name: "mailto", input: "mailto:test@example.com", wantErr: "UNSUPPORTED_SCHEME"},
		{name: "credentials", input: "https://user:pass@example.com", wantErr: "INVALID_URL"},
		{name: "bad port", input: "https://example.com:8080", wantErr: "INVALID_URL"},
		{name: "zero port", input: "https://example.com:0", wantErr: "INVALID_URL"},
		{name: "out of range port", input: "https://example.com:65536", wantErr: "INVALID_URL"},
		{name: "space in host", input: "https://exa mple.com", wantErr: "INVALID_URL"},
		{name: "no host", input: "https://", wantErr: "INVALID_URL"},
		{name: "localhost", input: "http://localhost", wantErr: "BLOCKED_TARGET"},
		{name: "loopback v4", input: "http://127.0.0.1", wantErr: "BLOCKED_TARGET"},
		{name: "private v4", input: "http://192.168.1.1", wantErr: "BLOCKED_TARGET"},
		{name: "metadata", input: "http://169.254.169.254", wantErr: "BLOCKED_TARGET"},
		{name: "loopback v6", input: "http://[::1]", wantErr: "BLOCKED_TARGET"},
		{name: "mapped loopback v6", input: "http://[::ffff:127.0.0.1]", wantErr: "BLOCKED_TARGET"},
		{name: "cgnat", input: "http://100.64.0.1", wantErr: "BLOCKED_TARGET"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := validateURL(tt.input)
			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error %q, got nil", tt.wantErr)
				}
				if err.Error() != tt.wantErr {
					t.Fatalf("expected error %q, got %q", tt.wantErr, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("expected %q, got %q", tt.want, got)
			}
		})
	}
}

func TestCheckRejectsUnknownFields(t *testing.T) {
	status, body := postCheck(t, `{"url":"example.com","extra":true}`)
	if status != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", status)
	}
	if code := errorCode(body); code != "INVALID_URL" {
		t.Fatalf("expected INVALID_URL, got %q", code)
	}
}

func TestCheckHealthyResultExplainsOK(t *testing.T) {
	stubCheckDeps(t, healthyDNS, healthyHTTP, healthySSL, healthyRedirect)

	status, payload := postCheck(t, `{"url":"https://example.com"}`)
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d: %#v", status, payload)
	}
	if payload["status"] != "HEALTHY" {
		t.Fatalf("expected HEALTHY, got %#v", payload["status"])
	}
	if reason := explanationField(payload, "reason"); reason != "ok" {
		t.Fatalf("expected ok reason, got %q", reason)
	}
}

func TestCheckMaintenancePageIsDegraded(t *testing.T) {
	stubCheckDeps(t, healthyDNS, func(_ context.Context, _ *url.URL, _ net.IP) (httpcheck.Result, error) {
		return httpcheck.Result{
			Status:       "suspicious_content",
			StatusCode:   200,
			Stage:        "response_body",
			Reason:       "maintenance_page",
			ContentClass: "maintenance",
			Note:         "HTTP 200 was returned, but the page looks like a maintenance screen.",
		}, nil
	}, healthySSL, healthyRedirect)

	_, payload := postCheck(t, `{"url":"https://example.com"}`)
	if payload["status"] != "DEGRADED" {
		t.Fatalf("expected DEGRADED, got %#v", payload["status"])
	}
	if reason := explanationField(payload, "reason"); reason != "maintenance_page" {
		t.Fatalf("expected maintenance_page reason, got %q", reason)
	}
	if explanationField(payload, "cause") == "" || explanationField(payload, "action") == "" {
		t.Fatalf("expected cause and action, got %#v", payload["explanation"])
	}
}

func TestCheckCertificateHostnameMismatchIsExplained(t *testing.T) {
	stubCheckDeps(t, healthyDNS, healthyHTTP, func(_ context.Context, _ *url.URL, _ net.IP) sslcheck.Result {
		return sslcheck.Result{
			Status:        "invalid",
			Valid:         false,
			Stage:         "tls",
			Reason:        "tls_certificate_hostname_mismatch",
			HostnameValid: false,
			Note:          "The certificate does not match this hostname.",
		}
	}, healthyRedirect)

	_, payload := postCheck(t, `{"url":"https://example.com"}`)
	if payload["status"] != "DEGRADED" {
		t.Fatalf("expected DEGRADED, got %#v", payload["status"])
	}
	if reason := explanationField(payload, "reason"); reason != "tls_certificate_hostname_mismatch" {
		t.Fatalf("expected hostname mismatch reason, got %q", reason)
	}
	if action := explanationField(payload, "action"); !strings.Contains(action, "certificate") {
		t.Fatalf("expected certificate action, got %q", action)
	}
}

func TestCheckDNSTimeoutIsDown(t *testing.T) {
	stubCheckDeps(t, func(_ context.Context, _ string) (dns.Result, error) {
		return dns.Result{Status: "timeout", Stage: "dns", Reason: "dns_timeout", Note: "DNS lookup timed out."}, errors.New("timeout")
	}, healthyHTTP, healthySSL, healthyRedirect)

	_, payload := postCheck(t, `{"url":"https://example.com"}`)
	if payload["status"] != "DOWN" {
		t.Fatalf("expected DOWN, got %#v", payload["status"])
	}
	if reason := explanationField(payload, "reason"); reason != "dns_timeout" {
		t.Fatalf("expected dns_timeout reason, got %q", reason)
	}
}

func TestCheckRedirectLoopIsExplained(t *testing.T) {
	stubCheckDeps(t, healthyDNS, func(_ context.Context, _ *url.URL, _ net.IP) (httpcheck.Result, error) {
		return httpcheck.Result{Status: "redirect", StatusCode: 302, Location: "/again"}, nil
	}, healthySSL, func(_ context.Context, _ *url.URL) redirectcheck.Result {
		return redirectcheck.Result{
			Status:   "loop",
			Stage:    "redirect",
			Reason:   "redirect_loop",
			FinalURL: "https://example.com/again",
			Note:     "A redirect loop was detected.",
		}
	})

	_, payload := postCheck(t, `{"url":"https://example.com"}`)
	if payload["status"] != "DEGRADED" {
		t.Fatalf("expected DEGRADED, got %#v", payload["status"])
	}
	if reason := explanationField(payload, "reason"); reason != "redirect_loop" {
		t.Fatalf("expected redirect_loop reason, got %q", reason)
	}
}

func healthyDNS(_ context.Context, _ string) (dns.Result, error) {
	return dns.Result{
		Status:  "success",
		Records: dns.Records{A: []string{"93.184.216.34"}},
	}, nil
}

func healthyHTTP(_ context.Context, _ *url.URL, _ net.IP) (httpcheck.Result, error) {
	return httpcheck.Result{Status: "success", StatusCode: 200, ContentClass: "ok"}, nil
}

func healthySSL(_ context.Context, _ *url.URL, _ net.IP) sslcheck.Result {
	return sslcheck.Result{Status: "valid", Valid: true, Note: "The certificate is valid."}
}

func healthyRedirect(_ context.Context, _ *url.URL) redirectcheck.Result {
	return redirectcheck.Result{Status: "success", Count: 0, Chain: []redirectcheck.Hop{}}
}

func stubCheckDeps(
	t *testing.T,
	dnsFn func(context.Context, string) (dns.Result, error),
	httpFn func(context.Context, *url.URL, net.IP) (httpcheck.Result, error),
	sslFn func(context.Context, *url.URL, net.IP) sslcheck.Result,
	redirectFn func(context.Context, *url.URL) redirectcheck.Result,
) {
	t.Helper()
	originalDNS, originalHTTP := runDNSCheck, runHTTPCheck
	originalSSL, originalRedirect := runSSLCheck, runRedirectCheck
	t.Cleanup(func() {
		runDNSCheck, runHTTPCheck = originalDNS, originalHTTP
		runSSLCheck, runRedirectCheck = originalSSL, originalRedirect
	})
	runDNSCheck, runHTTPCheck = dnsFn, httpFn
	runSSLCheck, runRedirectCheck = sslFn, redirectFn
}

func postCheck(t *testing.T, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/check", strings.NewReader(body))
	recorder := httptest.NewRecorder()
	NewHandler().ServeHTTP(recorder, req)

	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("response is not JSON: %v (%s)", err, recorder.Body.String())
	}
	return recorder.Code, payload
}

func explanationField(payload map[string]any, key string) string {
	explanation, ok := payload["explanation"].(map[string]any)
	if !ok {
		return ""
	}
	value, _ := explanation[key].(string)
	return value
}

func errorCode(payload map[string]any) string {
	body, ok := payload["error"].(map[string]any)
	if !ok {
		return ""
	}
	code, _ := body["code"].(string)
	return code
}
