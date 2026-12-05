package api

import (
	"testing"

	"github.com/axensystem/isitdown/engine/dns"
	httpcheck "github.com/axensystem/isitdown/engine/http"
	redirectcheck "github.com/axensystem/isitdown/engine/redirect"
	sslcheck "github.com/axensystem/isitdown/engine/ssl"
)

func TestExplanationCatalogContainsEngineReasons(t *testing.T) {
	reasons := []string{
		"ok",
		"blocked_target",
		"dns_timeout",
		"dns_not_found",
		"dns_failed",
		"dns_no_addresses",
		"dns_blocked_address",
		"request_failed",
		"connection_timeout",
		"connection_refused",
		"network_unreachable",
		"connection_reset",
		"incomplete_response",
		"tls_connect_failed",
		"tls_handshake_failed",
		"tls_certificate_expired",
		"tls_certificate_not_valid_yet",
		"tls_certificate_hostname_mismatch",
		"tls_certificate_untrusted",
		"tls_certificate_invalid",
		"tls_expiring_soon",
		"http_redirect",
		"http_access_denied",
		"http_client_error",
		"http_server_error",
		"unexpected_status",
		"maintenance_page",
		"error_page_content",
		"redirect_loop",
		"too_many_redirects",
		"redirect_invalid_target",
		"redirect_unsupported_scheme",
		"redirect_blocked_target",
		"redirect_dns_failed",
		"unreachable",
		"unknown_issue",
	}

	for _, reason := range reasons {
		text, ok := explanationCatalog[reason]
		if !ok {
			t.Errorf("missing explanation for %q", reason)
			continue
		}
		if text.cause == "" || text.action == "" {
			t.Errorf("incomplete explanation for %q: %#v", reason, text)
		}
	}
}

func TestBuildExplanationFallsBackForUnknownReason(t *testing.T) {
	httpResult := httpcheck.Result{Status: "failed", Reason: "future_reason", Stage: "request"}
	explanation := buildExplanation("DEGRADED", dns.Result{}, httpResult, sslcheck.Result{}, redirectcheck.Result{})
	if explanation.Reason != "unknown_issue" {
		t.Fatalf("expected unknown_issue, got %q", explanation.Reason)
	}
	if explanation.Cause == "" || explanation.Action == "" {
		t.Fatalf("expected fallback text, got %#v", explanation)
	}
}
