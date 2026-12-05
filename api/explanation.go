package api

import (
	"github.com/axensystem/isitdown/engine/dns"
	httpcheck "github.com/axensystem/isitdown/engine/http"
	redirectcheck "github.com/axensystem/isitdown/engine/redirect"
	sslcheck "github.com/axensystem/isitdown/engine/ssl"
)

// Explanation is the consumer-facing description of the most relevant finding.
type Explanation struct {
	Reason string `json:"reason"`
	Stage  string `json:"stage,omitempty"`
	Cause  string `json:"cause"`
	Action string `json:"action"`
}

type explanationText struct {
	cause  string
	action string
}

var explanationCatalog = map[string]explanationText{
	"ok":                                {"All checks completed successfully.", "No action is needed."},
	"blocked_target":                    {"The target is blocked for security reasons.", "Use a public HTTP or HTTPS URL."},
	"dns_timeout":                       {"The DNS server did not respond in time.", "Try again later or check the domain's DNS hosting."},
	"dns_not_found":                     {"The hostname has no DNS record.", "Check the domain name and its DNS records."},
	"dns_failed":                        {"DNS resolution failed.", "Check the domain's DNS settings and try again."},
	"dns_no_addresses":                  {"DNS returned no usable IP addresses.", "Add an A or AAAA record for the hostname."},
	"dns_blocked_address":               {"DNS resolved to a private or special-purpose address.", "Point the hostname to a public IP address."},
	"request_failed":                    {"The HTTP request could not be created or sent.", "Check the URL and try again."},
	"connection_timeout":                {"The server did not accept a connection in time.", "Check the server firewall and network reachability."},
	"connection_refused":                {"The server actively refused the connection.", "Start the web server or open the listening port."},
	"network_unreachable":               {"The network route to the server is unavailable.", "Check routing, firewall and upstream network settings."},
	"connection_reset":                  {"The connection closed before the response finished.", "Check the server process and network stability."},
	"incomplete_response":               {"The response ended before the declared body length.", "Check the web server for a crash or a truncated response."},
	"tls_connect_failed":                {"The TLS port could not be reached.", "Confirm the server accepts connections on port 443."},
	"tls_handshake_failed":              {"The TLS handshake did not complete.", "Check the server's TLS configuration and protocol support."},
	"tls_certificate_expired":           {"The TLS certificate has expired.", "Renew the certificate."},
	"tls_certificate_not_valid_yet":     {"The TLS certificate is not valid yet.", "Check the server clock and the certificate start date."},
	"tls_certificate_hostname_mismatch": {"The certificate is issued for a different hostname.", "Install a certificate that covers this hostname."},
	"tls_certificate_untrusted":         {"The certificate chain is not trusted.", "Install the intermediate certificates and use a trusted CA."},
	"tls_certificate_invalid":           {"The certificate failed validation.", "Replace or renew the certificate."},
	"tls_expiring_soon":                 {"The certificate expires soon.", "Renew the certificate before it expires."},
	"http_redirect":                     {"The response is a redirect and no final destination was confirmed.", "Check the redirect target."},
	"http_access_denied":                {"The automated check was refused (401, 403 or 429), but the site is reachable.", "This is often bot protection, a firewall or a login requirement. Check the site in a browser."},
	"http_client_error":                 {"The server returned a 4xx response. The site is reachable.", "Check the URL and access rules."},
	"http_server_error":                 {"The server returned a 5xx response.", "Check the application logs and server status."},
	"unexpected_status":                 {"The server returned an unexpected HTTP status.", "Check the server configuration."},
	"maintenance_page":                  {"HTTP 200 was returned, but the page says it is under maintenance.", "Wait for maintenance to finish or remove the maintenance page."},
	"error_page_content":                {"HTTP 200 was returned, but the page looks like an error page.", "Fix the application error page or restore the normal response."},
	"redirect_loop":                     {"The redirect chain returns to a previous URL.", "Remove the circular redirect."},
	"too_many_redirects":                {"The redirect chain is longer than five hops.", "Shorten or fix the redirect chain."},
	"redirect_invalid_target":           {"A redirect target is invalid.", "Fix the redirect Location value."},
	"redirect_unsupported_scheme":       {"A redirect uses an unsupported scheme.", "Redirect only to http or https."},
	"redirect_blocked_target":           {"A redirect target is blocked for security reasons.", "Do not redirect to private or special addresses."},
	"redirect_dns_failed":               {"DNS failed for a redirect target.", "Check DNS for the redirect destination."},
	"unreachable":                       {"The site could not be reached.", "Check DNS, network and server availability."},
	"unknown_issue":                     {"The result could not be classified.", "Try again or check the site manually."},
}

func buildExplanation(
	overall string,
	dnsResult dns.Result,
	httpResult httpcheck.Result,
	sslResult sslcheck.Result,
	redirectResult redirectcheck.Result,
) Explanation {
	reason, stage := "", ""
	if overall == "HEALTHY" {
		reason, stage = "ok", "complete"
	} else {
		candidates := []struct {
			reason string
			stage  string
		}{
			{redirectResult.Reason, redirectResult.Stage},
			{dnsResult.Reason, dnsResult.Stage},
			{sslResult.Reason, sslResult.Stage},
			{httpResult.Reason, httpResult.Stage},
		}
		for _, candidate := range candidates {
			if candidate.reason != "" {
				reason, stage = candidate.reason, candidate.stage
				break
			}
		}
		if reason == "" {
			if overall == "DOWN" {
				reason, stage = "unreachable", "network"
			} else {
				reason, stage = "unknown_issue", "unknown"
			}
		}
	}

	text, ok := explanationCatalog[reason]
	if !ok {
		reason = "unknown_issue"
		text = explanationCatalog[reason]
	}
	return Explanation{
		Reason: reason,
		Stage:  stage,
		Cause:  text.cause,
		Action: text.action,
	}
}
