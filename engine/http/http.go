// Package httpcheck performs HTTP checks against a pre-validated IP address.
package httpcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/axensystem/isitdown/engine/security"
)

// ErrBlocked means no safe IP address was available for the connection.
var ErrBlocked = errors.New("blocked target")

const (
	maxResponseBody = 1 << 20 // 1 MB
	// maxSniffBody is the largest HTML document that is scanned for maintenance
	// or error text. Larger documents and JS bundles routinely contain generic
	// strings such as "something went wrong" without being an error page.
	maxSniffBody = 64 << 10 // 64 KB

	// browserUserAgent makes the check resemble a normal browser. Many WAFs and
	// CDNs reject non-browser agents with a 403 even when the site is healthy.
	browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

var (
	titlePattern   = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title>`)
	scriptPattern  = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	stylePattern   = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	commentPattern = regexp.MustCompile(`(?is)<!--.*?-->`)
)

// dialContext is replaceable in tests so connection stages are deterministic.
var dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, address)
}

// Result is the JSON representation of an HTTP check.
type Result struct {
	Status         string `json:"status"`
	StatusCode     int    `json:"status_code,omitempty"`
	Location       string `json:"location,omitempty"`
	ResponseTimeMS int64  `json:"response_time_ms,omitempty"`
	ConnectMS      int64  `json:"connect_ms,omitempty"`
	Stage          string `json:"stage,omitempty"`
	Reason         string `json:"reason,omitempty"`
	ContentClass   string `json:"content_class,omitempty"`
	Note           string `json:"note,omitempty"`
}

type failureInfo struct {
	stage  string
	reason string
	note   string
}

// Check connects to a validated IP while keeping the original hostname for TLS.
func Check(ctx context.Context, target *url.URL, pinned net.IP) (Result, error) {
	result := Result{Status: "failed", Stage: "request"}

	if pinned == nil || security.IsBlockedIP(pinned) {
		result.Status = "blocked"
		result.Stage = "security"
		result.Reason = "blocked_target"
		result.Note = "No validated IP address was available."
		return result, ErrBlocked
	}

	port := target.Port()
	if port == "" {
		if target.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	address := net.JoinHostPort(pinned.String(), port)
	host := target.Hostname()

	var connectMS int64
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			start := time.Now()
			conn, err := dialContext(ctx, network, address)
			if err == nil {
				connectMS = time.Since(start).Milliseconds()
			}
			return conn, err
		},
		TLSClientConfig: &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives:     true,
		MaxIdleConns:          0,
		ResponseHeaderTimeout: 5 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		result.Status = "failed"
		result.Stage = "request"
		result.Reason = "request_failed"
		result.Note = "The request could not be created."
		return result, nil
	}
	req.Header.Set("User-Agent", browserUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "ja,en-US;q=0.9,en;q=0.8")

	start := time.Now()
	response, err := client.Do(req)
	result.ConnectMS = connectMS
	result.ResponseTimeMS = time.Since(start).Milliseconds()

	if err != nil {
		info := failureFromError(err)
		result.Status = statusForReason(info.reason)
		result.Stage = info.stage
		result.Reason = info.reason
		result.Note = info.note
		return result, nil
	}
	defer response.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(response.Body, maxResponseBody))
	result.StatusCode = response.StatusCode
	if readErr != nil {
		info := failureFromError(readErr)
		if errors.Is(readErr, io.ErrUnexpectedEOF) || info.reason == "connection_reset" || info.reason == "request_failed" {
			info = failureInfo{
				stage:  "response_body",
				reason: "incomplete_response",
				note:   "The connection closed before the response body was complete.",
			}
		}
		result.Status = statusForReason(info.reason)
		result.Stage = info.stage
		result.Reason = info.reason
		result.Note = info.note
		return result, nil
	}

	contentClass, contentReason, contentNote := classifyBody(response.Header.Get("Content-Type"), body)
	result.ContentClass = contentClass

	switch {
	case response.StatusCode >= 200 && response.StatusCode < 300:
		result.Status = "success"
		if contentReason != "" {
			result.Status = "suspicious_content"
			result.Stage = "response_body"
			result.Reason = contentReason
			result.Note = contentNote
		}
	case response.StatusCode >= 300 && response.StatusCode < 400:
		result.Status = "redirect"
		result.Stage = "response_headers"
		result.Reason = "http_redirect"
		result.Location = response.Header.Get("Location")
		result.Note = "Redirect response."
	case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden || response.StatusCode == http.StatusTooManyRequests:
		result.Status = "http_error"
		result.Stage = "response_headers"
		result.Reason = "http_access_denied"
		result.Note = "The automated check was refused. The site is reachable, but access is restricted."
	case response.StatusCode >= 400 && response.StatusCode < 500:
		result.Status = "http_error"
		result.Stage = "response_headers"
		result.Reason = "http_client_error"
		result.Note = "The server responded with a client error. The site is reachable."
	case response.StatusCode >= 500 && response.StatusCode < 600:
		result.Status = "server_error"
		result.Stage = "response_headers"
		result.Reason = "http_server_error"
		result.Note = "The server responded with an error. The site is reachable."
	default:
		result.Status = "unknown"
		result.Stage = "response_headers"
		result.Reason = "unexpected_status"
		result.Note = "Unexpected status code."
	}

	return result, nil
}

// classifyError is kept as a small compatibility helper for callers that only
// need the legacy status string.
func classifyError(err error) string {
	return statusForReason(failureFromError(err).reason)
}

func statusForReason(reason string) string {
	switch {
	case strings.HasPrefix(reason, "tls_"):
		return "tls_error"
	case reason == "connection_timeout":
		return "timeout"
	case reason == "connection_refused" || reason == "network_unreachable" || reason == "connection_reset":
		return "unreachable"
	case reason == "incomplete_response":
		return "incomplete_response"
	default:
		return "failed"
	}
}

func failureFromError(err error) failureInfo {
	var hostnameError x509.HostnameError
	if errors.As(err, &hostnameError) {
		return failureInfo{"tls", "tls_certificate_hostname_mismatch", "The certificate does not match this hostname."}
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return failureInfo{"tls", "tls_certificate_untrusted", "The certificate chain is not trusted."}
	}
	lower := strings.ToLower(err.Error())

	var invalidCert x509.CertificateInvalidError
	if errors.As(err, &invalidCert) {
		switch invalidCert.Reason {
		case x509.Expired:
			return failureInfo{"tls", "tls_certificate_expired", "The certificate has expired."}
		default:
			if strings.Contains(lower, "not valid yet") {
				return failureInfo{"tls", "tls_certificate_not_valid_yet", "The certificate is not valid yet."}
			}
			return failureInfo{"tls", "tls_certificate_invalid", "The certificate is invalid."}
		}
	}

	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() || errors.Is(err, context.DeadlineExceeded) {
		return failureInfo{"connect", "connection_timeout", "The connection timed out."}
	}
	if strings.Contains(lower, "connection refused") {
		return failureInfo{"connect", "connection_refused", "The server refused the connection."}
	}
	if strings.Contains(lower, "no route") || strings.Contains(lower, "network is unreachable") || strings.Contains(lower, "unreachable") {
		return failureInfo{"connect", "network_unreachable", "The network route to the server is unavailable."}
	}
	if errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(lower, "connection reset") || strings.Contains(lower, "eof") {
		return failureInfo{"connect", "connection_reset", "The connection closed before the response was complete."}
	}
	if strings.Contains(lower, "tls:") || strings.Contains(lower, "handshake") || strings.Contains(lower, "certificate") {
		return failureInfo{"tls", "tls_handshake_failed", "The TLS handshake failed."}
	}
	return failureInfo{"request", "request_failed", "The HTTP request failed."}
}

func classifyBody(contentType string, body []byte) (class, reason, note string) {
	// Only HTML documents are inspected. JSON/API responses and assets can
	// legitimately contain error wording without representing an error page.
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	if mediaType != "" && mediaType != "text/html" && mediaType != "application/xhtml+xml" && !strings.HasSuffix(mediaType, "+html") {
		return "ok", "", ""
	}

	// The title is the most reliable signal: a maintenance or error page almost
	// always names itself there, while the same phrases appear all over normal
	// pages inside script bundles.
	title := strings.ToLower(extractTitle(body))
	if containsAny(title, maintenancePhrases) {
		return "maintenance", "maintenance_page", "HTTP 200 was returned, but the page looks like a maintenance screen."
	}
	if containsAny(title, errorPhrases) {
		return "error_page", "error_page_content", "HTTP 200 was returned, but the page looks like an error screen."
	}

	// For small pages only, also inspect the visible text. Script and style
	// blocks are removed first so application bundles do not trigger matches.
	if len(body) <= maxSniffBody {
		visible := visibleText(body)
		if containsAny(visible, maintenancePhrases) {
			return "maintenance", "maintenance_page", "HTTP 200 was returned, but the page looks like a maintenance screen."
		}
	}

	return "ok", "", ""
}

var maintenancePhrases = []string{
	"under maintenance",
	"maintenance mode",
	"scheduled maintenance",
	"site maintenance",
	"メンテナンス中",
	"ただいまメンテナンス",
	"保守作業中",
}

var errorPhrases = []string{
	"internal server error",
	"service temporarily unavailable",
	"temporarily unavailable",
	"something went wrong",
	"an error occurred",
	"503 service unavailable",
	"エラーが発生しました",
	"システムエラー",
	"サーバーエラー",
	"一時的に利用できません",
}

func containsAny(text string, phrases []string) bool {
	for _, phrase := range phrases {
		if strings.Contains(text, phrase) {
			return true
		}
	}
	return false
}

func extractTitle(body []byte) string {
	match := titlePattern.FindSubmatch(body)
	if match == nil {
		return ""
	}
	return string(match[1])
}

// visibleText removes comments, scripts and styles, then lowercases the rest.
func visibleText(body []byte) string {
	cleaned := commentPattern.ReplaceAll(body, nil)
	cleaned = scriptPattern.ReplaceAll(cleaned, nil)
	cleaned = stylePattern.ReplaceAll(cleaned, nil)
	return strings.ToLower(string(cleaned))
}
