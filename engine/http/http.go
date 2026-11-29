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
	"strings"
	"time"

	"github.com/axensystem/isitdown/engine/security"
)

// ErrBlocked means no safe IP address was available for the connection.
var ErrBlocked = errors.New("blocked target")

const maxResponseBody = 1 << 20 // 1 MB

// Result is the JSON representation of an HTTP check.
type Result struct {
	Status         string `json:"status"`
	StatusCode     int    `json:"status_code,omitempty"`
	Location       string `json:"location,omitempty"`
	ResponseTimeMS int64  `json:"response_time_ms,omitempty"`
	ConnectMS      int64  `json:"connect_ms,omitempty"`
	Note           string `json:"note,omitempty"`
}

// Check connects to a validated IP while keeping the original hostname for TLS.
func Check(ctx context.Context, target *url.URL, pinned net.IP) (Result, error) {
	result := Result{Status: "failed"}

	if pinned == nil || security.IsBlockedIP(pinned) {
		result.Status = "blocked"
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
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			start := time.Now()
			conn, err := dialer.DialContext(ctx, network, address)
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
		result.Note = "The request could not be created."
		return result, nil
	}
	req.Header.Set("User-Agent", "IsItDown/1.0 (+https://isitdown.axen.jp)")
	req.Header.Set("Accept", "*/*")

	start := time.Now()
	response, err := client.Do(req)
	result.ConnectMS = connectMS
	result.ResponseTimeMS = time.Since(start).Milliseconds()

	if err != nil {
		result.Status = classifyError(err)
		return result, nil
	}
	defer response.Body.Close()

	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxResponseBody))

	result.StatusCode = response.StatusCode
	switch {
	case response.StatusCode >= 200 && response.StatusCode < 300:
		result.Status = "success"
	case response.StatusCode >= 300 && response.StatusCode < 400:
		result.Status = "redirect"
		result.Location = response.Header.Get("Location")
		result.Note = "Redirect response."
	case response.StatusCode >= 400 && response.StatusCode < 500:
		result.Status = "http_error"
		result.Note = "The server responded with a client error. The site is reachable."
	case response.StatusCode >= 500 && response.StatusCode < 600:
		result.Status = "server_error"
		result.Note = "The server responded with an error. The site is reachable."
	default:
		result.Status = "unknown"
		result.Note = "Unexpected status code."
	}

	return result, nil
}

func classifyError(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}

	var unknownAuthority x509.UnknownAuthorityError
	var invalidCert x509.CertificateInvalidError
	var hostnameError x509.HostnameError
	if errors.As(err, &unknownAuthority) || errors.As(err, &invalidCert) || errors.As(err, &hostnameError) {
		return "tls_error"
	}

	if strings.Contains(strings.ToLower(err.Error()), "certificate") {
		return "tls_error"
	}
	if strings.Contains(strings.ToLower(err.Error()), "refused") ||
		strings.Contains(strings.ToLower(err.Error()), "no route") ||
		strings.Contains(strings.ToLower(err.Error()), "unreachable") {
		return "unreachable"
	}
	return "failed"
}
