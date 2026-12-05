package httpcheck

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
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
	if result.Status != "blocked" || result.Reason != "blocked_target" {
		t.Fatalf("expected blocked/blocked_target, got %q/%q", result.Status, result.Reason)
	}
}

func TestCheckPinsValidatedAddress(t *testing.T) {
	original := dialContext
	t.Cleanup(func() { dialContext = original })

	var gotAddress string
	dialContext = func(_ context.Context, _, address string) (net.Conn, error) {
		gotAddress = address
		return nil, errors.New("connection refused")
	}

	target, err := url.Parse("http://example.com/path")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), target, net.ParseIP("93.184.216.34"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotAddress != "93.184.216.34:80" {
		t.Fatalf("expected pinned address, got %q", gotAddress)
	}
	if result.Status != "unreachable" || result.Reason != "connection_refused" || result.Stage != "connect" {
		t.Fatalf("unexpected classification: %#v", result)
	}
}

func TestCheckIncompleteResponse(t *testing.T) {
	original := dialContext
	t.Cleanup(func() { dialContext = original })
	dialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		return newScriptedConn("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 40\r\nConnection: close\r\n\r\nOK"), nil
	}

	target, err := url.Parse("http://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), target, net.ParseIP("93.184.216.34"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.StatusCode != 200 {
		t.Fatalf("expected status code 200, got %d", result.StatusCode)
	}
	if result.Status != "incomplete_response" || result.Reason != "incomplete_response" || result.Stage != "response_body" {
		t.Fatalf("expected incomplete_response, got %#v", result)
	}
}

func TestCheckClassifiesMaintenancePageWithHTTP200(t *testing.T) {
	original := dialContext
	t.Cleanup(func() { dialContext = original })
	dialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		body := "<html><body>Under maintenance. Please try again soon.</body></html>"
		return newScriptedConn(scriptedResponse(body)), nil
	}

	target, err := url.Parse("http://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), target, net.ParseIP("93.184.216.34"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != "suspicious_content" || result.ContentClass != "maintenance" || result.Reason != "maintenance_page" {
		t.Fatalf("expected maintenance classification, got %#v", result)
	}
	if result.StatusCode != 200 {
		t.Fatalf("expected status code 200, got %d", result.StatusCode)
	}
}

func TestCheckClassifiesMaintenanceTitle(t *testing.T) {
	original := dialContext
	t.Cleanup(func() { dialContext = original })
	dialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		body := "<html><head><title>メンテナンス中</title></head><body>ご不便をおかけします。</body></html>"
		return newScriptedConn(scriptedResponse(body)), nil
	}

	target, err := url.Parse("http://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), target, net.ParseIP("93.184.216.34"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != "suspicious_content" || result.ContentClass != "maintenance" {
		t.Fatalf("expected maintenance classification, got %#v", result)
	}
}

func TestCheckIgnoresErrorPhrasesInsideScripts(t *testing.T) {
	original := dialContext
	t.Cleanup(func() { dialContext = original })
	dialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		body := `<html><head><title>Acme Store</title></head><body>` +
			`<script>function fail(){throw new Error("Something went wrong. エラーが発生しました")}</script>` +
			`<h1>Welcome</h1></body></html>`
		return newScriptedConn(scriptedResponse(body)), nil
	}

	target, err := url.Parse("http://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), target, net.ParseIP("93.184.216.34"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != "success" || result.ContentClass != "ok" || result.Reason != "" {
		t.Fatalf("expected normal page, got %#v", result)
	}
}

func TestCheckIgnoresErrorPhrasesInLargePage(t *testing.T) {
	original := dialContext
	t.Cleanup(func() { dialContext = original })
	dialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		body := `<html><head><title>Docs</title></head><body>` +
			strings.Repeat("<p>documentation paragraph</p>", maxSniffBody) +
			`<p>an error occurred</p></body></html>`
		return newScriptedConn(scriptedResponse(body)), nil
	}

	target, err := url.Parse("http://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), target, net.ParseIP("93.184.216.34"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Status != "success" || result.ContentClass != "ok" {
		t.Fatalf("expected normal page, got %#v", result)
	}
}

func TestCheckClassifiesAccessDeniedAsReachable(t *testing.T) {
	original := dialContext
	t.Cleanup(func() { dialContext = original })
	dialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		raw := "HTTP/1.1 403 Forbidden\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
		return newScriptedConn(raw), nil
	}

	target, err := url.Parse("http://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result, err := Check(context.Background(), target, net.ParseIP("93.184.216.34"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.StatusCode != 403 {
		t.Fatalf("expected 403, got %d", result.StatusCode)
	}
	if result.Status != "http_error" || result.Reason != "http_access_denied" {
		t.Fatalf("expected http_access_denied, got %#v", result)
	}
}

func TestClassifyTimeout(t *testing.T) {
	var netErr net.Error = &timeoutError{}
	if got := classifyError(netErr); got != "timeout" {
		t.Fatalf("expected timeout, got %q", got)
	}
}

func TestFailureReasons(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantReason string
	}{
		{name: "hostname", err: x509.HostnameError{Host: "example.com"}, wantReason: "tls_certificate_hostname_mismatch"},
		{name: "unknown authority", err: x509.UnknownAuthorityError{}, wantReason: "tls_certificate_untrusted"},
		{name: "refused", err: errors.New("dial tcp 93.184.216.34:80: connect: connection refused"), wantReason: "connection_refused"},
		{name: "timeout", err: &timeoutError{}, wantReason: "connection_timeout"},
		{name: "handshake", err: errors.New("tls: handshake failure"), wantReason: "tls_handshake_failed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := failureFromError(tt.err)
			if info.reason != tt.wantReason {
				t.Fatalf("expected %q, got %q", tt.wantReason, info.reason)
			}
		})
	}
}

type timeoutError struct{}

func (*timeoutError) Error() string   { return "timeout" }
func (*timeoutError) Timeout() bool   { return true }
func (*timeoutError) Temporary() bool { return true }

func scriptedResponse(body string) string {
	return fmt.Sprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body),
		body,
	)
}

func newScriptedConn(raw string) net.Conn {
	return &scriptedConn{
		reader:    strings.NewReader(raw),
		requested: make(chan struct{}),
	}
}

// scriptedConn holds the scripted response back until the transport has written
// the request. Otherwise net/http's readLoop can consume the response before
// it knows to expect one and treats it as an unsolicited idle-channel reply.
type scriptedConn struct {
	reader    *strings.Reader
	requested chan struct{}
	once      sync.Once
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	<-c.requested
	return c.reader.Read(p)
}

func (c *scriptedConn) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.requested) })
	return len(p), nil
}
func (c *scriptedConn) Close() error { return nil }
func (c *scriptedConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 80}
}
func (c *scriptedConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(93, 184, 216, 34), Port: 80}
}
func (c *scriptedConn) SetDeadline(_ time.Time) error      { return nil }
func (c *scriptedConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *scriptedConn) SetWriteDeadline(_ time.Time) error { return nil }

var _ io.Reader = (*scriptedConn)(nil)
