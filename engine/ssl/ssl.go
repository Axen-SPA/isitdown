// Package sslcheck inspects a TLS certificate for a validated connection.
package sslcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"time"

	"github.com/axensystem/isitdown/engine/security"
)

// ErrBlocked means no safe IP address was available for the TLS connection.
var ErrBlocked = errors.New("blocked target")

// Result is the JSON representation of an SSL check.
type Result struct {
	Status        string `json:"status"`
	Valid         bool   `json:"valid"`
	ExpiresAt     string `json:"expires_at,omitempty"`
	DaysRemaining int    `json:"days_remaining,omitempty"`
	Issuer        string `json:"issuer,omitempty"`
	HostnameValid bool   `json:"hostname_valid,omitempty"`
	Note          string `json:"note,omitempty"`
}

// Check retrieves and verifies the certificate presented for target.
func Check(ctx context.Context, target *url.URL, pinned net.IP) Result {
	result := Result{Status: "check_failed"}

	if target.Scheme != "https" {
		result.Status = "not_applicable"
		result.Note = "HTTPS is not used."
		return result
	}
	if pinned == nil || security.IsBlockedIP(pinned) {
		result.Status = "blocked"
		result.Note = "No validated IP address was available."
		return result
	}

	port := target.Port()
	if port == "" {
		port = "443"
	}
	address := net.JoinHostPort(pinned.String(), port)
	host := target.Hostname()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		result.Note = "The TLS connection could not be established."
		return result
	}
	defer conn.Close()

	// InsecureSkipVerify is used only to obtain the certificate. Verification is
	// performed explicitly below with x509.Verify and VerifyHostname.
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		result.Note = "The TLS handshake failed."
		return result
	}

	certs := tlsConn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		result.Note = "The server did not present a certificate."
		return result
	}

	leaf := certs[0]
	now := time.Now()
	result.Issuer = leaf.Issuer.String()
	result.ExpiresAt = leaf.NotAfter.UTC().Format(time.RFC3339)
	result.DaysRemaining = int(time.Until(leaf.NotAfter).Hours() / 24)
	result.HostnameValid = leaf.VerifyHostname(host) == nil

	// The handshake exposes the full chain from the server. Feeding those
	// intermediates back into x509.Verify lets the leaf chain to a system root
	// without weakening verification or relying on AIA fetching.
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}

	verifyErr := error(errors.New("system root pool is unavailable"))
	if roots, rootErr := x509.SystemCertPool(); rootErr == nil && roots != nil {
		_, verifyErr = leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			DNSName:       host,
			CurrentTime:   now,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
	}

	status := "invalid"
	switch {
	case now.After(leaf.NotAfter):
		status = "expired"
		result.Note = "The SSL certificate has expired."
	case now.Before(leaf.NotBefore):
		status = "invalid"
		result.Note = "The certificate is not valid yet."
	case !result.HostnameValid:
		status = "invalid"
		result.Note = "The certificate does not match this hostname."
	case verifyErr != nil:
		status = "invalid"
		result.Note = "The certificate chain could not be verified."
	case result.DaysRemaining <= 30:
		status = "expiring_soon"
		result.Note = "The certificate expires within 30 days."
	default:
		status = "valid"
		result.Note = "The certificate is valid."
	}

	result.Status = status
	result.Valid = status == "valid" || status == "expiring_soon"
	return result
}
