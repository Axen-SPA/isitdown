package sslcheck

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestCheckNotApplicableForHTTP(t *testing.T) {
	target, err := url.Parse("http://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result := Check(context.Background(), target, net.ParseIP("93.184.216.34"))
	if result.Status != "not_applicable" {
		t.Fatalf("expected not_applicable, got %q", result.Status)
	}
}

func TestCheckRejectsBlockedIP(t *testing.T) {
	target, err := url.Parse("https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result := Check(context.Background(), target, net.ParseIP("127.0.0.1"))
	if result.Status != "blocked" || result.Reason != "blocked_target" {
		t.Fatalf("expected blocked/blocked_target, got %q/%q", result.Status, result.Reason)
	}
}

func TestClassifyExpiredCertificate(t *testing.T) {
	now := time.Now()
	cert := newCertificate(t, "example.com", now.Add(-48*time.Hour), now.Add(-24*time.Hour))

	result := classifyCertificate(cert, "example.com", now, nil)
	if result.Status != "expired" || result.Reason != "tls_certificate_expired" {
		t.Fatalf("expected expired/tls_certificate_expired, got %q/%q", result.Status, result.Reason)
	}
	if result.Valid {
		t.Fatal("expired certificate must not be valid")
	}
}

func TestClassifyHostnameMismatch(t *testing.T) {
	now := time.Now()
	cert := newCertificate(t, "other.example", now.Add(-time.Hour), now.Add(24*time.Hour))

	result := classifyCertificate(cert, "example.com", now, nil)
	if result.Status != "invalid" || result.Reason != "tls_certificate_hostname_mismatch" {
		t.Fatalf("expected hostname mismatch, got %q/%q", result.Status, result.Reason)
	}
	if !strings.Contains(result.Note, "hostname") {
		t.Fatalf("expected hostname note, got %q", result.Note)
	}
}

func TestClassifyValidCertificate(t *testing.T) {
	now := time.Now()
	cert := newCertificate(t, "example.com", now.Add(-time.Hour), now.Add(90*24*time.Hour))

	result := classifyCertificate(cert, "example.com", now, nil)
	if result.Status != "valid" || !result.Valid {
		t.Fatalf("expected valid certificate, got %#v", result)
	}
	if result.Reason != "" {
		t.Fatalf("valid certificate should not carry a failure reason, got %q", result.Reason)
	}
}

func newCertificate(t *testing.T, host string, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		DNSNames:              []string{host},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
