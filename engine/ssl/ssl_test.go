package sslcheck

import (
	"context"
	"net"
	"net/url"
	"testing"
)

func TestCheckNotApplicableForHTTP(t *testing.T) {
	target, err := url.Parse("http://example.com")
	if err != nil {
		t.Fatal(err)
	}
	result := Check(context.Background(), target, net.ParseIP("104.20.23.154"))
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
	if result.Status != "blocked" {
		t.Fatalf("expected blocked, got %q", result.Status)
	}
}
