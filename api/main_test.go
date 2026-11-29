package main

import "testing"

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
		{name: "mailto", input: "mailto:test@example.com", wantErr: "UNSUPPORTED_SCHEME"},
		{name: "credentials", input: "https://user:pass@example.com", wantErr: "INVALID_URL"},
		{name: "bad port", input: "https://example.com:8080", wantErr: "INVALID_URL"},
		{name: "no host", input: "https://", wantErr: "INVALID_URL"},
		{name: "localhost", input: "http://localhost", wantErr: "BLOCKED_TARGET"},
		{name: "loopback v4", input: "http://127.0.0.1", wantErr: "BLOCKED_TARGET"},
		{name: "private v4", input: "http://192.168.1.1", wantErr: "BLOCKED_TARGET"},
		{name: "metadata", input: "http://169.254.169.254", wantErr: "BLOCKED_TARGET"},
		{name: "loopback v6", input: "http://[::1]", wantErr: "BLOCKED_TARGET"},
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
