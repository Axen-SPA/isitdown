// Package dns resolves A and AAAA records and rejects unsafe addresses.
package dns

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/axensystem/isitdown/engine/security"
)

// ErrBlocked means at least one resolved address is private or special-purpose.
var ErrBlocked = errors.New("blocked target")

// Records holds resolved IP addresses.
type Records struct {
	A    []string `json:"A"`
	AAAA []string `json:"AAAA"`
}

// Result is the JSON representation of a DNS check.
type Result struct {
	Status     string  `json:"status"`
	Records    Records `json:"records"`
	DurationMS int64   `json:"duration_ms,omitempty"`
	Note       string  `json:"note,omitempty"`
}

// Check resolves host and validates every returned address.
func Check(ctx context.Context, host string) (Result, error) {
	result := Result{
		Status:  "failed",
		Records: Records{A: []string{}, AAAA: []string{}},
	}

	start := time.Now()
	resolver := &net.Resolver{PreferGo: true}
	addresses, err := resolver.LookupIPAddr(ctx, host)
	result.DurationMS = time.Since(start).Milliseconds()

	if err != nil {
		var dnsErr *net.DNSError
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			result.Status = "timeout"
			result.Note = "DNS lookup timed out."
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			result.Status = "nxdomain"
			result.Note = "The hostname could not be found."
		default:
			result.Status = "failed"
			result.Note = "DNS lookup failed."
		}
		return result, err
	}

	for _, address := range addresses {
		if security.IsBlockedIP(address.IP) {
			result.Status = "blocked"
			result.Note = "DNS resolved to a private or special-purpose address."
			return result, ErrBlocked
		}
		if v4 := address.IP.To4(); v4 != nil {
			result.Records.A = append(result.Records.A, v4.String())
		} else {
			result.Records.AAAA = append(result.Records.AAAA, address.IP.String())
		}
	}

	if len(result.Records.A) == 0 && len(result.Records.AAAA) == 0 {
		result.Status = "failed"
		result.Note = "DNS returned no usable addresses."
		return result, errors.New("no usable addresses")
	}

	result.Status = "success"
	return result, nil
}
