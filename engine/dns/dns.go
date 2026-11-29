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

// lookupIPAddr is replaceable in tests so DNS behaviour is deterministic.
var lookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return (&net.Resolver{PreferGo: true}).LookupIPAddr(ctx, host)
}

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
	Stage      string  `json:"stage,omitempty"`
	Reason     string  `json:"reason,omitempty"`
	Note       string  `json:"note,omitempty"`
}

// Check resolves host and validates every returned address.
func Check(ctx context.Context, host string) (Result, error) {
	result := Result{
		Status:  "failed",
		Records: Records{A: []string{}, AAAA: []string{}},
		Stage:   "dns",
	}

	start := time.Now()
	addresses, err := lookupIPAddr(ctx, host)
	result.DurationMS = time.Since(start).Milliseconds()

	if err != nil {
		var dnsErr *net.DNSError
		switch {
		case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &dnsErr) && dnsErr.IsTimeout):
			result.Status = "timeout"
			result.Reason = "dns_timeout"
			result.Note = "DNS lookup timed out."
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			result.Status = "nxdomain"
			result.Reason = "dns_not_found"
			result.Note = "The hostname could not be found."
		default:
			result.Status = "failed"
			result.Reason = "dns_failed"
			result.Note = "DNS lookup failed."
		}
		return result, err
	}

	for _, address := range addresses {
		if security.IsBlockedIP(address.IP) {
			result.Status = "blocked"
			result.Reason = "dns_blocked_address"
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
		result.Reason = "dns_no_addresses"
		result.Note = "DNS returned no usable addresses."
		return result, errors.New("no usable addresses")
	}

	result.Status = "success"
	return result, nil
}
