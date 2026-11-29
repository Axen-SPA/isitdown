// Package redirectcheck follows HTTP redirects with full revalidation per hop.
package redirectcheck

import (
	"context"
	"errors"
	"net/url"
	"time"

	"github.com/axensystem/isitdown/engine/dns"
	httpcheck "github.com/axensystem/isitdown/engine/http"
	"github.com/axensystem/isitdown/engine/security"
)

// MaxRedirects is the default hop limit.
const MaxRedirects = 5

// ErrBlocked means a redirect target was rejected for security reasons.
var ErrBlocked = errors.New("blocked target")

// checkDNS and checkHTTP are replaceable in tests so redirect chains do not
// depend on external DNS or HTTP behaviour.
var (
	checkDNS  = dns.Check
	checkHTTP = httpcheck.Check
)

// Hop is one step in the redirect chain.
type Hop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code,omitempty"`
	Location   string `json:"location,omitempty"`
}

// Result is the JSON representation of a redirect check.
type Result struct {
	Status            string `json:"status"`
	Count             int    `json:"count"`
	FinalURL          string `json:"final_url,omitempty"`
	FinalStatus       string `json:"final_status,omitempty"`
	FinalContentClass string `json:"final_content_class,omitempty"`
	Chain             []Hop  `json:"chain,omitempty"`
	Stage             string `json:"stage,omitempty"`
	Reason            string `json:"reason,omitempty"`
	Note              string `json:"note,omitempty"`
}

// Check follows redirects from start, validating every new destination.
func Check(ctx context.Context, start *url.URL) Result {
	result := Result{
		Status:   "success",
		Count:    0,
		FinalURL: start.String(),
		Chain:    []Hop{},
	}

	current := *start
	visited := make(map[string]bool)

	for {
		key := current.String()
		if visited[key] {
			result.Status = "loop"
			result.FinalURL = key
			result.Stage = "redirect"
			result.Reason = "redirect_loop"
			result.Note = "A redirect loop was detected."
			return result
		}
		visited[key] = true

		if err := validateTarget(&current); err != nil {
			result.Status = err.Error()
			result.FinalURL = key
			result.Stage = "redirect"
			result.Reason = redirectReason(err)
			result.Note = "The redirect target was rejected."
			return result
		}

		dnsCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		dnsResult, dnsErr := checkDNS(dnsCtx, current.Hostname())
		cancel()

		if errors.Is(dnsErr, dns.ErrBlocked) {
			result.Status = "blocked"
			result.FinalURL = key
			result.Stage = "redirect"
			result.Reason = "redirect_blocked_target"
			result.Note = "The redirect target resolved to a blocked address."
			return result
		}
		if dnsErr != nil {
			result.Status = "failed"
			result.FinalURL = key
			result.Stage = "dns"
			result.Reason = "redirect_dns_failed"
			result.Note = "DNS failed for the redirect target."
			return result
		}

		addresses := make([]string, 0, len(dnsResult.Records.A)+len(dnsResult.Records.AAAA))
		addresses = append(addresses, dnsResult.Records.A...)
		addresses = append(addresses, dnsResult.Records.AAAA...)
		pinned := security.FirstValidIP(addresses)
		if pinned == nil {
			result.Status = "blocked"
			result.FinalURL = key
			result.Stage = "redirect"
			result.Reason = "redirect_blocked_target"
			result.Note = "No safe address was available for the redirect target."
			return result
		}

		httpResult, httpErr := checkHTTP(ctx, &current, pinned)
		if errors.Is(httpErr, httpcheck.ErrBlocked) {
			result.Status = "blocked"
			result.FinalURL = key
			result.Stage = "redirect"
			result.Reason = "redirect_blocked_target"
			result.Note = "The HTTP check rejected the redirect target."
			return result
		}

		result.Chain = append(result.Chain, Hop{
			URL:        key,
			StatusCode: httpResult.StatusCode,
			Location:   httpResult.Location,
		})
		result.FinalURL = key
		result.FinalStatus = httpResult.Status
		result.FinalContentClass = httpResult.ContentClass
		result.Reason = httpResult.Reason
		result.Stage = httpResult.Stage
		if httpResult.Note != "" {
			result.Note = httpResult.Note
		}

		if httpResult.Location == "" || httpResult.StatusCode < 300 || httpResult.StatusCode >= 400 {
			return result
		}

		if result.Count >= MaxRedirects {
			result.Status = "too_many_redirects"
			result.FinalURL = key
			result.Stage = "redirect"
			result.Reason = "too_many_redirects"
			result.Note = "The redirect limit was reached."
			return result
		}

		next, err := current.Parse(httpResult.Location)
		if err != nil {
			result.Status = "failed"
			result.FinalURL = key
			result.Stage = "redirect"
			result.Reason = "redirect_invalid_target"
			result.Note = "The redirect Location could not be parsed."
			return result
		}
		result.Count++
		current = *next
	}
}

func validateTarget(target *url.URL) error {
	if target.Scheme != "http" && target.Scheme != "https" {
		return errors.New("unsupported_scheme")
	}
	if target.User != nil {
		return errors.New("invalid")
	}
	if port := target.Port(); port != "" && port != "80" && port != "443" {
		return errors.New("invalid")
	}
	if target.Hostname() == "" || security.IsBlockedHost(target.Hostname()) {
		return errors.New("blocked")
	}
	return nil
}

func redirectReason(err error) string {
	switch err.Error() {
	case "blocked":
		return "redirect_blocked_target"
	case "unsupported_scheme":
		return "redirect_unsupported_scheme"
	default:
		return "redirect_invalid_target"
	}
}
