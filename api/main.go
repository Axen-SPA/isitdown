package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/axensystem/isitdown/engine/dns"
	httpcheck "github.com/axensystem/isitdown/engine/http"
	redirectcheck "github.com/axensystem/isitdown/engine/redirect"
	"github.com/axensystem/isitdown/engine/security"
	sslcheck "github.com/axensystem/isitdown/engine/ssl"
)

const version = "1.0.0"

var allowedOrigins = map[string]bool{
	"https://isitdown.axen.jp":     true,
	"https://www.isitdown.axen.jp": true,
	"http://localhost:3000":        true,
	"http://localhost:5173":        true,
}

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	var body errorBody
	body.Error.Code = code
	body.Error.Message = message
	writeJSON(w, status, body)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if allowedOrigins[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"version": version,
	})
}

func validateURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("INVALID_URL")
	}

	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		// keep as-is
	} else if matched, _ := regexp.MatchString(`^[a-zA-Z][a-zA-Z0-9+.-]*:`, raw); matched {
		return "", errors.New("UNSUPPORTED_SCHEME")
	} else {
		raw = "https://" + raw
	}

	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("INVALID_URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("UNSUPPORTED_SCHEME")
	}
	if u.User != nil {
		return "", errors.New("INVALID_URL")
	}
	if u.Port() != "" && u.Port() != "80" && u.Port() != "443" {
		return "", errors.New("INVALID_URL")
	}
	if security.IsBlockedHost(u.Hostname()) {
		return "", errors.New("BLOCKED_TARGET")
	}
	return u.String(), nil
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "chk_stub"
	}
	return "chk_" + hex.EncodeToString(b)
}

func check(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		URL string `json:"url"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_URL", "A valid JSON body with a url field is required.")
		return
	}

	normalized, err := validateURL(req.URL)
	if err != nil {
		switch err.Error() {
		case "UNSUPPORTED_SCHEME":
			writeError(w, http.StatusBadRequest, "UNSUPPORTED_SCHEME", "Only http and https are supported.")
		case "BLOCKED_TARGET":
			writeError(w, http.StatusForbidden, "BLOCKED_TARGET", "This target is blocked for security reasons.")
		default:
			writeError(w, http.StatusBadRequest, "INVALID_URL", "The provided URL is invalid.")
		}
		return
	}

	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	target, err := url.Parse(normalized)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_URL", "The provided URL is invalid.")
		return
	}

	dnsCtx, dnsCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dnsCancel()

	dnsResult, dnsErr := dns.Check(dnsCtx, target.Hostname())
	if errors.Is(dnsErr, dns.ErrBlocked) {
		writeError(w, http.StatusForbidden, "BLOCKED_TARGET", "This target resolved to a blocked address.")
		return
	}

	httpResult := httpcheck.Result{Status: "failed", Note: "Skipped because DNS failed."}
	sslResult := sslcheck.Result{Status: "check_failed", Note: "Skipped because DNS failed."}
	redirectResult := redirectcheck.Result{Status: "success", Count: 0, FinalURL: normalized, Chain: []redirectcheck.Hop{}}
	if dnsErr == nil {
		addresses := make([]string, 0, len(dnsResult.Records.A)+len(dnsResult.Records.AAAA))
		addresses = append(addresses, dnsResult.Records.A...)
		addresses = append(addresses, dnsResult.Records.AAAA...)
		pinned := security.FirstValidIP(addresses)

		var httpErr error
		httpResult, httpErr = httpcheck.Check(ctx, target, pinned)
		if errors.Is(httpErr, httpcheck.ErrBlocked) {
			writeError(w, http.StatusForbidden, "BLOCKED_TARGET", "No safe address was available for the HTTP check.")
			return
		}

		sslResult = sslcheck.Check(ctx, target, pinned)
		if sslResult.Status == "blocked" {
			writeError(w, http.StatusForbidden, "BLOCKED_TARGET", "No safe address was available for the SSL check.")
			return
		}

		if httpResult.Status == "redirect" {
			redirectResult = redirectcheck.Check(ctx, target)
			if redirectResult.Status == "blocked" {
				writeError(w, http.StatusForbidden, "BLOCKED_TARGET", "A redirect target was blocked.")
				return
			}
		}
	}

	effectiveHTTPStatus := httpResult.Status
	if httpResult.Status == "redirect" && redirectResult.Status == "success" && redirectResult.FinalStatus != "" {
		effectiveHTTPStatus = redirectResult.FinalStatus
	}

	overall := "UNKNOWN"
	switch {
	case dnsErr != nil:
		overall = "DOWN"
	case redirectResult.Status == "loop" || redirectResult.Status == "too_many_redirects" ||
		redirectResult.Status == "failed" || redirectResult.Status == "unsupported_scheme" || redirectResult.Status == "invalid":
		overall = "DEGRADED"
	case sslResult.Status == "expired" || sslResult.Status == "invalid":
		overall = "DEGRADED"
	case effectiveHTTPStatus == "success" && (sslResult.Status == "valid" || sslResult.Status == "expiring_soon" || sslResult.Status == "not_applicable"):
		overall = "HEALTHY"
	case effectiveHTTPStatus == "http_error" || effectiveHTTPStatus == "server_error" || effectiveHTTPStatus == "redirect" ||
		effectiveHTTPStatus == "timeout" || effectiveHTTPStatus == "unreachable" || effectiveHTTPStatus == "tls_error" ||
		sslResult.Status == "check_failed":
		overall = "DEGRADED"
	default:
		overall = "DOWN"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":          newID(),
		"url":         normalized,
		"status":      overall,
		"checked_at":  time.Now().UTC().Format(time.RFC3339),
		"duration_ms": time.Since(started).Milliseconds(),
		"checks": map[string]any{
			"dns":      dnsResult,
			"http":     httpResult,
			"ssl":      sslResult,
			"redirect": redirectResult,
		},
		"note": "All v1 diagnostic checks are implemented.",
	})
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", health)
	mux.HandleFunc("POST /api/v1/check", check)

	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	server := &http.Server{
		Addr:              ":" + port,
		Handler:           withCORS(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	log.Printf("IsItDown API listening on :%s", port)
	log.Fatal(server.ListenAndServe())
}
