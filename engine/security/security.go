// Package security contains address validation shared by all diagnostic checks.
package security

import (
	"net"
	"strings"
)

var specialCIDRs = []string{
	"100.64.0.0/10",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"2001:db8::/32",
}

// IsBlockedIP reports whether IP is private, special-purpose, or otherwise
// unsafe to connect to from the diagnostic engine.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}

	if v4 := ip.To4(); v4 != nil {
		if v4.IsLoopback() || v4.IsPrivate() || v4.IsLinkLocalUnicast() || v4.IsUnspecified() || v4.IsMulticast() {
			return true
		}
	} else if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}

	for _, cidr := range specialCIDRs {
		_, network, err := net.ParseCIDR(cidr)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

// FirstValidIP returns the first resolved address that is safe to connect to.
func FirstValidIP(values []string) net.IP {
	for _, value := range values {
		ip := net.ParseIP(strings.TrimSpace(value))
		if ip != nil && !IsBlockedIP(ip) {
			return ip
		}
	}
	return nil
}

// IsBlockedHost rejects localhost names and literal IP hosts that must never
// be contacted. Hostnames that need resolution are handled by IsBlockedIP after DNS.
func IsBlockedHost(host string) bool {
	host = trimHost(host)
	if host == "localhost" || hasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	if ip != nil {
		return IsBlockedIP(ip)
	}
	return false
}

func trimHost(host string) string {
	for len(host) > 0 && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= 'A' && host[i] <= 'Z' {
			host = host[:i] + string(host[i]+32) + host[i+1:]
		}
	}
	return host
}

func hasSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && s[len(s)-len(suffix):] == suffix
}
