package aiprovider

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type networkPolicyKey struct{}

var providerMetadataAddresses = map[netip.Addr]struct{}{
	netip.MustParseAddr("100.100.100.200"): {},
	netip.MustParseAddr("fd00:ec2::254"):   {},
}

var nonPublicProviderPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2002::/16"),
}

func WithNetworkPolicy(ctx context.Context, allowPrivate bool) context.Context {
	return context.WithValue(ctx, networkPolicyKey{}, allowPrivate)
}

func NewHTTPClient() *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	resolver := net.DefaultResolver
	transport := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		return dialResolvedAddresses(ctx, network, address, resolver.LookupNetIP, dialer.DialContext)
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func dialResolvedAddresses(
	ctx context.Context,
	network, address string,
	lookup func(context.Context, string, string) ([]netip.Addr, error),
	dial func(context.Context, string, string) (net.Conn, error),
) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	allowPrivate, _ := ctx.Value(networkPolicyKey{}).(bool)
	addresses, err := lookup(ctx, "ip", strings.Trim(host, "[]"))
	if err != nil {
		return nil, err
	}
	var lastErr error
	attempted := false
	for _, addressIP := range addresses {
		ip := addressIP.Unmap()
		if blockedProviderIP(ip, allowPrivate) {
			continue
		}
		attempted = true
		conn, dialErr := dial(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if attempted {
		return nil, lastErr
	}
	return nil, errors.New("provider endpoint resolved only to prohibited addresses")
}

func isPrivateOrSpecialProviderIP(ip netip.Addr) bool {
	if ip.IsPrivate() || ip.IsLoopback() {
		return true
	}
	for _, prefix := range nonPublicProviderPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func blockedProviderIP(ip netip.Addr, allowPrivate bool) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if _, metadata := providerMetadataAddresses[ip]; metadata {
		return true
	}
	if !allowPrivate && isPrivateOrSpecialProviderIP(ip) {
		return true
	}
	return false
}

func EndpointContext(parent context.Context, endpoint RuntimeEndpoint) (context.Context, context.CancelFunc) {
	timeout := time.Duration(endpoint.TimeoutMS) * time.Millisecond
	if timeout <= 0 || timeout > 10*time.Minute {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	return WithNetworkPolicy(ctx, endpoint.AllowPrivateNetwork), cancel
}

func ParseRetryAfter(value string, now time.Time) time.Duration {
	value = strings.TrimSpace(value)
	if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil && at.After(now) {
		return at.Sub(now)
	}
	return 0
}
