// Package resolver defines the DNS lookup surface every subclean check uses.
//
// Production code uses DNS, which wraps net.Resolver with a per-lookup timeout.
// Tests and the audit orchestrator can swap in any Resolver implementation for
// deterministic, offline runs.
package resolver

import (
	"context"
	"errors"
	"net"
	"time"
)

// Resolver abstracts the DNS operations subclean needs. Implementations must be
// safe for concurrent use.
type Resolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupTXT(ctx context.Context, host string) ([]string, error)
	LookupNS(ctx context.Context, domain string) ([]*net.NS, error)
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
}

// DNS is the default Resolver backed by net.Resolver. Each lookup inherits the
// caller's context and is bounded by Timeout.
type DNS struct {
	Resolver *net.Resolver
	Timeout  time.Duration
}

// New returns a DNS resolver with the given per-lookup timeout. A non-positive
// timeout selects 5 seconds. It forces Go's native resolver (PreferGo) so
// LookupCNAME keeps returning a dangling CNAME target instead of failing the
// whole lookup, and so negative answers carry consistent DNSError flags across
// platforms that would otherwise use a libc resolver.
func New(timeout time.Duration) *DNS {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &DNS{Resolver: &net.Resolver{PreferGo: true}, Timeout: timeout}
}

func (d *DNS) netResolver() *net.Resolver {
	if d.Resolver != nil {
		return d.Resolver
	}
	return net.DefaultResolver
}

func (d *DNS) timeout() time.Duration {
	if d.Timeout <= 0 {
		return 5 * time.Second
	}
	return d.Timeout
}

func (d *DNS) LookupCNAME(ctx context.Context, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout())
	defer cancel()
	return d.netResolver().LookupCNAME(ctx, host)
}

func (d *DNS) LookupTXT(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout())
	defer cancel()
	return d.netResolver().LookupTXT(ctx, host)
}

func (d *DNS) LookupNS(ctx context.Context, domain string) ([]*net.NS, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout())
	defer cancel()
	return d.netResolver().LookupNS(ctx, domain)
}

func (d *DNS) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout())
	defer cancel()
	return d.netResolver().LookupIP(ctx, "ip", host)
}

// IsNotFound reports whether err is a definitive DNS negative answer
// (NXDOMAIN or NODATA) as opposed to a timeout or transport failure.
func IsNotFound(err error) bool {
	if err == nil {
		return false
	}
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok {
		return dnsErr.IsNotFound
	}
	return false
}
