package dataplane

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DoHConfig is the DNS-over-HTTPS endpoint (RFC 8484) the dataplane answers
// intercepted queries with.
//
// The addresses are resolved by the Electron side before the capture routes
// exist. The helper cannot resolve the host itself: with the adapter owning
// the default route, its own lookup would come straight back into this stack,
// and a name that resolves to several addresses has to contribute all of them
// so a request never leaves through an address the routes do not keep off the
// adapter.
type DoHConfig struct {
	URL       string
	Addresses []netip.Addr
}

const (
	// dohTimeout bounds one exchange, including the handshake of a connection
	// it has to open. It is shorter than dnsTimeout on purpose: a query the
	// endpoint cannot answer must still reach the network resolver in time for
	// the application to see an answer rather than a stall.
	dohTimeout = 3 * time.Second
	// dohRetryAfter is how long the plain resolver is used on its own after an
	// endpoint failed, so a blocked or unreachable one does not cost every
	// query the timeout above.
	dohRetryAfter = 30 * time.Second
)

// DoHResolver posts DNS queries to one endpoint over the physical interface.
type DoHResolver struct {
	endpoint  string
	addresses []netip.Addr
	port      uint16
	client    *http.Client

	mu   sync.Mutex
	next int
	// failedUntil is when the endpoint may be tried again after a failure;
	// zero while it is healthy.
	failedUntil time.Time
}

// NewDoHResolver returns a resolver for config, or an error when the endpoint
// is not an https URL or has no address to dial.
func NewDoHResolver(config DoHConfig, direct DirectDialer) (*DoHResolver, error) {
	return newDoHResolver(config, direct, nil)
}

// newDoHResolver takes a TLS configuration for tests; production always
// verifies the endpoint certificate against the URL host.
func newDoHResolver(config DoHConfig, direct DirectDialer, tlsConfig *tls.Config) (*DoHResolver, error) {
	if direct == nil {
		return nil, errors.New("DNS-over-HTTPS needs a direct dialer")
	}
	parsed, err := url.Parse(strings.TrimSpace(config.URL))
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
		return nil, fmt.Errorf("the endpoint must be an https URL: %q", config.URL)
	}
	port := uint16(443)
	if raw := parsed.Port(); raw != "" {
		parsedPort, portErr := strconv.ParseUint(raw, 10, 16)
		if portErr != nil || parsedPort == 0 {
			return nil, fmt.Errorf("the endpoint has an invalid port: %q", raw)
		}
		port = uint16(parsedPort)
	}
	addresses := make([]netip.Addr, 0, len(config.Addresses))
	seen := make(map[netip.Addr]struct{}, len(config.Addresses))
	for _, address := range config.Addresses {
		address = address.WithZone("").Unmap()
		if !address.IsValid() {
			continue
		}
		if _, duplicate := seen[address]; duplicate {
			continue
		}
		seen[address] = struct{}{}
		addresses = append(addresses, address)
	}
	if len(addresses) == 0 {
		return nil, errors.New("the endpoint has no address to dial")
	}

	if tlsConfig == nil {
		tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12, ServerName: parsed.Hostname()}
	} else {
		tlsConfig = tlsConfig.Clone()
	}

	resolver := &DoHResolver{endpoint: parsed.String(), addresses: addresses, port: port}
	resolver.client = &http.Client{
		Transport: &http.Transport{
			// Every connection goes through the interface-pinned dialer: a socket
			// that let Windows choose would be routed into the adapter this
			// dataplane owns.
			DialContext: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
				return direct.DialTCP(ctx, resolver.nextAddress())
			},
			ForceAttemptHTTP2:   true,
			TLSClientConfig:     tlsConfig,
			TLSHandshakeTimeout: dohTimeout,
			MaxIdleConns:        8,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     30 * time.Second,
		},
	}
	return resolver, nil
}

// nextAddress hands out the endpoint addresses in turn, so a name with several
// records is tried on all of them.
func (r *DoHResolver) nextAddress() netip.AddrPort {
	r.mu.Lock()
	defer r.mu.Unlock()
	address := r.addresses[r.next%len(r.addresses)]
	r.next = (r.next + 1) % len(r.addresses)
	return netip.AddrPortFrom(address, r.port)
}

// available reports whether the endpoint may be tried right now.
func (r *DoHResolver) available(now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return now.After(r.failedUntil)
}

func (r *DoHResolver) noteFailure(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failedUntil = now.Add(dohRetryAfter)
}

func (r *DoHResolver) noteSuccess() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failedUntil = time.Time{}
}

// exchange posts one query and returns the endpoint answer.
func (r *DoHResolver) exchange(ctx context.Context, query []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, dohTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/dns-message")
	request.Header.Set("Accept", "application/dns-message")
	response, err := r.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the endpoint answered HTTP %d", response.StatusCode)
	}
	return io.ReadAll(io.LimitReader(response.Body, dnsMaxMessageBytes))
}

// dohAnswer checks an endpoint response against the query it was sent for and
// returns the message to hand back to the application.
//
// The ID is not compared: RFC 8484 asks DoH clients to send ID 0 so responses
// stay cacheable, so an endpoint that follows it answers with an ID that
// matches nothing. The question is what identifies the exchange here, and the
// query ID is written back into the copy the application receives.
func dohAnswer(query dnsExchange, response []byte) ([]byte, bool) {
	candidate, ok := parseDNSExchange(response)
	if !ok || !candidate.response {
		return nil, false
	}
	if candidate.questions != query.questions || candidate.name != query.name ||
		candidate.qtype != query.qtype || candidate.qclass != query.qclass {
		return nil, false
	}
	answer := make([]byte, len(response))
	copy(answer, response)
	binary.BigEndian.PutUint16(answer[0:2], query.id)
	return answer, true
}
