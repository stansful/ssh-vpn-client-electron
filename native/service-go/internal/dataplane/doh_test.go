package dataplane

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// dohDialer is the physical interface a resolver dials through: it records
// what it was asked for and connects to the test server instead, or fails.
type dohDialer struct {
	target netip.AddrPort
	fail   bool
	mu     sync.Mutex
	dialed []netip.AddrPort
}

func (d *dohDialer) DialTCP(ctx context.Context, destination netip.AddrPort) (net.Conn, error) {
	d.mu.Lock()
	d.dialed = append(d.dialed, destination)
	d.mu.Unlock()
	if d.fail {
		return nil, errors.New("refused")
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", d.target.String())
}

func (d *dohDialer) ListenUDP(context.Context, netip.AddrPort) (net.PacketConn, error) {
	return nil, errors.New("no udp in this test")
}

func (d *dohDialer) dialedCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.dialed)
}

// startDoHServer stands an HTTPS endpoint up and returns the dialer that
// reaches it plus a TLS configuration that trusts its certificate.
func startDoHServer(t *testing.T, handler http.HandlerFunc) (*dohDialer, *tls.Config) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	address := server.Listener.Addr().(*net.TCPAddr)
	ip, ok := netip.AddrFromSlice(address.IP)
	if !ok {
		t.Fatalf("server address %v", address.IP)
	}
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	return &dohDialer{target: netip.AddrPortFrom(ip.Unmap(), uint16(address.Port))},
		&tls.Config{RootCAs: pool, ServerName: "example.com"}
}

func TestDoHResolverPostsTheQueryAndRestoresItsID(t *testing.T) {
	const name = "blocked.example.org"
	address := netip.MustParseAddr("192.0.2.7")
	var method, contentType string
	var body []byte
	dialer, tlsConfig := startDoHServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		method, contentType = r.Method, r.Header.Get("Content-Type")
		w.Header().Set("Content-Type", "application/dns-message")
		// RFC 8484 asks clients to send ID 0, so an endpoint that follows it
		// answers with an ID that matches no query.
		_, _ = w.Write(answerTo(0, name, address))
	})
	resolver, err := newDoHResolver(DoHConfig{
		URL:       "https://example.com/dns-query",
		Addresses: []netip.Addr{netip.MustParseAddr("203.0.113.9")},
	}, dialer, tlsConfig)
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	query := buildQuery(0xbeef, name)
	exchange, ok := parseDNSExchange(query)
	if !ok {
		t.Fatal("query not parsed")
	}
	response, err := resolver.exchange(context.Background(), query)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	answer, matched := dohAnswer(exchange, response)
	if !matched {
		t.Fatal("the endpoint answer was not matched to its query")
	}
	if method != http.MethodPost || contentType != "application/dns-message" {
		t.Fatalf("endpoint saw %s %q", method, contentType)
	}
	if string(body) != string(query) {
		t.Fatal("the endpoint was sent a different query")
	}
	if got := binary.BigEndian.Uint16(answer[0:2]); got != 0xbeef {
		t.Fatalf("answer id = %#x, want the query's", got)
	}
	records := parseDNSAnswers(answer)
	if len(records) != 1 || records[0].Address != address {
		t.Fatalf("records = %+v", records)
	}
	if dialer.dialedCount() != 1 || dialer.dialed[0] != netip.MustParseAddrPort("203.0.113.9:443") {
		t.Fatalf("dialled %v, want the endpoint address on 443", dialer.dialed)
	}
}

func TestDoHAnswerRefusesAnythingButTheQuerysOwnAnswer(t *testing.T) {
	query, ok := parseDNSExchange(buildQuery(0x1234, "one.example.org"))
	if !ok {
		t.Fatal("query not parsed")
	}
	address := netip.MustParseAddr("192.0.2.1")
	if _, matched := dohAnswer(query, answerTo(0x1234, "other.example.org", address)); matched {
		t.Fatal("an answer to another question was accepted")
	}
	if _, matched := dohAnswer(query, buildQuery(0x1234, "one.example.org")); matched {
		t.Fatal("a query was accepted as an answer")
	}
	// The ID is not what identifies a DoH exchange, so a different one is
	// accepted and replaced with the query's.
	answer, matched := dohAnswer(query, answerTo(0x9999, "one.example.org", address))
	if !matched || binary.BigEndian.Uint16(answer[0:2]) != 0x1234 {
		t.Fatalf("matched = %v, id = %#x", matched, binary.BigEndian.Uint16(answer[0:2]))
	}
}

func TestNewDoHResolverRefusesAnEndpointItCannotDial(t *testing.T) {
	dialer := &dohDialer{fail: true}
	address := netip.MustParseAddr("203.0.113.9")
	cases := []struct {
		name      string
		url       string
		addresses []netip.Addr
	}{
		{"not https", "http://example.com/dns-query", []netip.Addr{address}},
		{"not a url", "example.com/dns-query", []netip.Addr{address}},
		{"no host", "https:///dns-query", []netip.Addr{address}},
		{"no address", "https://example.com/dns-query", nil},
	}
	for _, testCase := range cases {
		if _, err := newDoHResolver(DoHConfig{URL: testCase.url, Addresses: testCase.addresses}, dialer, nil); err == nil {
			t.Fatalf("%s: expected an error", testCase.name)
		}
	}
}

func TestDoHResolverStopsTryingAfterAFailure(t *testing.T) {
	resolver, err := newDoHResolver(DoHConfig{
		URL:       "https://example.com/dns-query",
		Addresses: []netip.Addr{netip.MustParseAddr("203.0.113.9")},
	}, &dohDialer{fail: true}, &tls.Config{})
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}
	now := time.Now()
	if !resolver.available(now) {
		t.Fatal("a fresh resolver is not available")
	}
	resolver.noteFailure(now)
	if resolver.available(now) {
		t.Fatal("a resolver that just failed is still tried")
	}
	if !resolver.available(now.Add(dohRetryAfter + time.Second)) {
		t.Fatal("the resolver is not tried again after the retry window")
	}
	resolver.noteSuccess()
	if !resolver.available(now) {
		t.Fatal("a healthy resolver is not tried")
	}
}

func TestDataplaneFallsBackToTheResolverWhenDoHCannotAnswer(t *testing.T) {
	dialer := &dohDialer{fail: true}
	resolver, err := newDoHResolver(DoHConfig{
		URL:       "https://example.com/dns-query",
		Addresses: []netip.Addr{netip.MustParseAddr("203.0.113.9")},
	}, dialer, &tls.Config{})
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}
	var mu sync.Mutex
	var logged []string
	plane := &Dataplane{options: Options{
		DoH: resolver,
		Log: func(level string, message string) {
			mu.Lock()
			logged = append(logged, level+": "+message)
			mu.Unlock()
		},
	}}
	query := buildQuery(0x0f0f, "site.example.org")
	exchange, ok := parseDNSExchange(query)
	if !ok {
		t.Fatal("query not parsed")
	}
	for attempt := 0; attempt < 2; attempt++ {
		answer, answered := plane.answerOverDoH(query, exchange)
		if answered || answer != nil {
			t.Fatal("an endpoint that cannot be reached answered")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(logged) != 1 || !strings.HasPrefix(logged[0], "warning: ") {
		t.Fatalf("logged = %v, want one warning", logged)
	}
	// The second query went straight to the network resolver: the endpoint is
	// in its retry window.
	if dialer.dialedCount() != 1 {
		t.Fatalf("dialled %d times, want 1", dialer.dialedCount())
	}
}
