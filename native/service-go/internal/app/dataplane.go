package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"shadowssh/service/internal/dataplane"
	"shadowssh/service/internal/protocol"
	"shadowssh/service/internal/routing"
	"shadowssh/service/internal/winroute"
)

// The tunnel itself lives in the Electron process; this service only owns the
// interception path. Starting the dataplane is therefore a separate command
// rather than part of `connect`: the transport has to be up, and its loopback
// proxy listening, before there is anywhere to send captured traffic.

// DataplaneStartPayload is the `start-dataplane` command body.
type DataplaneStartPayload struct {
	RoutingMode          routing.Mode   `json:"routingMode"`
	RoutingRules         []routing.Rule `json:"routingRules"`
	RoutingProxyDomains  []string       `json:"routingProxyDomains"`
	RoutingDirectDomains []string       `json:"routingDirectDomains"`
	// TunnelProxyEndpoint is the transport's loopback SOCKS5 inbound,
	// "127.0.0.1:<port>".
	TunnelProxyEndpoint string `json:"tunnelProxyEndpoint"`
	// ProtectedAddresses are the resolved addresses of the transport's own
	// server. The Electron side knows which address it actually connected to,
	// so it sends that rather than a hostname this process would have to
	// resolve again - possibly to a different answer.
	ProtectedAddresses []string `json:"protectedAddresses"`
	ProtectedPort      int      `json:"protectedPort"`
	// ProtectedPorts lists the other ports of the same server the transport
	// sends to, as ports and ranges: "443,20000-30000". Only Hysteria 2 port
	// hopping sends it; it is empty for every other transport.
	ProtectedPorts string `json:"protectedPorts"`
	// UDPSupported reports whether the transport can carry datagrams. Xray can;
	// the SSH connection protocol cannot, and a selected process's UDP is then
	// dropped rather than leaked.
	// DoHUrl is the DNS-over-HTTPS endpoint intercepted queries are answered
	// with, and DoHAddresses the addresses its host resolves to - resolved on
	// the Electron side, before the capture routes exist. Empty means the
	// network's own resolver, as before.
	DoHUrl       string   `json:"dohUrl"`
	DoHAddresses []string `json:"dohAddresses"`

	UDPSupported bool   `json:"udpSupported"`
	EnforceIPv6  bool   `json:"enforceIpv6"`
	AdapterName  string `json:"adapterName"`
	JournalPath  string `json:"journalPath"`

	// DirectProcesses are the processes whose flows always go direct: the
	// transport's own, so its dials to a server address the protected routes
	// do not cover are not captured and proxied back into it. Each is named
	// by its process ID and image name; any other program with that name is
	// routed as usual. Only the Xray bridge sends it, for its Xray child;
	// older clients leave it out.
	DirectProcesses []DirectProcessPayload `json:"directProcesses"`
}

// DirectProcessPayload is one entry of DataplaneStartPayload.DirectProcesses.
type DirectProcessPayload struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"`
}

const defaultAdapterName = "Shadow SSH"

func (a *App) handleStartDataplane(ctx context.Context, command protocol.Command) protocol.CommandResult {
	var payload DataplaneStartPayload
	if err := decodePayload(command.Payload, &payload); err != nil {
		return protocol.CommandResult{Response: protocol.Error(command.ID, err)}
	}
	policy, endpoint, protectedAddresses, err := payload.compile()
	if err != nil {
		return protocol.CommandResult{Response: protocol.Error(command.ID, err)}
	}
	a.reportSkippedRules(payload.RoutingRules)
	// The journal path comes from the client and is written with this
	// process's rights, so it is checked before an adapter exists to clean up,
	// and a linked data folder is followed to where it really is.
	journalPath, err := winroute.ResolveJournalPath(payload.JournalPath)
	if err != nil {
		return protocol.CommandResult{Response: protocol.Error(command.ID, err)}
	}
	payload.JournalPath = journalPath

	// Everything the adapter and the routing table were built from. A change
	// to any of it cannot be applied by swapping the policy, because the
	// policy does not own the routes.
	signature := payload.infrastructureSignature()

	a.dataplaneMu.Lock()
	defer a.dataplaneMu.Unlock()
	if a.dataplane != nil {
		if a.dataplaneSignature == signature {
			// A routing change while the dataplane is up is a policy swap, not
			// a restart: tearing the adapter down would drop every live
			// connection for a change that only affects the next one.
			a.dataplane.UpdatePolicy(policy)
			a.dataplanePolicy = policy
			return a.ok(command.ID, protocol.Accepted(), diagnostic("info", "TUN dataplane routing policy updated."))
		}
		// A different signature means the transport reconnected, moved its
		// loopback proxy, or changed which servers or ports must stay excluded.
		// Keeping the running dataplane would forward selected flows to a port
		// nothing is listening on, or leave a stale host route behind.
		//
		// Its Close runs once, so the old runner is finished whatever it
		// reports (see stopDataplane). One that came down leaving routing
		// changes to the journal is logged, and the start below recovers them
		// first.
		runner := a.dataplane
		a.dataplanePolicy = nil
		a.dataplaneSignature = ""
		if err := a.closeDataplaneRunner(ctx, runner); err != nil {
			a.logDiagnostic("warning", "TUN dataplane teardown before restart was incomplete: "+err.Error())
		}
		a.dataplane = nil
	}

	// A DoH endpoint that cannot be used costs the session its privacy, not
	// its traffic: the dataplane falls back to the network's resolver.
	doh, dohErr := payload.doh()
	if dohErr != nil {
		a.logDiagnostic("warning", "DNS-over-HTTPS is off for this session: "+dohErr.Error())
	}

	adapterName := strings.TrimSpace(payload.AdapterName)
	if adapterName == "" {
		adapterName = defaultAdapterName
	}
	runner, err := dataplane.StartWindows(ctx, dataplane.WindowsOptions{
		AdapterName:        adapterName,
		JournalPath:        payload.JournalPath,
		Policy:             policy,
		TunnelEndpoint:     endpoint,
		ProtectedAddresses: protectedAddresses,
		EnforceIPv6:        payload.EnforceIPv6,
		DoH:                doh,
		Log:                a.logDiagnostic,
		OnFatal:            a.dataplaneFailed,
	})
	if err != nil {
		return protocol.CommandResult{
			Response: protocol.Error(command.ID, err),
			Events:   []any{diagnostic("warning", "TUN dataplane did not start: "+err.Error())},
		}
	}
	a.dataplane = runner
	a.dataplanePolicy = policy
	a.dataplaneSignature = signature
	return a.ok(command.ID, protocol.Accepted(), diagnostic("info", "TUN dataplane started."))
}

func (a *App) handleStopDataplane(ctx context.Context, command protocol.Command) protocol.CommandResult {
	if err := a.stopDataplane(ctx); err != nil {
		return protocol.CommandResult{
			Response: protocol.Error(command.ID, err),
			Events:   []any{diagnostic("error", "TUN dataplane teardown failed: "+err.Error())},
		}
	}
	return a.ok(command.ID, protocol.Accepted(), diagnostic("info", "TUN dataplane stopped."))
}

// stopDataplane is idempotent so disconnect, shutdown and an explicit stop can
// all call it without coordinating.
//
// The caller's context is deliberately not used for the teardown itself. It is
// routinely already cancelled - the client went away, the service is being
// signalled - and every `netsh` undo would then fail instantly, leaving the
// machine captured with nothing forwarding.
//
// The budget is its own, too. cleanupContext allows five seconds, which is
// right for the no-op ClearRouting it was written for and far too short here: a
// teardown shells out to netsh once per route it installed, and a rollback cut
// off half way is what leaves the next connect unable to bring the adapter back
// up at all.
//
// A runner's Close runs its teardown once. It either succeeds or takes the
// dataplane down and leaves what it could not undo to the journal, returning
// dataplane.ErrLeftForRecovery: retrying could only fail the same way, and the
// next start recovers the journal first. Either way the runner is finished, so
// it is let go once Close returns, and the error is the caller's to report. A
// later stop or disconnect then finds nothing to close, which is true; a
// repeated Shutdown reports its incomplete teardown again (see Shutdown). The
// signature is cleared at once, so no start request mistakes a runner that is
// coming down for a dataplane that is still running.
func (a *App) stopDataplane(ctx context.Context) error {
	a.dataplaneMu.Lock()
	runner := a.dataplane
	a.dataplanePolicy = nil
	a.dataplaneSignature = ""
	a.dataplaneMu.Unlock()
	if runner == nil {
		return nil
	}
	err := a.closeDataplaneRunner(ctx, runner)
	a.dataplaneMu.Lock()
	defer a.dataplaneMu.Unlock()
	if a.dataplane == runner {
		a.dataplane = nil
	}
	return err
}

// closeDataplaneRunner closes runner on the teardown budget.
func (a *App) closeDataplaneRunner(ctx context.Context, runner *dataplane.Runner) error {
	teardownCtx, cancel := dataplaneTeardownContext(ctx)
	defer cancel()
	return a.closeRunner(teardownCtx, runner)
}

// dataplaneTeardownTimeout bounds a whole dataplane teardown: a routing
// rollback plus closing the adapter.
const dataplaneTeardownTimeout = 3 * time.Minute

func dataplaneTeardownContext(parent context.Context) (context.Context, context.CancelFunc) {
	_ = parent
	return context.WithTimeout(context.Background(), dataplaneTeardownTimeout)
}

// doh reads the endpoint out of the payload. An endpoint without a usable
// address is refused rather than started: the helper cannot resolve the
// host itself, so there would be nothing to dial.
func (p DataplaneStartPayload) doh() (dataplane.DoHConfig, error) {
	url := strings.TrimSpace(p.DoHUrl)
	if url == "" {
		return dataplane.DoHConfig{}, nil
	}
	addresses := make([]netip.Addr, 0, len(p.DoHAddresses))
	for _, raw := range p.DoHAddresses {
		address, err := netip.ParseAddr(strings.TrimSpace(raw))
		if err != nil {
			return dataplane.DoHConfig{}, fmt.Errorf("dohAddresses contains %q: %w", raw, err)
		}
		addresses = append(addresses, address.Unmap())
	}
	if len(addresses) == 0 {
		return dataplane.DoHConfig{}, errors.New("the endpoint has no address to dial")
	}
	return dataplane.DoHConfig{URL: url, Addresses: addresses}, nil
}

// dohAddresses are the payload's endpoint addresses, sorted so equal sets
// give equal signatures.
func dohAddresses(raw []string) []string {
	addresses := append([]string(nil), raw...)
	sort.Strings(addresses)
	return addresses
}

func (p DataplaneStartPayload) infrastructureSignature() string {
	addresses := append([]string(nil), p.ProtectedAddresses...)
	sort.Strings(addresses)
	return strings.Join([]string{
		strings.TrimSpace(p.TunnelProxyEndpoint),
		strconv.Itoa(p.ProtectedPort),
		// The hop ports install no route of their own, but a new list means a
		// new server profile, the same as a new protectedPort.
		strings.TrimSpace(p.ProtectedPorts),
		strings.Join(addresses, ","),
		strconv.FormatBool(p.EnforceIPv6),
		strconv.FormatBool(p.UDPSupported),
		strings.TrimSpace(p.AdapterName),
		strings.TrimSpace(p.JournalPath),
		// The endpoint is read when the dataplane starts, so a change to it is
		// a restart rather than a policy swap.
		strings.TrimSpace(p.DoHUrl),
		strings.Join(dohAddresses(p.DoHAddresses), ","),
	}, "|")
}

func (p DataplaneStartPayload) compile() (*dataplane.Policy, netip.AddrPort, []netip.Addr, error) {
	endpoint, err := netip.ParseAddrPort(strings.TrimSpace(p.TunnelProxyEndpoint))
	if err != nil {
		return nil, netip.AddrPort{}, nil, fmt.Errorf("tunnelProxyEndpoint must be host:port: %w", err)
	}
	if !endpoint.Addr().IsLoopback() {
		// The dataplane forwards selected traffic into this endpoint. Anything
		// but loopback would either leave the machine unprotected or be routed
		// straight back into the adapter.
		return nil, netip.AddrPort{}, nil, errors.New("tunnelProxyEndpoint must be on loopback")
	}
	if err := validateRouting(p.RoutingMode, p.RoutingRules, p.RoutingProxyDomains); err != nil {
		return nil, netip.AddrPort{}, nil, err
	}
	// A list that cannot be read is refused rather than skipped: the transport
	// would come up with its hop ports unguarded and only fail where the host
	// route is missing, which is the one place nobody is looking.
	protectedPorts, err := parsePortList(p.ProtectedPorts)
	if err != nil {
		return nil, netip.AddrPort{}, nil, err
	}

	var protectedAddresses []netip.Addr
	var protectedEndpoints []netip.AddrPort
	for _, raw := range p.ProtectedAddresses {
		address, parseErr := netip.ParseAddr(strings.TrimSpace(raw))
		if parseErr != nil {
			return nil, netip.AddrPort{}, nil, fmt.Errorf("protectedAddresses contains %q: %w", raw, parseErr)
		}
		address = address.Unmap()
		protectedAddresses = append(protectedAddresses, address)
		if p.ProtectedPort > 0 && p.ProtectedPort <= 65535 {
			protectedEndpoints = append(protectedEndpoints, netip.AddrPortFrom(address, uint16(p.ProtectedPort)))
		}
	}

	directProcesses := make([]dataplane.ProcessIdentity, 0, len(p.DirectProcesses))
	for _, process := range p.DirectProcesses {
		if process.PID == 0 {
			return nil, netip.AddrPort{}, nil, errors.New("directProcesses must name each process by a non-zero pid")
		}
		directProcesses = append(directProcesses, dataplane.ProcessIdentity{PID: process.PID, Name: process.Name})
	}

	policy := dataplane.NewPolicy(dataplane.Config{
		Mode:               p.RoutingMode,
		Rules:              p.RoutingRules,
		ProxyDomains:       p.RoutingProxyDomains,
		DirectDomains:      p.RoutingDirectDomains,
		ProtectedEndpoints: protectedEndpoints,
		ProtectedPorts:     protectedPorts,
		DirectProcesses:    directProcesses,
		UDPSupported:       p.UDPSupported,
	})
	return policy, endpoint, protectedAddresses, nil
}

// parsePortList reads a comma-separated list of ports and inclusive ranges,
// "443,20000-30000", in the form hysteria2-link.ts normalises a link's ports
// to. Like that parser it tolerates spaces and puts a reversed range in order.
// An empty list protects no extra ports.
func parsePortList(list string) ([]dataplane.PortRange, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	items := strings.Split(list, ",")
	ranges := make([]dataplane.PortRange, 0, len(items))
	for _, item := range items {
		rawFirst, rawLast, isRange := strings.Cut(item, "-")
		if !isRange {
			rawLast = rawFirst
		}
		first, firstOK := parsePort(rawFirst)
		last, lastOK := parsePort(rawLast)
		if !firstOK || !lastOK {
			return nil, fmt.Errorf("protectedPorts contains %q: expected a port or a range of ports between 1 and 65535", strings.TrimSpace(item))
		}
		if first > last {
			first, last = last, first
		}
		ranges = append(ranges, dataplane.PortRange{First: first, Last: last})
	}
	return ranges, nil
}

func parsePort(raw string) (uint16, bool) {
	value, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
	if err != nil || value == 0 {
		return 0, false
	}
	return uint16(value), true
}
