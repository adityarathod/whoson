package tracker

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adityarathod/whoson/router"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{now: t} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fakeFetcher struct {
	mu      sync.Mutex
	devices []router.Device
	conns   []router.Connection
	calls   int
}

func (f *fakeFetcher) Set(devices []router.Device, conns []router.Connection) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.devices = devices
	f.conns = conns
}

func (f *fakeFetcher) DevicesAndConnections(context.Context) ([]router.Device, []router.Connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return append([]router.Device(nil), f.devices...), append([]router.Connection(nil), f.conns...), nil
}

type fakeDNSSource struct {
	mu      sync.Mutex
	name    string
	answers []DNSAnswer
}

func (s *fakeDNSSource) Name() string {
	if s.name == "" {
		return "synthetic"
	}
	return s.name
}

func (s *fakeDNSSource) Set(answers []DNSAnswer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.answers = answers
}

func (s *fakeDNSSource) Fetch(context.Context) ([]DNSAnswer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]DNSAnswer(nil), s.answers...), nil
}

type fakePTR struct {
	hosts map[string]string
}

func (p *fakePTR) LookupHost(_ context.Context, ip string) (string, error) {
	return p.hosts[ip], nil
}

func TestParseDnsmasqLog_StandardAndExtraAndCNAME(t *testing.T) {
	now := time.Date(2026, 4, 21, 10, 5, 0, 0, time.UTC)
	fixture := strings.Join([]string{
		// Standard log-queries with CNAME chain
		"Apr 21 10:00:01 router dnsmasq[1234]: query[A] www.alpha.example from 192.168.50.10",
		"Apr 21 10:00:01 router dnsmasq[1234]: forwarded www.alpha.example to 1.1.1.1",
		"Apr 21 10:00:01 router dnsmasq[1234]: reply www.alpha.example is <CNAME>",
		"Apr 21 10:00:01 router dnsmasq[1234]: reply edge.cdn.example is 198.51.100.10",
		// Standard cached reply
		"Apr 21 10:00:05 dnsmasq[1234]: query[A] api.beta.example from 192.168.50.11",
		"Apr 21 10:00:05 dnsmasq[1234]: cached api.beta.example is 198.51.100.20",
		// NXDOMAIN and 0.0.0.0 must be ignored
		"Apr 21 10:00:06 dnsmasq[1234]: query[A] blocked.example from 192.168.50.10",
		"Apr 21 10:00:06 dnsmasq[1234]: reply blocked.example is 0.0.0.0",
		// log-queries=extra with serial IDs for interleaved clients
		"Apr 21 10:01:00 dnsmasq[1234]: 91 192.168.50.10/50001 query[A] gamma.example from 192.168.50.10",
		"Apr 21 10:01:00 dnsmasq[1234]: 92 192.168.50.11/50002 query[A] delta.example from 192.168.50.11",
		"Apr 21 10:01:00 dnsmasq[1234]: 92 192.168.50.11/50002 reply delta.example is 203.0.113.44",
		"Apr 21 10:01:00 dnsmasq[1234]: 91 192.168.50.10/50001 reply gamma.example is <CNAME>",
		"Apr 21 10:01:00 dnsmasq[1234]: 91 192.168.50.10/50001 reply alias.gamma.example is 203.0.113.33",
	}, "\n")

	answers := ParseDnsmasqLog(fixture, now, 3*time.Minute)
	if len(answers) != 4 {
		t.Fatalf("expected 4 answers, got %d: %+v", len(answers), answers)
	}

	checks := []struct {
		client, domain, ip string
	}{
		{"192.168.50.10", "www.alpha.example", "198.51.100.10"},
		{"192.168.50.11", "api.beta.example", "198.51.100.20"},
		{"192.168.50.11", "delta.example", "203.0.113.44"},
		{"192.168.50.10", "gamma.example", "203.0.113.33"},
	}
	for i, want := range checks {
		got := answers[i]
		if got.ClientIP != want.client || got.Domain != want.domain || got.IP != want.ip {
			t.Errorf("answer[%d] = {%s, %s, %s}, want {%s, %s, %s}",
				i, got.ClientIP, got.Domain, got.IP, want.client, want.domain, want.ip)
		}
		if got.TTL != 3*time.Minute {
			t.Errorf("answer[%d] TTL = %s, want 3m", i, got.TTL)
		}
	}
}

func TestParseAdGuardQueryLog(t *testing.T) {
	fixture := `{
		"data": [
			{
				"time": "2026-04-21T10:00:00Z",
				"client": "192.168.50.10",
				"question": {"name": "App.Example.COM.", "type": "A"},
				"answer": [
					{"type": "CNAME", "value": "edge.example.net", "ttl": 60},
					{"type": "A", "value": "198.51.100.42", "ttl": 300}
				]
			},
			{
				"time": "2026-04-21T10:00:05Z",
				"ip": "192.168.50.12",
				"question": {"name": "v6.example.org", "type": "AAAA"},
				"answer": [
					{"type": "AAAA", "value": "2001:db8::5", "ttl": 120}
				]
			}
		]
	}`

	answers, err := ParseAdGuardQueryLog([]byte(fixture), 5*time.Minute)
	if err != nil {
		t.Fatalf("ParseAdGuardQueryLog error: %v", err)
	}
	if len(answers) != 2 {
		t.Fatalf("expected 2 answers, got %d: %+v", len(answers), answers)
	}
	if answers[0].ClientIP != "192.168.50.10" || answers[0].Domain != "app.example.com" || answers[0].IP != "198.51.100.42" || answers[0].TTL != 60*time.Second {
		t.Errorf("unexpected answer[0] (expected min CNAME TTL 60s): %+v", answers[0])
	}
	if answers[1].ClientIP != "192.168.50.12" || answers[1].Domain != "v6.example.org" || answers[1].IP != "2001:db8::5" || answers[1].TTL != 120*time.Second {
		t.Errorf("unexpected answer[1]: %+v", answers[1])
	}
}

func TestOptInIsolationAndLookupWithoutConnection(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	fetcher := &fakeFetcher{}
	dns := &fakeDNSSource{}
	storePath := filepath.Join(t.TempDir(), "domains.json")

	tr, err := New(Config{
		StorePath:      storePath,
		Window:         time.Hour,
		BucketDuration: 10 * time.Minute,
		Now:            clock.Now,
	}, fetcher, dns, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	macA := "AA:AA:AA:AA:AA:01"
	macB := "BB:BB:BB:BB:BB:02"
	fetcher.Set(
		[]router.Device{
			{MAC: macA, IP: "192.168.50.10", IsOnline: "1"},
			{MAC: macB, IP: "192.168.50.20", IsOnline: "1"},
		},
		[]router.Connection{
			{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "40001", DstIP: "198.51.100.1", DstPort: "443", State: "ESTABLISHED"},
			{Proto: "tcp", SrcIP: "192.168.50.20", SrcPort: "40002", DstIP: "198.51.100.2", DstPort: "443", State: "ESTABLISHED"},
			// Local LAN connection must be ignored
			{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "40003", DstIP: "192.168.50.1", DstPort: "53", State: "ESTABLISHED"},
		},
	)
	dns.Set([]DNSAnswer{
		{ClientIP: "192.168.50.10", Domain: "alpha.example", IP: "198.51.100.1", ObservedAt: clock.Now(), TTL: 5 * time.Minute},
		// Lookup with NO connection must never appear in rankings
		{ClientIP: "192.168.50.10", Domain: "lookup-only.example", IP: "198.51.100.99", ObservedAt: clock.Now(), TTL: 5 * time.Minute},
		{ClientIP: "192.168.50.20", Domain: "beta.example", IP: "198.51.100.2", ObservedAt: clock.Now(), TTL: 5 * time.Minute},
	})

	// Default is OFF for all devices: PollOnce should not even hit the router.
	if err := tr.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce error: %v", err)
	}
	if fetcher.calls != 0 {
		t.Fatalf("expected 0 router calls when no devices are opted in, got %d", fetcher.calls)
	}
	if r := tr.Report(macA, 0); r.Enabled || len(r.Domains) != 0 {
		t.Fatalf("expected device A disabled by default, got %+v", r)
	}

	// Opt in ONLY device A.
	if err := tr.SetTracking(macA, true, 10); err != nil {
		t.Fatalf("SetTracking error: %v", err)
	}
	if err := tr.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce error: %v", err)
	}

	repA := tr.Report(macA, 0)
	if !repA.Enabled || len(repA.Domains) != 1 || repA.Domains[0].Domain != "alpha.example" || repA.Domains[0].Count != 1 {
		t.Fatalf("unexpected device A report: %+v", repA)
	}
	if repA.Coverage.TotalConnections != 1 || repA.Coverage.Attributed != 1 {
		t.Fatalf("expected local LAN conn excluded and 1 attributed conn, got %+v", repA.Coverage)
	}

	// Device B must remain completely isolated and uncollected.
	repB := tr.Report(macB, 0)
	if repB.Enabled || len(repB.Domains) != 0 || repB.Coverage.TotalConnections != 0 {
		t.Fatalf("expected device B untracked and empty, got %+v", repB)
	}
	if _, hasCache := tr.dnsCache[macB]; hasCache {
		t.Fatalf("expected no DNS cache stored for non-opted-in device B")
	}
}

func TestRepeatedPollsDeduplication(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	fetcher := &fakeFetcher{}
	dns := &fakeDNSSource{}
	tr, err := New(Config{
		Window:         time.Hour,
		BucketDuration: 10 * time.Minute,
		Now:            clock.Now,
	}, fetcher, dns, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	mac := "AA:AA:AA:AA:AA:01"
	_ = tr.SetTracking(mac, true, 10)
	dev := []router.Device{{MAC: mac, IP: "192.168.50.10", IsOnline: "1"}}
	dns.Set([]DNSAnswer{
		{ClientIP: "192.168.50.10", Domain: "stream.example", IP: "198.51.100.10", ObservedAt: clock.Now(), TTL: 10 * time.Minute},
	})

	// Poll 1: ESTABLISHED
	fetcher.Set(dev, []router.Connection{
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "50001", DstIP: "198.51.100.10", DstPort: "443", State: "ESTABLISHED"},
	})
	_ = tr.PollOnce(context.Background())

	// Poll 2: same 5-tuple still ESTABLISHED
	clock.Advance(10 * time.Second)
	_ = tr.PollOnce(context.Background())

	// Poll 3: same 5-tuple transitioned to TIME_WAIT -> still the same connection!
	clock.Advance(10 * time.Second)
	fetcher.Set(dev, []router.Connection{
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "50001", DstIP: "198.51.100.10", DstPort: "443", State: "TIME_WAIT"},
	})
	_ = tr.PollOnce(context.Background())

	rep := tr.Report(mac, 0)
	if len(rep.Domains) != 1 || rep.Domains[0].Count != 1 {
		t.Fatalf("expected single connection counted once across 3 polls, got %+v", rep.Domains)
	}

	// Poll 4: connection disappears, plus a second distinct ephemeral port opens -> count becomes 2.
	clock.Advance(10 * time.Second)
	fetcher.Set(dev, []router.Connection{
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "50002", DstIP: "198.51.100.10", DstPort: "443", State: "ESTABLISHED"},
	})
	_ = tr.PollOnce(context.Background())

	// Poll 5: original port 50001 reused for a brand new connection after disappearing -> count becomes 3.
	clock.Advance(10 * time.Second)
	fetcher.Set(dev, []router.Connection{
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "50002", DstIP: "198.51.100.10", DstPort: "443", State: "ESTABLISHED"},
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "50001", DstIP: "198.51.100.10", DstPort: "443", State: "ESTABLISHED"},
	})
	_ = tr.PollOnce(context.Background())

	rep = tr.Report(mac, 0)
	if len(rep.Domains) != 1 || rep.Domains[0].Count != 3 {
		t.Fatalf("expected 3 distinct connections, got %+v", rep.Domains)
	}
}

func TestRankingLimitWindowAndEviction(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	fetcher := &fakeFetcher{}
	dns := &fakeDNSSource{}
	tr, err := New(Config{
		Window:              30 * time.Minute,
		BucketDuration:      10 * time.Minute,
		DefaultLimit:        2,
		MaxLimit:            10,
		MaxDomainsPerDevice: 3, // strict bound to verify eviction
		Now:                 clock.Now,
	}, fetcher, dns, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	mac := "AA:AA:AA:AA:AA:01"
	_ = tr.SetTracking(mac, true, 2)
	dev := []router.Device{{MAC: mac, IP: "192.168.50.10", IsOnline: "1"}}

	// 4 distinct domains with counts: top=4, mid=3, third=2, evicted=1
	dns.Set([]DNSAnswer{
		{ClientIP: "192.168.50.10", Domain: "top.example", IP: "198.51.100.1", ObservedAt: clock.Now(), TTL: 10 * time.Minute},
		{ClientIP: "192.168.50.10", Domain: "mid.example", IP: "198.51.100.2", ObservedAt: clock.Now(), TTL: 10 * time.Minute},
		{ClientIP: "192.168.50.10", Domain: "third.example", IP: "198.51.100.3", ObservedAt: clock.Now(), TTL: 10 * time.Minute},
		{ClientIP: "192.168.50.10", Domain: "evicted.example", IP: "198.51.100.4", ObservedAt: clock.Now(), TTL: 10 * time.Minute},
	})
	var conns []router.Connection
	addConns := func(dstIP string, n int, basePort int) {
		for i := 0; i < n; i++ {
			conns = append(conns, router.Connection{
				Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: fmt.Sprintf("%d", basePort+i),
				DstIP: dstIP, DstPort: "443", State: "ESTABLISHED",
			})
		}
	}
	addConns("198.51.100.1", 4, 41000)
	addConns("198.51.100.2", 3, 42000)
	addConns("198.51.100.3", 2, 43000)
	addConns("198.51.100.4", 1, 44000)
	fetcher.Set(dev, conns)
	_ = tr.PollOnce(context.Background())

	// Stored limit is 2 -> top 2 returned.
	rep2 := tr.Report(mac, 0)
	if len(rep2.Domains) != 2 || rep2.Domains[0].Domain != "top.example" || rep2.Domains[0].Count != 4 ||
		rep2.Domains[1].Domain != "mid.example" || rep2.Domains[1].Count != 3 {
		t.Fatalf("unexpected top-2 report: %+v", rep2.Domains)
	}

	// Requesting limit=10 still sees at most MaxDomainsPerDevice=3 because evicted.example was evicted!
	repAll := tr.Report(mac, 10)
	if len(repAll.Domains) != 3 {
		t.Fatalf("expected eviction bound of 3 domains, got %d: %+v", len(repAll.Domains), repAll.Domains)
	}
	for _, d := range repAll.Domains {
		if d.Domain == "evicted.example" {
			t.Fatalf("expected evicted.example to be evicted, still present: %+v", repAll.Domains)
		}
	}

	// Advance clock past the 30m window -> old bucket expires completely!
	clock.Advance(45 * time.Minute)
	repExpired := tr.Report(mac, 10)
	if len(repExpired.Domains) != 0 || repExpired.Coverage.TotalConnections != 0 {
		t.Fatalf("expected old bucket expired after window, got %+v", repExpired)
	}
}

func TestDHCPAddressReassignment(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	fetcher := &fakeFetcher{}
	dns := &fakeDNSSource{}
	tr, err := New(Config{
		Window:         time.Hour,
		BucketDuration: 10 * time.Minute,
		Now:            clock.Now,
	}, fetcher, dns, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	macA := "AA:AA:AA:AA:AA:01"
	macB := "BB:BB:BB:BB:BB:02"
	_ = tr.SetTracking(macA, true, 10)
	_ = tr.SetTracking(macB, true, 10)

	// Step 1: Device A owns 192.168.50.10, resolves alpha.example -> 198.51.100.10, connects.
	t0 := clock.Now()
	fetcher.Set(
		[]router.Device{{MAC: macA, IP: "192.168.50.10", IsOnline: "1"}},
		[]router.Connection{
			{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "50001", DstIP: "198.51.100.10", DstPort: "443", State: "ESTABLISHED"},
		},
	)
	dns.Set([]DNSAnswer{
		{ClientIP: "192.168.50.10", Domain: "alpha.example", IP: "198.51.100.10", ObservedAt: t0, TTL: 5 * time.Minute},
	})
	_ = tr.PollOnce(context.Background())

	// Step 2: DHCP reassigns 192.168.50.10 to Device B, and Device A moves to 192.168.50.25!
	// Note: the old DNS answer from t0 for 192.168.50.10 is STILL in the DNS log feed.
	clock.Advance(30 * time.Second)
	t1 := clock.Now()
	fetcher.Set(
		[]router.Device{
			{MAC: macA, IP: "192.168.50.25", IsOnline: "1"},
			{MAC: macB, IP: "192.168.50.10", IsOnline: "1"},
		},
		[]router.Connection{
			// Device A opens a new connection from its new IP .25
			{Proto: "tcp", SrcIP: "192.168.50.25", SrcPort: "50010", DstIP: "198.51.100.25", DstPort: "443", State: "ESTABLISHED"},
			// Device B opens a connection from .10 to the same IP 198.51.100.10 WITHOUT making its own DNS query
			{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "50001", DstIP: "198.51.100.10", DstPort: "443", State: "ESTABLISHED"},
		},
	)
	dns.Set([]DNSAnswer{
		// Stale pre-reassignment answer from t0 for .10 (must NOT be attributed to Device B!)
		{ClientIP: "192.168.50.10", Domain: "alpha.example", IP: "198.51.100.10", ObservedAt: t0, TTL: 5 * time.Minute},
		// Fresh answer for Device A at its new IP .25
		{ClientIP: "192.168.50.25", Domain: "after-move.example", IP: "198.51.100.25", ObservedAt: t1, TTL: 5 * time.Minute},
	})
	_ = tr.PollOnce(context.Background())

	// Device A must keep alpha.example AND add after-move.example.
	repA := tr.Report(macA, 10)
	if len(repA.Domains) != 2 {
		t.Fatalf("expected Device A to retain history and track on new IP, got %+v", repA.Domains)
	}
	if repA.Domains[0].Domain != "after-move.example" || repA.Domains[1].Domain != "alpha.example" {
		t.Fatalf("unexpected Device A domains: %+v", repA.Domains)
	}

	// Device B must NOT inherit alpha.example; its connection must be unknown/no_dns!
	repB := tr.Report(macB, 10)
	if len(repB.Domains) != 0 {
		t.Fatalf("Device B must not inherit pre-reassignment DNS/history, got %+v", repB.Domains)
	}
	if repB.Coverage.NoDNS != 1 || repB.Coverage.Unknown != 1 {
		t.Fatalf("expected Device B connection counted as unknown/no_dns, got %+v", repB.Coverage)
	}
}

func TestMissingAmbiguousExpiredDNSAndPTRSeparation(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	fetcher := &fakeFetcher{}
	dns := &fakeDNSSource{name: "adguard"}
	ptr := &fakePTR{
		hosts: map[string]string{
			"198.51.100.50": "shared-cdn-edge.provider.example",
			"203.0.113.77":  "ip-only-host.provider.example",
			"192.0.2.88":    "expired-ttl-host.provider.example",
		},
	}

	tr, err := New(Config{
		Window:         time.Hour,
		BucketDuration: 10 * time.Minute,
		Now:            clock.Now,
	}, fetcher, dns, ptr)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}

	mac := "AA:AA:AA:AA:AA:01"
	_ = tr.SetTracking(mac, true, 10)
	dev := []router.Device{{MAC: mac, IP: "192.168.50.10", IsOnline: "1"}}

	t0 := clock.Now()
	dns.Set([]DNSAnswer{
		// Ambiguous: two distinct valid domains share 198.51.100.50
		{ClientIP: "192.168.50.10", Domain: "site-one.example", IP: "198.51.100.50", ObservedAt: t0, TTL: 20 * time.Second},
		{ClientIP: "192.168.50.10", Domain: "site-two.example", IP: "198.51.100.50", ObservedAt: t0, TTL: 5 * time.Minute},
		// Short-TTL record that will expire before connection at t0+30s
		{ClientIP: "192.168.50.10", Domain: "short-ttl.example", IP: "192.0.2.88", ObservedAt: t0, TTL: 10 * time.Second},
	})

	// Poll 1 at t0+5s: ambiguous shared IP + IP-only (no DNS) + firmware DstHost
	clock.Advance(5 * time.Second)
	fetcher.Set(dev, []router.Connection{
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "60001", DstIP: "198.51.100.50", DstPort: "443", State: "ESTABLISHED"},
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "60002", DstIP: "203.0.113.77", DstPort: "443", State: "ESTABLISHED"},
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "60003", DstHost: "router-ptr.provider.example", DstPort: "443", State: "ESTABLISHED"},
	})
	_ = tr.PollOnce(context.Background())

	// Poll 2 at t0+30s:
	// - short-ttl.example (TTL 10s) has expired -> connection to 192.0.2.88 must be NoDNS!
	// - site-one.example (TTL 20s) has expired, leaving ONLY site-two.example valid for 198.51.100.50!
	clock.Advance(25 * time.Second)
	fetcher.Set(dev, []router.Connection{
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "60004", DstIP: "192.0.2.88", DstPort: "443", State: "ESTABLISHED"},
		{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "60005", DstIP: "198.51.100.50", DstPort: "443", State: "ESTABLISHED"},
	})
	_ = tr.PollOnce(context.Background())

	rep := tr.Report(mac, 10)
	// ONLY site-two.example (1 connection at t0+30s) should appear in the domain ranking!
	if len(rep.Domains) != 1 || rep.Domains[0].Domain != "site-two.example" || rep.Domains[0].Count != 1 {
		t.Fatalf("expected only unambiguous site-two.example in Domains, got %+v", rep.Domains)
	}

	// Verify coverage counts: 1 attributed, 1 ambiguous, 3 no_dns (ip-only, router-ptr, expired-ttl)
	if rep.Coverage.TotalConnections != 5 || rep.Coverage.Attributed != 1 ||
		rep.Coverage.Ambiguous != 1 || rep.Coverage.NoDNS != 3 || rep.Coverage.Unknown != 4 {
		t.Fatalf("unexpected coverage: %+v", rep.Coverage)
	}

	// Unattributed destination IPs (ambiguous, IP-only, expired-TTL) must be listed separately.
	if len(rep.UnattributedIPs) != 3 {
		t.Fatalf("expected 3 unattributed IPs, got %+v", rep.UnattributedIPs)
	}
	gotIPs := map[string]int{}
	for _, entry := range rep.UnattributedIPs {
		gotIPs[entry.IP] = entry.Count
	}
	for _, wantIP := range []string{"198.51.100.50", "203.0.113.77", "192.0.2.88"} {
		if gotIPs[wantIP] != 1 {
			t.Fatalf("expected unattributed IP %s count=1, got %+v", wantIP, rep.UnattributedIPs)
		}
	}

	// PTR hostnames and router-emitted hostnames MUST appear ONLY in InferredServers, never Domains.
	if len(rep.InferredServers) != 4 {
		t.Fatalf("expected 4 separate inferred PTR servers, got %+v", rep.InferredServers)
	}
	for _, dom := range rep.Domains {
		if strings.Contains(dom.Domain, "provider.example") {
			t.Fatalf("PTR server host leaked into domain ranking: %+v", rep.Domains)
		}
	}
}

func TestRestartPersistenceAndClearOnDisable(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	storePath := filepath.Join(t.TempDir(), "whoson-domains.json")
	fetcher := &fakeFetcher{}
	dns := &fakeDNSSource{}
	mac := "AA:AA:AA:AA:AA:01"

	tr1, err := New(Config{
		StorePath:      storePath,
		Window:         24 * time.Hour,
		BucketDuration: time.Hour,
		Now:            clock.Now,
	}, fetcher, dns, nil)
	if err != nil {
		t.Fatalf("New(1) error: %v", err)
	}
	if err := tr1.SetTracking(mac, true, 15); err != nil {
		t.Fatalf("SetTracking error: %v", err)
	}
	fetcher.Set(
		[]router.Device{{MAC: mac, IP: "192.168.50.10", IsOnline: "1"}},
		[]router.Connection{
			{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "54321", DstIP: "198.51.100.55", DstPort: "443", State: "ESTABLISHED"},
		},
	)
	dns.Set([]DNSAnswer{
		{ClientIP: "192.168.50.10", Domain: "persisted.example", IP: "198.51.100.55", ObservedAt: clock.Now(), TTL: 5 * time.Minute},
	})
	if err := tr1.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce error: %v", err)
	}

	// Verify persisted file contains ONLY bounded aggregates — no raw ports or destination IPs!
	rawStore, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read store file: %v", err)
	}
	rawStr := string(rawStore)
	for _, forbidden := range []string{"54321", "198.51.100.55", "192.168.50.10", "ESTABLISHED"} {
		if strings.Contains(rawStr, forbidden) {
			t.Fatalf("persisted store leaked raw connection detail %q:\n%s", forbidden, rawStr)
		}
	}

	// Simulate server restart: create a brand-new Tracker from the same StorePath.
	tr2, err := New(Config{
		StorePath:      storePath,
		Window:         24 * time.Hour,
		BucketDuration: time.Hour,
		Now:            clock.Now,
	}, fetcher, dns, nil)
	if err != nil {
		t.Fatalf("New(2) error: %v", err)
	}
	rep := tr2.Report(mac, 0)
	if !rep.Enabled || rep.Limit != 15 || len(rep.Domains) != 1 ||
		rep.Domains[0].Domain != "persisted.example" || rep.Domains[0].Count != 1 {
		t.Fatalf("expected persisted state after restart, got %+v", rep)
	}

	// Disable tracking -> must stop collecting and immediately clear stored results!
	if err := tr2.SetTracking(mac, false, 0); err != nil {
		t.Fatalf("SetTracking(false) error: %v", err)
	}
	repAfterDisable := tr2.Report(mac, 0)
	if repAfterDisable.Enabled || len(repAfterDisable.Domains) != 0 || repAfterDisable.Coverage.TotalConnections != 0 {
		t.Fatalf("expected cleared report after disable, got %+v", repAfterDisable)
	}
	rawStoreAfter, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read store file after disable: %v", err)
	}
	if strings.Contains(string(rawStoreAfter), "persisted.example") || strings.Contains(string(rawStoreAfter), mac) {
		t.Fatalf("expected disabled device removed from store file, got:\n%s", string(rawStoreAfter))
	}

	// Restart again -> disabled device stays off and empty.
	tr3, err := New(Config{
		StorePath:      storePath,
		Window:         24 * time.Hour,
		BucketDuration: time.Hour,
		Now:            clock.Now,
	}, fetcher, dns, nil)
	if err != nil {
		t.Fatalf("New(3) error: %v", err)
	}
	if r := tr3.Report(mac, 0); r.Enabled || len(r.Domains) != 0 {
		t.Fatalf("expected disabled device to remain cleared after restart, got %+v", r)
	}
}

func TestNoDomainsLogged(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)

	clock := newFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	fetcher := &fakeFetcher{}
	dns := &fakeDNSSource{}
	ptr := &fakePTR{hosts: map[string]string{"203.0.113.99": "secret-ptr.internal.example"}}
	tr, err := New(Config{
		StorePath: filepath.Join(t.TempDir(), "store.json"),
		Now:       clock.Now,
	}, fetcher, dns, ptr)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	mac := "AA:AA:AA:AA:AA:01"
	_ = tr.SetTracking(mac, true, 10)
	fetcher.Set(
		[]router.Device{{MAC: mac, IP: "192.168.50.10", IsOnline: "1"}},
		[]router.Connection{
			{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "55555", DstIP: "198.51.100.77", DstPort: "443", State: "ESTABLISHED"},
			{Proto: "tcp", SrcIP: "192.168.50.10", SrcPort: "55556", DstIP: "203.0.113.99", DstPort: "443", State: "ESTABLISHED"},
		},
	)
	dns.Set([]DNSAnswer{
		{ClientIP: "192.168.50.10", Domain: "private-domain.secret.example", IP: "198.51.100.77", ObservedAt: clock.Now(), TTL: 5 * time.Minute},
	})
	_ = tr.PollOnce(context.Background())
	_ = tr.Report(mac, 10)
	_ = tr.SetTracking(mac, false, 0)

	logged := buf.String()
	for _, secret := range []string{"private-domain.secret.example", "secret-ptr.internal.example"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("tracked hostname %q leaked into logs:\n%s", secret, logged)
		}
	}
}

func TestDnsmasqFileSourceAndCachingPTR(t *testing.T) {
	now := time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC)
	logPath := filepath.Join(t.TempDir(), "dnsmasq.log")
	content := "Apr 21 11:59:55 dnsmasq[55]: query[A] file-src.example from 192.168.50.10\n" +
		"Apr 21 11:59:55 dnsmasq[55]: reply file-src.example is 198.51.100.88\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp dnsmasq log: %v", err)
	}

	src := &DnsmasqFileSource{
		Path:       logPath,
		DefaultTTL: 2 * time.Minute,
		Now:        func() time.Time { return now },
	}
	ans, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("DnsmasqFileSource.Fetch error: %v", err)
	}
	if len(ans) != 1 || ans[0].Domain != "file-src.example" || ans[0].IP != "198.51.100.88" {
		t.Fatalf("unexpected file source answers: %+v", ans)
	}

	// Verify CachingPTRResolver caches repeated lookups and normalizes trailing dots.
	lookups := 0
	ptr := &CachingPTRResolver{
		lookupAddr: func(_ context.Context, addr string) ([]string, error) {
			lookups++
			if addr == "198.51.100.88" {
				return []string{"Edge-Server.Provider.Example."}, nil
			}
			return nil, fmt.Errorf("not found")
		},
		timeout:     time.Second,
		positiveTTL: 10 * time.Minute,
		negativeTTL: 5 * time.Minute,
		maxEntries:  16,
		now:         func() time.Time { return now },
		cache:       make(map[string]ptrCacheEntry),
	}
	h1, err := ptr.LookupHost(context.Background(), "198.51.100.88")
	if err != nil || h1 != "edge-server.provider.example" {
		t.Fatalf("unexpected PTR lookup result: %q, err=%v", h1, err)
	}
	h2, _ := ptr.LookupHost(context.Background(), "198.51.100.88")
	if h2 != "edge-server.provider.example" || lookups != 1 {
		t.Fatalf("expected cached PTR hit (lookups=1), got host=%q lookups=%d", h2, lookups)
	}
}

func TestBackgroundStartCollectsWithoutDashboard(t *testing.T) {
	clock := newFakeClock(time.Date(2026, 4, 21, 12, 0, 0, 0, time.UTC))
	fetcher := &fakeFetcher{}
	dns := &fakeDNSSource{}
	mac := "AA:AA:AA:AA:AA:09"

	fetcher.Set(
		[]router.Device{{MAC: mac, IP: "192.168.50.15", IsOnline: "1"}},
		[]router.Connection{
			{Proto: "tcp", SrcIP: "192.168.50.15", SrcPort: "52000", DstIP: "198.51.100.15", DstPort: "443", State: "ESTABLISHED"},
		},
	)
	dns.Set([]DNSAnswer{
		{ClientIP: "192.168.50.15", Domain: "background.example", IP: "198.51.100.15", ObservedAt: clock.Now(), TTL: 5 * time.Minute},
	})

	tr, err := New(Config{
		StorePath:    filepath.Join(t.TempDir(), "bg.json"),
		PollInterval: 15 * time.Millisecond,
		Now:          clock.Now,
	}, fetcher, dns, nil)
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if err := tr.SetTracking(mac, true, 10); err != nil {
		t.Fatalf("SetTracking error: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		tr.Start(ctx)
		close(done)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		rep := tr.Report(mac, 10)
		if len(rep.Domains) == 1 && rep.Domains[0].Domain == "background.example" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	rep := tr.Report(mac, 10)
	if len(rep.Domains) != 1 || rep.Domains[0].Domain != "background.example" || rep.Domains[0].Count != 1 {
		t.Fatalf("expected background polling to collect domain while dashboard is closed, got %+v", rep)
	}
}
