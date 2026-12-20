package tracker

import (
	"context"
	"fmt"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/adityarathod/whoson/router"
)

const MethodologyNote = "Counts distinct outbound connections observed per poll window. Background requests count; short connections that open and close between polls may be missed."

// DataFetcher supplies the router's current device table and active NAT connections.
type DataFetcher interface {
	DevicesAndConnections(ctx context.Context) ([]router.Device, []router.Connection, error)
}

// Config configures a Tracker instance.
type Config struct {
	StorePath                   string
	Window                      time.Duration
	BucketDuration              time.Duration
	PollInterval                time.Duration
	DefaultLimit                int
	MaxLimit                    int
	MaxDomainsPerDevice         int
	MaxUnattributedIPsPerDevice int
	MaxInferredServersPerDevice int
	ClockSkew                   time.Duration
	Now                         func() time.Time
}

func (c Config) withDefaults() Config {
	if c.Window <= 0 {
		c.Window = 24 * time.Hour
	}
	if c.BucketDuration <= 0 {
		b := c.Window / 24
		if b < time.Minute {
			b = time.Minute
		}
		if b > time.Hour {
			b = time.Hour
		}
		if b > c.Window {
			b = c.Window
		}
		c.BucketDuration = b
	}
	if c.PollInterval <= 0 {
		c.PollInterval = 10 * time.Second
	}
	if c.DefaultLimit <= 0 {
		c.DefaultLimit = 10
	}
	if c.MaxLimit <= 0 {
		c.MaxLimit = 100
	}
	if c.DefaultLimit > c.MaxLimit {
		c.DefaultLimit = c.MaxLimit
	}
	if c.MaxDomainsPerDevice <= 0 {
		c.MaxDomainsPerDevice = 100
	}
	if c.MaxUnattributedIPsPerDevice <= 0 {
		c.MaxUnattributedIPsPerDevice = c.MaxDomainsPerDevice
	}
	if c.MaxInferredServersPerDevice <= 0 {
		c.MaxInferredServersPerDevice = 32
	}
	if c.ClockSkew < 0 {
		c.ClockSkew = 0
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c
}

// TrackingStatus describes whether domain tracking is enabled for a device.
// It intentionally excludes any tracked domains or counts.
type TrackingStatus struct {
	Enabled bool `json:"enabled"`
	Limit   int  `json:"limit"`
}

// DomainCount is a ranked domain entry for a tracked client.
type DomainCount struct {
	Domain string `json:"domain"`
	Count  int    `json:"count"`
}

// IPCount is a ranked destination IP entry for outbound connections whose
// domain could not be attributed (missing or ambiguous DNS evidence).
type IPCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}

// InferredServerCount is a reverse-DNS (PTR) server hostname entry, kept
// strictly separate from the authoritative domain ranking.
type InferredServerCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// Coverage summarizes attribution coverage across observed outbound connections.
type Coverage struct {
	TotalConnections int    `json:"total_connections"`
	Attributed       int    `json:"attributed_connections"`
	Unknown          int    `json:"unknown_connections"`
	Ambiguous        int    `json:"ambiguous_connections"`
	NoDNS            int    `json:"no_dns_connections"`
	DNSSource        string `json:"dns_source"`
}

// DeviceReport is the per-device domain tracking report served by
// GET /api/devices/{mac}/domains.
type DeviceReport struct {
	MAC             string                `json:"mac"`
	Enabled         bool                  `json:"enabled"`
	Limit           int                   `json:"limit"`
	WindowSeconds   int64                 `json:"window_seconds"`
	WindowLabel     string                `json:"window_label"`
	Domains         []DomainCount         `json:"domains"`
	UnattributedIPs []IPCount             `json:"unattributed_ips,omitempty"`
	InferredServers []InferredServerCount `json:"inferred_servers,omitempty"`
	Coverage        Coverage              `json:"coverage"`
	Note            string                `json:"note"`
}

type connKey struct {
	mac     string
	proto   string
	srcIP   string
	srcPort string
	dst     string
	dstPort string
}

type dnsCacheEntry struct {
	observedAt time.Time
	expiresAt  time.Time
}

// Tracker maintains opt-in, per-device top-N domain rankings correlated from
// router connections and optional DNS resolver evidence.
type Tracker struct {
	cfg       Config
	fetcher   DataFetcher
	dnsSource DNSSource
	ptr       PTRResolver

	mu           sync.RWMutex
	devices      map[string]*persistedDevice
	activeConns  map[connKey]time.Time
	dnsCache     map[string]map[string]map[string]dnsCacheEntry // mac -> dstIP -> domain -> entry
	lastIPOwner  map[string]string                              // ip -> last MAC that owned it
	ipOwnerSince map[string]time.Time                           // ip -> time ownership changed
	deviceIP     map[string]string                              // mac -> last known IP

	saveMu sync.Mutex
}

// NormalizeMAC normalizes a MAC address to uppercase trimmed form.
func NormalizeMAC(mac string) string {
	return strings.ToUpper(strings.TrimSpace(mac))
}

// New creates a Tracker and loads any previously persisted bounded aggregates.
func New(cfg Config, fetcher DataFetcher, dnsSource DNSSource, ptr PTRResolver) (*Tracker, error) {
	cfg = cfg.withDefaults()
	if dnsSource == nil {
		dnsSource = NoneDNSSource{}
	}

	sf, err := loadStore(cfg.StorePath)
	if err != nil {
		return nil, err
	}

	t := &Tracker{
		cfg:          cfg,
		fetcher:      fetcher,
		dnsSource:    dnsSource,
		ptr:          ptr,
		devices:      make(map[string]*persistedDevice),
		activeConns:  make(map[connKey]time.Time),
		dnsCache:     make(map[string]map[string]map[string]dnsCacheEntry),
		lastIPOwner:  make(map[string]string),
		ipOwnerSince: make(map[string]time.Time),
		deviceIP:     make(map[string]string),
	}

	now := cfg.Now()
	for mac, d := range sf.Devices {
		norm := NormalizeMAC(mac)
		if norm == "" || d == nil || !d.Enabled {
			continue
		}
		d.Limit = t.clampLimit(d.Limit)
		t.pruneDeviceLocked(d, now)
		t.enforceBoundsLocked(d)
		t.devices[norm] = d
	}

	return t, nil
}

// Start runs the background polling loop until ctx is cancelled.
// Polling runs independently of whether any dashboard clients are connected,
// and skips router/DNS queries whenever no devices are opted in.
func (t *Tracker) Start(ctx context.Context) {
	ticker := time.NewTicker(t.cfg.PollInterval)
	defer ticker.Stop()

	// Perform an initial poll shortly after startup if any devices were persisted as enabled.
	if t.hasEnabledDevices() {
		if err := t.PollOnce(ctx); err != nil && ctx.Err() == nil {
			log.Printf("domain tracker poll error: %v", err)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !t.hasEnabledDevices() {
				continue
			}
			if err := t.PollOnce(ctx); err != nil && ctx.Err() == nil {
				log.Printf("domain tracker poll error: %v", err)
			}
		}
	}
}

func (t *Tracker) hasEnabledDevices() bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, d := range t.devices {
		if d.Enabled {
			return true
		}
	}
	return false
}

func (t *Tracker) clampLimit(limit int) int {
	if limit <= 0 {
		return t.cfg.DefaultLimit
	}
	if limit > t.cfg.MaxLimit {
		return t.cfg.MaxLimit
	}
	return limit
}

// SetTracking enables or disables domain tracking for a device MAC.
// When enabled is false, tracking stops immediately and all stored and in-memory
// results for that device are cleared.
func (t *Tracker) SetTracking(mac string, enabled bool, limit int) error {
	norm := NormalizeMAC(mac)
	if norm == "" {
		return fmt.Errorf("invalid MAC address")
	}

	t.mu.Lock()
	if !enabled {
		delete(t.devices, norm)
		delete(t.dnsCache, norm)
		for k := range t.activeConns {
			if k.mac == norm {
				delete(t.activeConns, k)
			}
		}
	} else {
		d, exists := t.devices[norm]
		if !exists {
			d = &persistedDevice{
				Enabled:   true,
				Limit:     t.clampLimit(limit),
				EnabledAt: t.cfg.Now().UTC(),
			}
			t.devices[norm] = d
		} else {
			d.Enabled = true
			if limit > 0 {
				d.Limit = t.clampLimit(limit)
			} else {
				d.Limit = t.clampLimit(d.Limit)
			}
		}
	}
	snapshot := t.snapshotStoreLocked()
	t.mu.Unlock()

	return t.persistSnapshot(snapshot)
}

// TrackingStatuses returns the current opt-in state and limit per tracked MAC.
// It does not expose any domains or connection counts.
func (t *Tracker) TrackingStatuses() map[string]TrackingStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]TrackingStatus, len(t.devices))
	for mac, d := range t.devices {
		if d.Enabled {
			out[mac] = TrackingStatus{
				Enabled: true,
				Limit:   t.clampLimit(d.Limit),
			}
		}
	}
	return out
}

// Report returns the bounded top-N domain ranking and attribution coverage for
// a single device MAC. If limitOverride > 0, it overrides the stored limit for
// this response (clamped to MaxLimit).
func (t *Tracker) Report(mac string, limitOverride int) DeviceReport {
	norm := NormalizeMAC(mac)
	now := t.cfg.Now()

	t.mu.RLock()
	defer t.mu.RUnlock()

	report := DeviceReport{
		MAC:           norm,
		Enabled:       false,
		Limit:         t.cfg.DefaultLimit,
		WindowSeconds: int64(t.cfg.Window.Seconds()),
		WindowLabel:   formatWindowLabel(t.cfg.Window),
		Domains:       []DomainCount{},
		Coverage: Coverage{
			DNSSource: t.dnsSource.Name(),
		},
		Note: MethodologyNote,
	}

	d, ok := t.devices[norm]
	if !ok || !d.Enabled {
		return report
	}

	report.Enabled = true
	limit := t.clampLimit(d.Limit)
	if limitOverride > 0 {
		limit = t.clampLimit(limitOverride)
	}
	report.Limit = limit

	cutoff := now.Add(-t.cfg.Window)
	domainTotals := make(map[string]int)
	ipTotals := make(map[string]int)
	inferredTotals := make(map[string]int)
	var attributed, ambiguous, noDNS int

	for _, b := range d.Buckets {
		if b.Start.Add(t.cfg.BucketDuration).Before(cutoff) {
			continue
		}
		attributed += b.Attributed
		ambiguous += b.Ambiguous
		noDNS += b.NoDNS
		for dom, cnt := range b.Domains {
			domainTotals[dom] += cnt
		}
		for ip, cnt := range b.UnattributedIPs {
			ipTotals[ip] += cnt
		}
		for host, cnt := range b.InferredServers {
			inferredTotals[host] += cnt
		}
	}

	ranked := make([]DomainCount, 0, len(domainTotals))
	for dom, cnt := range domainTotals {
		if cnt > 0 {
			ranked = append(ranked, DomainCount{Domain: dom, Count: cnt})
		}
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].Count != ranked[j].Count {
			return ranked[i].Count > ranked[j].Count
		}
		return ranked[i].Domain < ranked[j].Domain
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	report.Domains = ranked

	if len(ipTotals) > 0 {
		ips := make([]IPCount, 0, len(ipTotals))
		for ip, cnt := range ipTotals {
			if cnt > 0 {
				ips = append(ips, IPCount{IP: ip, Count: cnt})
			}
		}
		sort.Slice(ips, func(i, j int) bool {
			if ips[i].Count != ips[j].Count {
				return ips[i].Count > ips[j].Count
			}
			return ips[i].IP < ips[j].IP
		})
		if len(ips) > limit {
			ips = ips[:limit]
		}
		report.UnattributedIPs = ips
	}

	if len(inferredTotals) > 0 {
		inferred := make([]InferredServerCount, 0, len(inferredTotals))
		for host, cnt := range inferredTotals {
			if cnt > 0 {
				inferred = append(inferred, InferredServerCount{Host: host, Count: cnt})
			}
		}
		sort.Slice(inferred, func(i, j int) bool {
			if inferred[i].Count != inferred[j].Count {
				return inferred[i].Count > inferred[j].Count
			}
			return inferred[i].Host < inferred[j].Host
		})
		if len(inferred) > limit {
			inferred = inferred[:limit]
		}
		report.InferredServers = inferred
	}

	report.Coverage = Coverage{
		TotalConnections: attributed + ambiguous + noDNS,
		Attributed:       attributed,
		Unknown:          ambiguous + noDNS,
		Ambiguous:        ambiguous,
		NoDNS:            noDNS,
		DNSSource:        t.dnsSource.Name(),
	}
	return report
}

type pendingPTR struct {
	mac         string
	bucketStart time.Time
	dstIP       string
}

// PollOnce runs a single poll cycle: fetches devices, active connections, and
// optional DNS answers, deduplicates connections, attributes new outbound
// connections for opted-in devices, resolves optional PTR server names for
// unattributed connections, and persists updated bounded aggregates.
func (t *Tracker) PollOnce(ctx context.Context) error {
	if !t.hasEnabledDevices() {
		return nil
	}
	if t.fetcher == nil {
		return fmt.Errorf("no router data fetcher configured")
	}

	devices, conns, err := t.fetcher.DevicesAndConnections(ctx)
	if err != nil {
		return err
	}

	var dnsAnswers []DNSAnswer
	if t.dnsSource != nil {
		if ans, err := t.dnsSource.Fetch(ctx); err != nil {
			// DNS source failure must not abort connection observation;
			// connections will transparently count toward unknown coverage.
			log.Printf("domain tracker dns source (%s) error: %v", t.dnsSource.Name(), err)
		} else {
			dnsAnswers = ans
		}
	}

	now := t.cfg.Now().UTC()
	bucketStart := now.Truncate(t.cfg.BucketDuration)

	t.mu.Lock()

	// 1. Resolve current active IP -> MAC mapping, handling DHCP reassignment safely.
	currentIPOwner := make(map[string]string, len(devices))
	conflictedIPs := make(map[string]bool)
	for _, dev := range devices {
		if dev.IsOnline != "1" {
			continue
		}
		ip := canonicalIP(dev.IP)
		mac := NormalizeMAC(dev.MAC)
		if ip == "" || mac == "" {
			continue
		}
		if existing, exists := currentIPOwner[ip]; exists && existing != mac {
			conflictedIPs[ip] = true
			delete(currentIPOwner, ip)
			continue
		}
		if !conflictedIPs[ip] {
			currentIPOwner[ip] = mac
		}
	}

	// Detect IP ownership changes (including after an old device went offline).
	for ip, mac := range currentIPOwner {
		if prevMAC, existed := t.lastIPOwner[ip]; existed && prevMAC != mac {
			t.ipOwnerSince[ip] = now
			// Clear any active connections still associated with the reassigned IP.
			for k := range t.activeConns {
				if k.srcIP == ip {
					delete(t.activeConns, k)
				}
			}
		}
		if oldIP, hadIP := t.deviceIP[mac]; hadIP && oldIP != ip {
			// Device moved to a new DHCP IP; clear old active-connection entries for it.
			for k := range t.activeConns {
				if k.mac == mac && k.srcIP == oldIP {
					delete(t.activeConns, k)
				}
			}
		}
		t.lastIPOwner[ip] = mac
		t.deviceIP[mac] = ip
	}

	// 2. Ingest recent DNS answers strictly for opted-in devices.
	for _, ans := range dnsAnswers {
		clientIP := canonicalIP(ans.ClientIP)
		dstIP := canonicalIP(ans.IP)
		domain := NormalizeDomain(ans.Domain)
		if clientIP == "" || dstIP == "" || domain == "" {
			continue
		}
		mac, ok := currentIPOwner[clientIP]
		if !ok {
			continue
		}
		devState, enabled := t.devices[mac]
		if !enabled || !devState.Enabled {
			continue
		}
		// Never attribute pre-reassignment DNS answers from a previous IP holder.
		if since, reassigned := t.ipOwnerSince[clientIP]; reassigned && ans.ObservedAt.Before(since) {
			continue
		}
		expiresAt := ans.ObservedAt.Add(ans.TTL)
		if expiresAt.Before(now) {
			continue
		}

		byIP := t.dnsCache[mac]
		if byIP == nil {
			byIP = make(map[string]map[string]dnsCacheEntry)
			t.dnsCache[mac] = byIP
		}
		byDom := byIP[dstIP]
		if byDom == nil {
			byDom = make(map[string]dnsCacheEntry)
			byIP[dstIP] = byDom
		}
		prev, exists := byDom[domain]
		if !exists || expiresAt.After(prev.expiresAt) {
			byDom[domain] = dnsCacheEntry{
				observedAt: ans.ObservedAt,
				expiresAt:  expiresAt,
			}
		}
	}
	t.pruneDNSCacheLocked(now)

	// 3. Process active connections: deduplicate across polls and attribute new ones.
	seenThisPoll := make(map[connKey]struct{}, len(conns))
	var ptrTasks []pendingPTR
	dirty := false

	for _, c := range conns {
		proto := strings.ToLower(strings.TrimSpace(c.Proto))
		if proto != "tcp" && proto != "udp" && proto != "tcp6" && proto != "udp6" {
			continue
		}
		srcIP := canonicalIP(c.SrcIP)
		if srcIP == "" {
			continue
		}
		mac, ok := currentIPOwner[srcIP]
		if !ok {
			continue
		}
		devState, enabled := t.devices[mac]
		if !enabled || !devState.Enabled {
			continue
		}

		dstIP := canonicalIP(c.DstIP)
		dstHost := NormalizeDomain(c.DstHost)
		dstKey := dstIP
		if dstIP != "" {
			if !isOutboundIP(dstIP) {
				continue
			}
		} else if dstHost != "" {
			dstKey = dstHost
		} else {
			continue
		}

		key := connKey{
			mac:     mac,
			proto:   proto,
			srcIP:   srcIP,
			srcPort: strings.TrimSpace(c.SrcPort),
			dst:     dstKey,
			dstPort: strings.TrimSpace(c.DstPort),
		}
		seenThisPoll[key] = struct{}{}

		if _, alreadyCounted := t.activeConns[key]; alreadyCounted {
			t.activeConns[key] = now
			continue
		}

		// New distinct outbound connection!
		t.activeConns[key] = now
		bucket := getOrCreateBucket(devState, bucketStart)
		dirty = true

		if dstIP == "" {
			// Firmware emitted a hostname instead of an IP; do NOT place it in the
			// authoritative domain ranking — treat as unknown domain + inferred server.
			bucket.NoDNS++
			if dstHost != "" {
				if bucket.InferredServers == nil {
					bucket.InferredServers = make(map[string]int)
				}
				bucket.InferredServers[dstHost]++
			}
			continue
		}

		matchedDomains := t.validDomainsLocked(mac, dstIP, now)
		switch len(matchedDomains) {
		case 1:
			if bucket.Domains == nil {
				bucket.Domains = make(map[string]int)
			}
			bucket.Domains[matchedDomains[0]]++
			bucket.Attributed++
		case 0:
			bucket.NoDNS++
			if bucket.UnattributedIPs == nil {
				bucket.UnattributedIPs = make(map[string]int)
			}
			bucket.UnattributedIPs[dstIP]++
			if t.ptr != nil {
				ptrTasks = append(ptrTasks, pendingPTR{
					mac:         mac,
					bucketStart: bucketStart,
					dstIP:       dstIP,
				})
			}
		default:
			// Multiple distinct valid DNS records map to this IP for this client.
			bucket.Ambiguous++
			if bucket.UnattributedIPs == nil {
				bucket.UnattributedIPs = make(map[string]int)
			}
			bucket.UnattributedIPs[dstIP]++
			if t.ptr != nil {
				ptrTasks = append(ptrTasks, pendingPTR{
					mac:         mac,
					bucketStart: bucketStart,
					dstIP:       dstIP,
				})
			}
		}
	}

	// Reconcile active connections: remove any connection that has disappeared
	// from the router's connection table.
	for k := range t.activeConns {
		if _, stillActive := seenThisPoll[k]; !stillActive {
			delete(t.activeConns, k)
		}
	}

	// 4. Prune expired buckets and enforce bounded storage limits.
	for _, d := range t.devices {
		if t.pruneDeviceLocked(d, now) {
			dirty = true
		}
		t.enforceBoundsLocked(d)
	}

	var snapshot *storeFile
	if dirty && len(ptrTasks) == 0 {
		snapshot = t.snapshotStoreLocked()
	}
	t.mu.Unlock()

	// 5. Perform PTR lookups outside the tracker mutex.
	if len(ptrTasks) > 0 && t.ptr != nil {
		uniqueIPs := make(map[string]string, len(ptrTasks))
		for _, task := range ptrTasks {
			if _, done := uniqueIPs[task.dstIP]; done {
				continue
			}
			host, _ := t.ptr.LookupHost(ctx, task.dstIP)
			uniqueIPs[task.dstIP] = NormalizeDomain(host)
		}

		t.mu.Lock()
		for _, task := range ptrTasks {
			host := uniqueIPs[task.dstIP]
			if host == "" {
				continue
			}
			d, ok := t.devices[task.mac]
			if !ok || !d.Enabled {
				continue
			}
			bucket := getOrCreateBucket(d, task.bucketStart)
			if bucket.InferredServers == nil {
				bucket.InferredServers = make(map[string]int)
			}
			bucket.InferredServers[host]++
			t.enforceBoundsLocked(d)
			dirty = true
		}
		if dirty {
			snapshot = t.snapshotStoreLocked()
		}
		t.mu.Unlock()
	}

	if snapshot != nil {
		return t.persistSnapshot(snapshot)
	}
	return nil
}

func (t *Tracker) validDomainsLocked(mac, dstIP string, now time.Time) []string {
	byIP := t.dnsCache[mac]
	if byIP == nil {
		return nil
	}
	byDom := byIP[dstIP]
	if len(byDom) == 0 {
		return nil
	}
	maxObserved := now.Add(t.cfg.ClockSkew)
	var valid []string
	for dom, entry := range byDom {
		if entry.observedAt.After(maxObserved) {
			continue
		}
		if now.After(entry.expiresAt) {
			continue
		}
		valid = append(valid, dom)
	}
	return valid
}

func (t *Tracker) pruneDNSCacheLocked(now time.Time) {
	const maxEntriesPerDevice = 2000
	for mac, byIP := range t.dnsCache {
		if d, ok := t.devices[mac]; !ok || !d.Enabled {
			delete(t.dnsCache, mac)
			continue
		}
		total := 0
		for ip, byDom := range byIP {
			for dom, entry := range byDom {
				if now.After(entry.expiresAt) {
					delete(byDom, dom)
				}
			}
			if len(byDom) == 0 {
				delete(byIP, ip)
			} else {
				total += len(byDom)
			}
		}
		if total > maxEntriesPerDevice {
			// Evict oldest-expiring entries if cache exceeds bound.
			type cacheItem struct {
				ip        string
				dom       string
				expiresAt time.Time
			}
			items := make([]cacheItem, 0, total)
			for ip, byDom := range byIP {
				for dom, entry := range byDom {
					items = append(items, cacheItem{ip: ip, dom: dom, expiresAt: entry.expiresAt})
				}
			}
			sort.Slice(items, func(i, j int) bool {
				return items[i].expiresAt.Before(items[j].expiresAt)
			})
			toRemove := total - maxEntriesPerDevice
			for i := 0; i < toRemove; i++ {
				it := items[i]
				delete(byIP[it.ip], it.dom)
				if len(byIP[it.ip]) == 0 {
					delete(byIP, it.ip)
				}
			}
		}
	}
}

func getOrCreateBucket(d *persistedDevice, start time.Time) *Bucket {
	for i := range d.Buckets {
		if d.Buckets[i].Start.Equal(start) {
			return &d.Buckets[i]
		}
	}
	d.Buckets = append(d.Buckets, Bucket{Start: start})
	return &d.Buckets[len(d.Buckets)-1]
}

func (t *Tracker) pruneDeviceLocked(d *persistedDevice, now time.Time) bool {
	cutoff := now.Add(-t.cfg.Window)
	kept := d.Buckets[:0]
	changed := false
	for _, b := range d.Buckets {
		if b.Start.Add(t.cfg.BucketDuration).Before(cutoff) {
			changed = true
			continue
		}
		kept = append(kept, b)
	}
	d.Buckets = kept
	return changed
}

func (t *Tracker) enforceBoundsLocked(d *persistedDevice) {
	evictLowest(d.Buckets, t.cfg.MaxDomainsPerDevice, func(b *Bucket) map[string]int {
		return b.Domains
	})
	evictLowest(d.Buckets, t.cfg.MaxUnattributedIPsPerDevice, func(b *Bucket) map[string]int {
		return b.UnattributedIPs
	})
	evictLowest(d.Buckets, t.cfg.MaxInferredServersPerDevice, func(b *Bucket) map[string]int {
		return b.InferredServers
	})
}

func evictLowest(buckets []Bucket, maxKeys int, getMap func(*Bucket) map[string]int) {
	if maxKeys <= 0 {
		return
	}
	type keyStats struct {
		key      string
		total    int
		lastSeen time.Time
	}
	stats := make(map[string]*keyStats)
	for i := range buckets {
		m := getMap(&buckets[i])
		for k, cnt := range m {
			st := stats[k]
			if st == nil {
				st = &keyStats{key: k}
				stats[k] = st
			}
			st.total += cnt
			if buckets[i].Start.After(st.lastSeen) {
				st.lastSeen = buckets[i].Start
			}
		}
	}
	if len(stats) <= maxKeys {
		return
	}

	list := make([]*keyStats, 0, len(stats))
	for _, st := range stats {
		list = append(list, st)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].total != list[j].total {
			return list[i].total > list[j].total
		}
		if !list[i].lastSeen.Equal(list[j].lastSeen) {
			return list[i].lastSeen.After(list[j].lastSeen)
		}
		return list[i].key < list[j].key
	})

	keep := make(map[string]struct{}, maxKeys)
	for i := 0; i < maxKeys; i++ {
		keep[list[i].key] = struct{}{}
	}
	for i := range buckets {
		m := getMap(&buckets[i])
		for k := range m {
			if _, ok := keep[k]; !ok {
				delete(m, k)
			}
		}
	}
}

func (t *Tracker) snapshotStoreLocked() *storeFile {
	sf := &storeFile{
		Version: storeVersion,
		Devices: make(map[string]*persistedDevice, len(t.devices)),
	}
	for mac, d := range t.devices {
		if d.Enabled {
			sf.Devices[mac] = clonePersistedDevice(d)
		}
	}
	return sf
}

func (t *Tracker) persistSnapshot(sf *storeFile) error {
	t.saveMu.Lock()
	defer t.saveMu.Unlock()
	return saveStoreAtomic(t.cfg.StorePath, sf)
}

func isOutboundIP(raw string) bool {
	ip := net.ParseIP(raw)
	if ip == nil {
		return false
	}
	if ip.IsUnspecified() ||
		ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil && ip4.Equal(net.IPv4bcast) {
		return false
	}
	return true
}

func formatWindowLabel(d time.Duration) string {
	if d%(24*time.Hour) == 0 && d >= 24*time.Hour {
		days := int(d / (24 * time.Hour))
		if days == 1 {
			return "24h"
		}
		return fmt.Sprintf("%dd", days)
	}
	if d%time.Hour == 0 && d >= time.Hour {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 && d >= time.Minute {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}
