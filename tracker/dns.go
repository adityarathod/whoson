package tracker

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// DNSAnswer represents a per-client DNS answer (A or AAAA record) observed
// from a local resolver or router dnsmasq log.
type DNSAnswer struct {
	ClientIP   string
	Domain     string
	IP         string
	ObservedAt time.Time
	TTL        time.Duration
}

// DNSSource supplies recent per-client DNS answers for connection attribution.
type DNSSource interface {
	Fetch(ctx context.Context) ([]DNSAnswer, error)
	Name() string
}

// NoneDNSSource is used when no per-client DNS source is configured.
type NoneDNSSource struct{}

func (NoneDNSSource) Fetch(context.Context) ([]DNSAnswer, error) { return nil, nil }
func (NoneDNSSource) Name() string                               { return "none" }

// NormalizeDomain normalizes a DNS domain name to lowercase without trailing dots.
// Returns "" if the input is empty, contains whitespace, or is an IP literal.
func NormalizeDomain(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimRight(s, ".")
	s = strings.ToLower(s)
	if s == "" || strings.ContainsAny(s, " \t\r\n/\\") {
		return ""
	}
	if net.ParseIP(s) != nil {
		return ""
	}
	return s
}

func canonicalIP(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	ip := net.ParseIP(s)
	if ip == nil {
		return ""
	}
	return ip.String()
}

// RouterLogSource reads the ASUS router's /Main_LogStatus_Content.asp syslog
// and parses dnsmasq query/reply lines if query logging is enabled in firmware
// (e.g. Asuswrt-Merlin with log-queries).
type RouterLogSource struct {
	FetchLog   func(ctx context.Context) (string, error)
	DefaultTTL time.Duration
	Now        func() time.Time
}

func (s *RouterLogSource) Name() string { return "router-log" }

func (s *RouterLogSource) Fetch(ctx context.Context) ([]DNSAnswer, error) {
	if s.FetchLog == nil {
		return nil, nil
	}
	text, err := s.FetchLog(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	ttl := s.DefaultTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return ParseDnsmasqLog(text, now, ttl), nil
}

// DnsmasqFileSource reads a local dnsmasq query log file (bounded to the tail
// of the file so large logs stay memory-safe).
type DnsmasqFileSource struct {
	Path       string
	DefaultTTL time.Duration
	MaxBytes   int64
	Now        func() time.Time
}

func (s *DnsmasqFileSource) Name() string { return "dnsmasq-log" }

func (s *DnsmasqFileSource) Fetch(ctx context.Context) ([]DNSAnswer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := os.Open(s.Path)
	if err != nil {
		return nil, fmt.Errorf("open dnsmasq log: %w", err)
	}
	defer f.Close()

	maxBytes := s.MaxBytes
	if maxBytes <= 0 {
		maxBytes = 2 << 20 // 2 MiB tail
	}
	info, err := f.Stat()
	if err == nil && info.Size() > maxBytes {
		if _, err := f.Seek(info.Size()-maxBytes, io.SeekStart); err == nil {
			// Discard partial leading line.
			r := bufio.NewReader(f)
			_, _ = r.ReadBytes('\n')
			data, err := io.ReadAll(r)
			if err != nil {
				return nil, fmt.Errorf("read dnsmasq log: %w", err)
			}
			return s.parse(string(data)), nil
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, fmt.Errorf("read dnsmasq log: %w", err)
	}
	return s.parse(string(data)), nil
}

func (s *DnsmasqFileSource) parse(text string) []DNSAnswer {
	now := time.Now()
	if s.Now != nil {
		now = s.Now()
	}
	ttl := s.DefaultTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return ParseDnsmasqLog(text, now, ttl)
}

var (
	reDnsmasqLine = regexp.MustCompile(`^(?P<ts>(?:\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+(?:\S+\s+)?dnsmasq(?:\[\d+\])?:\s+(?P<msg>.+)$`)
	reExtraPrefix = regexp.MustCompile(`^(\d+)\s+(\S+)/\d+\s+(.+)$`)
)

type pendingDnsmasqQuery struct {
	clientIP   string
	rootDomain string
	ts         time.Time
}

// ParseDnsmasqLog extracts per-client DNS answers from dnsmasq syslog output.
// Supports both standard `log-queries` and `log-queries=extra`, including CNAME chains.
func ParseDnsmasqLog(text string, now time.Time, defaultTTL time.Duration) []DNSAnswer {
	if defaultTTL <= 0 {
		defaultTTL = 5 * time.Minute
	}

	// State for log-queries=extra (keyed by query serial ID).
	extraQueries := make(map[string]pendingDnsmasqQuery)

	// State for standard log-queries (no serial ID): maps domain -> recent pending queries.
	pending := make(map[string][]pendingDnsmasqQuery)
	var lastCNAME []pendingDnsmasqQuery
	var lastCNAMETime time.Time

	var answers []DNSAnswer

	scanner := bufio.NewScanner(strings.NewReader(text))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		m := reDnsmasqLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ts, ok := parseSyslogTime(m[1], now)
		if !ok {
			continue
		}
		msg := strings.TrimSpace(m[2])

		// Check for log-queries=extra format: "<serial> <clientIP>/<port> <rest>"
		serial := ""
		extraClientIP := ""
		if em := reExtraPrefix.FindStringSubmatch(msg); em != nil {
			serial = em[1]
			extraClientIP = canonicalIP(em[2])
			msg = strings.TrimSpace(em[3])
		}

		fields := strings.Fields(msg)
		if len(fields) < 3 {
			continue
		}

		verb := fields[0]
		switch {
		case verb == "query[A]" || verb == "query[AAAA]":
			// query[A] example.com from 192.168.50.10
			if len(fields) >= 4 && fields[2] == "from" {
				domain := NormalizeDomain(fields[1])
				clientIP := canonicalIP(fields[3])
				if clientIP == "" {
					clientIP = extraClientIP
				}
				if domain == "" || clientIP == "" {
					continue
				}
				q := pendingDnsmasqQuery{clientIP: clientIP, rootDomain: domain, ts: ts}
				if serial != "" {
					extraQueries[serial] = q
				} else {
					prunePending(pending, ts)
					pending[domain] = append(pending[domain], q)
				}
			}

		case verb == "reply" || verb == "cached" || verb == "config" || strings.HasPrefix(verb, "/etc/"):
			// reply example.com is 93.184.216.34 [from 1.1.1.1]
			// reply example.com is <CNAME>
			if len(fields) < 4 || fields[2] != "is" {
				continue
			}
			domain := NormalizeDomain(fields[1])
			target := fields[3]

			if target == "<CNAME>" {
				if serial == "" && domain != "" {
					prunePending(pending, ts)
					if qs := pending[domain]; len(qs) > 0 {
						lastCNAME = append([]pendingDnsmasqQuery(nil), qs...)
						lastCNAMETime = ts
					}
				}
				continue
			}

			ip := canonicalIP(target)
			if ip == "" || ip == "0.0.0.0" || ip == "::" {
				continue
			}

			if serial != "" {
				q, ok := extraQueries[serial]
				if !ok {
					if extraClientIP != "" && domain != "" {
						q = pendingDnsmasqQuery{clientIP: extraClientIP, rootDomain: domain, ts: ts}
					} else {
						continue
					}
				}
				answers = append(answers, DNSAnswer{
					ClientIP:   q.clientIP,
					Domain:     q.rootDomain,
					IP:         ip,
					ObservedAt: ts,
					TTL:        defaultTTL,
				})
				continue
			}

			prunePending(pending, ts)
			matched := pending[domain]
			if len(matched) == 0 && len(lastCNAME) > 0 && ts.Sub(lastCNAMETime) <= 2*time.Second && ts.Sub(lastCNAMETime) >= -time.Second {
				// CNAME target answer immediately following "reply <orig> is <CNAME>".
				matched = lastCNAME
			}
			seenClient := make(map[string]struct{}, len(matched))
			for _, q := range matched {
				key := q.clientIP + "|" + q.rootDomain
				if _, dup := seenClient[key]; dup {
					continue
				}
				seenClient[key] = struct{}{}
				answers = append(answers, DNSAnswer{
					ClientIP:   q.clientIP,
					Domain:     q.rootDomain,
					IP:         ip,
					ObservedAt: ts,
					TTL:        defaultTTL,
				})
			}
		}
	}

	return answers
}

func prunePending(pending map[string][]pendingDnsmasqQuery, now time.Time) {
	const maxPendingAge = 5 * time.Second
	for domain, qs := range pending {
		kept := qs[:0]
		for _, q := range qs {
			age := now.Sub(q.ts)
			if age >= -time.Second && age <= maxPendingAge {
				kept = append(kept, q)
			}
		}
		if len(kept) == 0 {
			delete(pending, domain)
		} else {
			pending[domain] = kept
		}
	}
}

func parseSyslogTime(raw string, now time.Time) (time.Time, bool) {
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
	} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t, true
		}
	}

	// Standard syslog format lacks a year: "Apr 21 10:00:01" or "Apr  5 10:00:01".
	t, err := time.ParseInLocation(time.Stamp, raw, now.Location())
	if err != nil {
		return time.Time{}, false
	}
	candidate := time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, now.Location())
	// Handle year boundary (e.g. Dec 31 log read on Jan 1).
	if candidate.Sub(now) > 24*time.Hour {
		candidate = candidate.AddDate(-1, 0, 0)
	}
	return candidate, true
}

// AdGuardSource fetches per-client DNS answers (including exact record TTLs)
// from an AdGuard Home instance's /control/querylog API.
type AdGuardSource struct {
	BaseURL    string
	Username   string
	Password   string
	Limit      int
	DefaultTTL time.Duration
	HTTPClient *http.Client
}

func (s *AdGuardSource) Name() string { return "adguard" }

func (s *AdGuardSource) Fetch(ctx context.Context) ([]DNSAnswer, error) {
	limit := s.Limit
	if limit <= 0 {
		limit = 500
	}
	endpoint := fmt.Sprintf("%s/control/querylog?limit=%d", strings.TrimRight(s.BaseURL, "/"), limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build adguard querylog request: %w", err)
	}
	if s.Username != "" {
		req.SetBasicAuth(s.Username, s.Password)
	}

	client := s.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch adguard querylog: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("adguard querylog returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("read adguard querylog: %w", err)
	}
	return ParseAdGuardQueryLog(body, s.DefaultTTL)
}

type adGuardQueryLogResponse struct {
	Data []adGuardQueryEntry `json:"data"`
}

type adGuardQueryEntry struct {
	Time     string          `json:"time"`
	Client   json.RawMessage `json:"client"`
	IP       string          `json:"ip"`
	Question struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"question"`
	Answer []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
		TTL   *int   `json:"ttl"`
	} `json:"answer"`
}

// ParseAdGuardQueryLog parses an AdGuard Home /control/querylog JSON payload
// into DNSAnswer records, preserving per-record TTLs.
func ParseAdGuardQueryLog(body []byte, defaultTTL time.Duration) ([]DNSAnswer, error) {
	if defaultTTL <= 0 {
		defaultTTL = 5 * time.Minute
	}
	var payload adGuardQueryLogResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("parse adguard querylog JSON: %w", err)
	}

	var answers []DNSAnswer
	for _, entry := range payload.Data {
		domain := NormalizeDomain(entry.Question.Name)
		if domain == "" {
			continue
		}

		clientIP := canonicalIP(entry.IP)
		if clientIP == "" && len(entry.Client) > 0 {
			var cs string
			if err := json.Unmarshal(entry.Client, &cs); err == nil {
				clientIP = canonicalIP(cs)
			}
		}
		if clientIP == "" {
			continue
		}

		ts, err := time.Parse(time.RFC3339Nano, entry.Time)
		if err != nil {
			continue
		}

		// Compute effective TTL along any CNAME chain if present.
		minCnameTTL := -1
		for _, a := range entry.Answer {
			if strings.EqualFold(a.Type, "CNAME") && a.TTL != nil && *a.TTL >= 0 {
				if minCnameTTL < 0 || *a.TTL < minCnameTTL {
					minCnameTTL = *a.TTL
				}
			}
		}

		for _, a := range entry.Answer {
			if !strings.EqualFold(a.Type, "A") && !strings.EqualFold(a.Type, "AAAA") {
				continue
			}
			ip := canonicalIP(a.Value)
			if ip == "" || ip == "0.0.0.0" || ip == "::" {
				continue
			}
			ttl := defaultTTL
			if a.TTL != nil && *a.TTL >= 0 {
				effectiveSec := *a.TTL
				if minCnameTTL >= 0 && minCnameTTL < effectiveSec {
					effectiveSec = minCnameTTL
				}
				ttl = time.Duration(effectiveSec) * time.Second
			}
			answers = append(answers, DNSAnswer{
				ClientIP:   clientIP,
				Domain:     domain,
				IP:         ip,
				ObservedAt: ts,
				TTL:        ttl,
			})
		}
	}

	return answers, nil
}
