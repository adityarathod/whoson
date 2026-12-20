package router

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
)

// Connection represents a single entry in the ASUS router's NAT connection table
// (/Main_ConnStatus_Content.asp).
type Connection struct {
	Proto   string
	SrcIP   string
	SrcPort string
	DstIP   string
	DstHost string // Set only if firmware emitted a hostname instead of an IP.
	DstPort string
	State   string
}

var (
	reTextarea  = regexp.MustCompile(`(?is)<textarea\b[^>]*>(.*?)</textarea>`)
	reConnArray = regexp.MustCompile(`(?s)\bconnarray\s*=\s*(\[.*?\])\s*;`)
)

// Connections fetches the active NAT connection table from /Main_ConnStatus_Content.asp.
func (c *Client) Connections() ([]Connection, error) {
	req, err := http.NewRequest("GET", c.baseURL+"/Main_ConnStatus_Content.asp", nil)
	if err != nil {
		return nil, fmt.Errorf("build connections request: %w", err)
	}
	req.Header.Set("Referer", c.baseURL+"/index.asp")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch connections: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read connections body: %w", err)
	}

	return ParseConnStatus(body)
}

// ParseConnStatus extracts NAT connections from an ASUS /Main_ConnStatus_Content.asp
// HTML response (either stock ASUSWRT <textarea> netstat-nat output or
// Asuswrt-Merlin JS connarray output).
func ParseConnStatus(body []byte) ([]Connection, error) {
	if isLoginRedirect(body) {
		return nil, ErrNotAuthenticated
	}

	if m := reConnArray.FindSubmatch(body); m != nil {
		if conns, ok := parseConnArray(m[1]); ok {
			return conns, nil
		}
	}

	// Stock ASUSWRT embeds netstat-nat output inside a <textarea>.
	matches := reTextarea.FindAllSubmatch(body, -1)
	for _, m := range matches {
		text := html.UnescapeString(string(m[1]))
		if looksLikeConnTable(text) || len(matches) == 1 {
			return parseNetstatNat(text), nil
		}
	}

	// Fall back to plain text if the body itself looks like netstat-nat output.
	text := string(body)
	if looksLikeConnTable(text) {
		return parseNetstatNat(text), nil
	}

	return nil, fmt.Errorf("connection table not found in Main_ConnStatus_Content.asp response")
}

func looksLikeConnTable(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "nated address") ||
		strings.Contains(lower, "destination address") ||
		strings.Contains(lower, "proto")
}

func parseConnArray(raw []byte) ([]Connection, bool) {
	// Normalize single-quoted JS strings to double-quoted JSON if needed.
	cleaned := bytes.TrimSpace(raw)
	if bytes.Contains(cleaned, []byte("'")) && !bytes.Contains(cleaned, []byte(`"`)) {
		cleaned = bytes.ReplaceAll(cleaned, []byte("'"), []byte(`"`))
	}
	// Remove trailing commas before ] (common in router JS arrays).
	reTrailingComma := regexp.MustCompile(`,\s*]`)
	cleaned = reTrailingComma.ReplaceAll(cleaned, []byte("]"))

	var rows [][]string
	if err := json.Unmarshal(cleaned, &rows); err != nil {
		return nil, false
	}

	conns := make([]Connection, 0, len(rows))
	for _, row := range rows {
		if len(row) == 0 {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(row[0]))
		if proto == "" {
			continue
		}
		var conn Connection
		conn.Proto = proto
		switch {
		case len(row) >= 6:
			// [proto, srcIP, srcPort, dstIP, dstPort, state]
			conn.SrcIP = canonicalIP(row[1])
			conn.SrcPort = strings.TrimSpace(row[2])
			dst := strings.TrimSpace(row[3])
			if ip := canonicalIP(dst); ip != "" {
				conn.DstIP = ip
			} else {
				conn.DstHost = normalizeHost(dst)
			}
			conn.DstPort = strings.TrimSpace(row[4])
			conn.State = strings.ToUpper(strings.TrimSpace(row[5]))
		case len(row) >= 3:
			// [proto, srcIP:srcPort, dstIP:dstPort, (optional state)]
			conn.SrcIP, _, conn.SrcPort = splitHostPort(row[1])
			conn.DstIP, conn.DstHost, conn.DstPort = splitHostPort(row[2])
			if len(row) >= 4 {
				conn.State = strings.ToUpper(strings.TrimSpace(row[3]))
			}
		default:
			continue
		}
		if conn.SrcIP != "" && (conn.DstIP != "" || conn.DstHost != "") {
			conns = append(conns, conn)
		}
	}
	return conns, true
}

func parseNetstatNat(text string) []Connection {
	var conns []Connection
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		proto := strings.ToLower(fields[0])
		if !isConnProto(proto) {
			continue
		}
		srcIP, _, srcPort := splitHostPort(fields[1])
		dstIP, dstHost, dstPort := splitHostPort(fields[2])
		if srcIP == "" || (dstIP == "" && dstHost == "") {
			continue
		}
		state := ""
		if len(fields) >= 4 {
			state = strings.ToUpper(fields[3])
		}
		conns = append(conns, Connection{
			Proto:   proto,
			SrcIP:   srcIP,
			SrcPort: srcPort,
			DstIP:   dstIP,
			DstHost: dstHost,
			DstPort: dstPort,
			State:   state,
		})
	}
	return conns
}

func isConnProto(p string) bool {
	switch p {
	case "tcp", "udp", "tcp6", "udp6", "icmp", "icmpv6", "icmp6", "gre", "esp":
		return true
	default:
		return false
	}
}

// splitHostPort splits an endpoint such as "192.168.50.10:54321",
// "[2001:db8::1]:443", "2001:db8::1:443", or "host.example.com:https".
// Returns (ip, host, port) where at most one of ip or host is non-empty.
func splitHostPort(raw string) (ip string, host string, port string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", ""
	}

	// Plain IP without port (e.g. ICMP).
	if parsed := canonicalIP(s); parsed != "" {
		return parsed, "", ""
	}

	// Standard host:port or [ipv6]:port.
	if h, p, err := net.SplitHostPort(s); err == nil {
		if parsed := canonicalIP(h); parsed != "" {
			return parsed, "", p
		}
		return "", normalizeHost(h), p
	}

	// Unbracketed IPv6 with trailing :port (seen in some netstat-nat builds).
	if idx := strings.LastIndex(s, ":"); idx > 0 {
		left, right := s[:idx], s[idx+1:]
		if parsed := canonicalIP(left); parsed != "" {
			return parsed, "", right
		}
	}

	return "", normalizeHost(s), ""
}

func canonicalIP(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	parsed := net.ParseIP(s)
	if parsed == nil {
		return ""
	}
	return parsed.String()
}

func normalizeHost(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(s), "."))
	return s
}
