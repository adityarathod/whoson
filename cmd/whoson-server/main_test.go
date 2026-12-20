package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adityarathod/whoson/tracker"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

type fakeASUSRouter struct {
	mu           sync.Mutex
	clientsJS    string
	connStatus   string
	sysLog       string
	requireToken bool
}

func (f *fakeASUSRouter) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/login.cgi", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "asus_token", Value: "synthetic-token", Path: "/"})
		w.WriteHeader(http.StatusOK)
	})
	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		if !f.requireToken {
			return true
		}
		if c, err := r.Cookie("asus_token"); err != nil || c.Value == "" {
			w.Write([]byte(`<HTML><HEAD><script>window.top.location.href='/Main_Login.asp';</script></HEAD></HTML>`))
			return false
		}
		return true
	}
	mux.HandleFunc("/update_clients.asp", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Write([]byte(f.clientsJS))
	})
	mux.HandleFunc("/Main_ConnStatus_Content.asp", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Write([]byte(f.connStatus))
	})
	mux.HandleFunc("/Main_LogStatus_Content.asp", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Write([]byte(f.sysLog))
	})
	return mux
}

type staticPTR map[string]string

func (p staticPTR) LookupHost(_ context.Context, ip string) (string, error) {
	return p[ip], nil
}

func doRequest(h http.Handler, method, target, body string) *httptest.ResponseRecorder {
	var bodyReader *bytes.Reader
	if body != "" {
		bodyReader = bytes.NewReader([]byte(body))
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, bodyReader)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServerDomainTrackingEndToEnd(t *testing.T) {
	now := time.Date(2026, 4, 21, 14, 0, 0, 0, time.UTC)
	macA := "AA:BB:CC:DD:EE:01"
	macB := "AA:BB:CC:DD:EE:02"

	fakeRouter := &fakeASUSRouter{
		requireToken: true,
		clientsJS: fmt.Sprintf(`fromNetworkmapd : [{"%s":{"mac":"%s","name":"Laptop","ip":"192.168.50.10","isOnline":"1","isWL":"2","rssi":"-55","internetMode":"allow"},"%s":{"mac":"%s","name":"Lamp","ip":"192.168.50.20","isOnline":"1","isWL":"1","rssi":"-70","internetMode":"allow"}}],`,
			macA, macA, macB, macB),
		connStatus: `<html><body><textarea>
Proto   NATed Address                  Destination Address            State
tcp     192.168.50.10:50001            198.51.100.10:443              ESTABLISHED
tcp     192.168.50.10:50002            198.51.100.10:443              ESTABLISHED
tcp     192.168.50.10:50003            198.51.100.20:443              ESTABLISHED
tcp     192.168.50.10:50004            203.0.113.40:443               ESTABLISHED
tcp     192.168.50.20:51001            198.51.100.99:443              ESTABLISHED
</textarea></body></html>`,
		sysLog: `<html><body><textarea>
Apr 21 14:00:00 dnsmasq[100]: query[A] frequent.example from 192.168.50.10
Apr 21 14:00:00 dnsmasq[100]: reply frequent.example is 198.51.100.10
Apr 21 14:00:00 dnsmasq[100]: query[A] secondary.example from 192.168.50.10
Apr 21 14:00:00 dnsmasq[100]: cached secondary.example is 198.51.100.20
Apr 21 14:00:00 dnsmasq[100]: query[A] untracked-iot.example from 192.168.50.20
Apr 21 14:00:00 dnsmasq[100]: reply untracked-iot.example is 198.51.100.99
</textarea></body></html>`,
	}

	rm := newRouterManager("http://router.local", "admin", "secret")
	rm.transport = handlerRoundTripper{handler: fakeRouter.handler()}

	dnsSource := &tracker.RouterLogSource{
		FetchLog:   rm.SystemLog,
		DefaultTTL: 5 * time.Minute,
		Now:        func() time.Time { return now },
	}
	storePath := filepath.Join(t.TempDir(), "domains.json")
	tr, err := tracker.New(tracker.Config{
		StorePath:      storePath,
		Window:         24 * time.Hour,
		BucketDuration: time.Hour,
		DefaultLimit:   10,
		MaxLimit:       100,
		Now:            func() time.Time { return now },
	}, rm, dnsSource, staticPTR{
		"203.0.113.40": "shared-edge.cdn.example",
	})
	if err != nil {
		t.Fatalf("tracker.New error: %v", err)
	}

	srv := &server{
		rm:           rm,
		tracker:      tr,
		defaultLimit: 10,
		maxLimit:     100,
		windowLabel:  "24h",
	}
	h := srv.routes()

	// 1. Enable tracking for macA only.
	putRec := doRequest(h, http.MethodPut, "/api/devices/"+macA+"/domains/tracking", `{"enabled":true,"limit":5}`)
	if putRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT tracking, got %d: %s", putRec.Code, putRec.Body.String())
	}

	// Run a deterministic poll (representing background collection while dashboard is closed).
	if err := tr.PollOnce(context.Background()); err != nil {
		t.Fatalf("PollOnce error: %v", err)
	}

	// 2. General /api/devices response MUST NOT include tracked domains or inferred hosts.
	devRec := doRequest(h, http.MethodGet, "/api/devices", "")
	if devRec.Code != http.StatusOK {
		t.Fatalf("GET /api/devices status = %d", devRec.Code)
	}
	for _, secret := range []string{"frequent.example", "secondary.example", "shared-edge.cdn.example", "untracked-iot.example"} {
		if strings.Contains(devRec.Body.String(), secret) {
			t.Fatalf("/api/devices leaked %q: %s", secret, devRec.Body.String())
		}
	}

	// 3. SSR dashboard HTML (GET /) MUST NOT embed tracked domains or inferred hosts.
	idxRec := doRequest(h, http.MethodGet, "/", "")
	if idxRec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d", idxRec.Code)
	}
	idxHTML := idxRec.Body.String()
	for _, secret := range []string{"frequent.example", "secondary.example", "shared-edge.cdn.example"} {
		if strings.Contains(idxHTML, secret) {
			t.Fatalf("GET / leaked %q into SSR HTML", secret)
		}
	}

	// 4. GET /api/devices/tracking returns only enabled flags & limits, NO domains.
	trackRec := doRequest(h, http.MethodGet, "/api/devices/tracking", "")
	if trackRec.Code != http.StatusOK {
		t.Fatalf("GET /api/devices/tracking status = %d", trackRec.Code)
	}
	if strings.Contains(trackRec.Body.String(), "frequent.example") {
		t.Fatalf("/api/devices/tracking leaked domain names: %s", trackRec.Body.String())
	}

	// 5. GET /api/devices/{macA}/domains returns ranked domains, coverage, and separate PTR servers.
	domRec := doRequest(h, http.MethodGet, "/api/devices/"+macA+"/domains", "")
	if domRec.Code != http.StatusOK {
		t.Fatalf("GET /api/devices/{mac}/domains status = %d", domRec.Code)
	}
	if cc := domRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", cc)
	}
	var report tracker.DeviceReport
	if err := json.Unmarshal(domRec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if !report.Enabled || report.Limit != 5 || report.WindowLabel != "24h" {
		t.Fatalf("unexpected report header: %+v", report)
	}
	if len(report.Domains) != 2 || report.Domains[0].Domain != "frequent.example" || report.Domains[0].Count != 2 ||
		report.Domains[1].Domain != "secondary.example" || report.Domains[1].Count != 1 {
		t.Fatalf("unexpected ranked domains: %+v", report.Domains)
	}
	if report.Coverage.TotalConnections != 4 || report.Coverage.Attributed != 3 || report.Coverage.Unknown != 1 {
		t.Fatalf("unexpected coverage: %+v", report.Coverage)
	}
	if len(report.UnattributedIPs) != 1 || report.UnattributedIPs[0].IP != "203.0.113.40" || report.UnattributedIPs[0].Count != 1 {
		t.Fatalf("expected unattributed IP 203.0.113.40 in report, got %+v", report.UnattributedIPs)
	}
	if len(report.InferredServers) != 1 || report.InferredServers[0].Host != "shared-edge.cdn.example" {
		t.Fatalf("expected PTR server separate in InferredServers, got %+v", report.InferredServers)
	}

	// Configurable limit override via ?limit=1.
	limRec := doRequest(h, http.MethodGet, "/api/devices/"+macA+"/domains?limit=1", "")
	var limReport tracker.DeviceReport
	_ = json.Unmarshal(limRec.Body.Bytes(), &limReport)
	if len(limReport.Domains) != 1 || limReport.Domains[0].Domain != "frequent.example" {
		t.Fatalf("expected ?limit=1 to cap results to 1, got %+v", limReport.Domains)
	}

	// 6. Execute rendered dashboard JS to verify Display Mode hides domain list & suppresses fetches.
	verifyDisplayModeUI(t, idxHTML, trackRec.Body.String(), domRec.Body.String())

	// 7. Disable tracking via PUT -> clears stored results immediately.
	offRec := doRequest(h, http.MethodPut, "/api/devices/"+macA+"/domains/tracking", `{"enabled":false}`)
	if offRec.Code != http.StatusOK {
		t.Fatalf("PUT disable status = %d", offRec.Code)
	}
	var offReport tracker.DeviceReport
	_ = json.Unmarshal(offRec.Body.Bytes(), &offReport)
	if offReport.Enabled || len(offReport.Domains) != 0 || len(offReport.InferredServers) != 0 || offReport.Coverage.TotalConnections != 0 {
		t.Fatalf("expected cleared report after disable, got %+v", offReport)
	}
}

var reScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

func verifyDisplayModeUI(t *testing.T, indexHTML, trackingJSON, reportJSON string) {
	t.Helper()

	for _, marker := range []string{
		"Track Domains",
		"if (privacyMode || !status || !status.enabled) return '';",
		"domainReports = {};",
	} {
		if !strings.Contains(indexHTML, marker) {
			t.Fatalf("expected dashboard HTML to contain %q", marker)
		}
	}

	nodePath, err := exec.LookPath("node")
	if err != nil {
		return // Node not installed; static assertions above still verified.
	}

	m := reScript.FindStringSubmatch(indexHTML)
	if m == nil {
		t.Fatalf("script block not found in rendered dashboard HTML")
	}

	harness := fmt.Sprintf(`
const assert = require('assert');
const elements = {};
function mkEl(id) {
  const classes = new Set();
  return {
    id,
    value: '',
    textContent: '',
    innerHTML: '',
    disabled: false,
    style: {},
    dataset: {},
    classList: {
      add: c => classes.add(c),
      remove: c => classes.delete(c),
      toggle: (c, on) => on ? classes.add(c) : classes.delete(c),
      contains: c => classes.has(c),
    },
    addEventListener: () => {},
    querySelectorAll: () => [],
  };
}
['loader','error','stat-total','stat-online','stat-offline','stat-blocked','nav-online','nav-total','search','grid','display-mode-btn','refresh-btn','tracking-footnote']
  .forEach(id => { elements[id] = mkEl(id); });

global.document = {
  getElementById: id => elements[id] || (elements[id] = mkEl(id)),
  querySelectorAll: () => [],
};
global.confirm = () => true;

const trackingPayload = %s;
const reportPayload = %s;
const fetchedURLs = [];
global.fetch = async (url) => {
  fetchedURLs.push(url);
  if (url === '/api/devices/tracking') {
    return { ok: true, json: async () => trackingPayload };
  }
  if (url.endsWith('/domains')) {
    return { ok: true, json: async () => reportPayload };
  }
  return { ok: false, text: async () => 'not found' };
};

%s

(async () => {
  await loadTracking();
  // Normal mode: domain ranking, unattributed IP, and separate PTR host are rendered; no per-card caveat note.
  assert(elements.grid.innerHTML.includes('frequent.example'), 'normal mode should show tracked domain');
  assert(elements.grid.innerHTML.includes('203.0.113.40'), 'normal mode should show unattributed IP');
  assert(elements.grid.innerHTML.includes('shared-edge.cdn.example'), 'normal mode should show separate PTR host');
  assert(elements.grid.innerHTML.includes('Top Domains'), 'normal mode should show Top Domains panel');
  assert(!elements.grid.innerHTML.includes('Background requests count'), 'caveat must not repeat on every card');
  assert.strictEqual(elements['tracking-footnote'].style.display, 'block', 'page footnote should show once when tracking');

  // Enable Display Mode: domain list, unattributed IPs, and PTR hosts MUST be completely hidden and not fetched.
  fetchedURLs.length = 0;
  await toggleDisplayMode();
  assert(!elements.grid.innerHTML.includes('frequent.example'), 'display mode leaked tracked domain');
  assert(!elements.grid.innerHTML.includes('secondary.example'), 'display mode leaked tracked domain');
  assert(!elements.grid.innerHTML.includes('203.0.113.40'), 'display mode leaked unattributed IP');
  assert(!elements.grid.innerHTML.includes('shared-edge.cdn.example'), 'display mode leaked PTR host');
  assert(!elements.grid.innerHTML.includes('data-domain-panel'), 'display mode must hide domain panel');
  assert.strictEqual(elements['tracking-footnote'].style.display, 'none', 'footnote should hide in display mode');
  await loadTrackedReports();
  assert.strictEqual(fetchedURLs.filter(u => u.endsWith('/domains')).length, 0, 'display mode must not fetch /domains');

  // Disable Display Mode: tracked domains are fetched and shown again.
  await toggleDisplayMode();
  assert(elements.grid.innerHTML.includes('frequent.example'), 'exiting display mode should restore domain list');
})().catch(err => {
  console.error(err);
  process.exit(1);
});
`, trackingJSON, reportJSON, m[1])

	cmd := exec.Command(nodePath, "-e", harness)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Display Mode JS verification failed: %v\n%s", err, string(out))
	}
}
