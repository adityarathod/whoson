package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/adityarathod/whoson/oui"
	"github.com/adityarathod/whoson/router"
	"github.com/adityarathod/whoson/tracker"
	"github.com/joho/godotenv"
)

const (
	defaultRouterURL    = "http://192.168.50.1"
	defaultStorePath    = "whoson-domains.json"
	defaultTrackWindow  = 24 * time.Hour
	defaultPollInterval = 10 * time.Second
	defaultTrackLimit   = 10
	defaultMaxLimit     = 100
	defaultMaxDomains   = 100
	defaultDNSTTL       = 5 * time.Minute
)

//go:embed templates/*.html
var templateFS embed.FS

var tmpl = template.Must(template.New("").ParseFS(templateFS, "templates/*.html"))

type indexData struct {
	Devices     []deviceSummary
	DevicesJSON template.JS
	Online      int
	Offline     int
	Blocked     int
	Total       int
}

type deviceSummary struct {
	MAC          string `json:"mac"`
	Name         string `json:"name"`
	IP           string `json:"ip"`
	Vendor       string `json:"vendor,omitempty"`
	RSSI         string `json:"rssi"`
	Online       bool   `json:"online"`
	Blocked      bool   `json:"blocked"`
	Connectivity string `json:"connectivity"`
}

// routerManager serializes access to the router's single-session HTTP API
// and transparently re-authenticates if the session expires.
type routerManager struct {
	mu        sync.Mutex
	baseURL   string
	username  string
	password  string
	transport http.RoundTripper
	client    *router.Client
}

func newRouterManager(baseURL, username, password string) *routerManager {
	return &routerManager{
		baseURL:  baseURL,
		username: username,
		password: password,
	}
}

func (rm *routerManager) loginLocked() error {
	c := router.NewWithTransport(rm.baseURL, rm.transport)
	if err := c.Login(rm.username, rm.password); err != nil {
		return fmt.Errorf("login: %w", err)
	}
	rm.client = c
	return nil
}

func (rm *routerManager) withSession(fn func(*router.Client) error) error {
	rm.mu.Lock()
	defer rm.mu.Unlock()

	if rm.client == nil {
		if err := rm.loginLocked(); err != nil {
			return err
		}
	}

	err := fn(rm.client)
	if errors.Is(err, router.ErrNotAuthenticated) {
		if loginErr := rm.loginLocked(); loginErr != nil {
			return loginErr
		}
		err = fn(rm.client)
	}
	return err
}

func (rm *routerManager) Devices() ([]router.Device, error) {
	var devices []router.Device
	err := rm.withSession(func(c *router.Client) error {
		var err error
		devices, err = c.Devices()
		return err
	})
	return devices, err
}

func (rm *routerManager) Block(mac, name string) error {
	return rm.withSession(func(c *router.Client) error {
		return c.Block(mac, name)
	})
}

func (rm *routerManager) Unblock(mac string) error {
	return rm.withSession(func(c *router.Client) error {
		return c.Unblock(mac)
	})
}

func (rm *routerManager) DevicesAndConnections(ctx context.Context) ([]router.Device, []router.Connection, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var devices []router.Device
	var conns []router.Connection
	err := rm.withSession(func(c *router.Client) error {
		var err error
		devices, err = c.Devices()
		if err != nil {
			return err
		}
		conns, err = c.Connections()
		return err
	})
	return devices, conns, err
}

func (rm *routerManager) SystemLog(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var text string
	err := rm.withSession(func(c *router.Client) error {
		var err error
		text, err = c.SystemLog()
		return err
	})
	return text, err
}

type server struct {
	rm           *routerManager
	db           oui.DB
	tracker      *tracker.Tracker
	defaultLimit int
	maxLimit     int
	windowLabel  string
}

func connectivity(isWL string) string {
	switch isWL {
	case "1":
		return "wlan-24"
	case "2":
		return "wlan-5"
	default:
		return "wired"
	}
}

func (s *server) summarize(devices []router.Device) []deviceSummary {
	results := make([]deviceSummary, len(devices))
	for i, d := range devices {
		name := d.NickName
		if name == "" {
			name = d.Name
		}
		vendor := s.db.Lookup(d.MAC)
		if vendor == "" {
			vendor = d.Vendor
		}
		results[i] = deviceSummary{
			MAC:          d.MAC,
			Name:         name,
			IP:           d.IP,
			Vendor:       vendor,
			RSSI:         strings.TrimSpace(d.RSSI),
			Online:       d.IsOnline == "1",
			Blocked:      d.InternetMode == "block",
			Connectivity: connectivity(d.IsWL),
		}
	}
	return results
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	devices, err := s.rm.Devices()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	summaries := s.summarize(devices)
	jsonBytes, _ := json.Marshal(summaries)

	sort.Slice(summaries, func(i, j int) bool {
		a, b := summaries[i], summaries[j]
		if a.Online != b.Online {
			return a.Online
		}
		na := strings.ToLower(a.Name)
		if na == "" {
			na = strings.ToLower(a.MAC)
		}
		nb := strings.ToLower(b.Name)
		if nb == "" {
			nb = strings.ToLower(b.MAC)
		}
		return na < nb
	})

	online, blocked := 0, 0
	for _, d := range summaries {
		if d.Online {
			online++
		}
		if d.Blocked {
			blocked++
		}
	}

	data := indexData{
		Devices:     summaries,
		DevicesJSON: template.JS(jsonBytes),
		Online:      online,
		Offline:     len(summaries) - online,
		Blocked:     blocked,
		Total:       len(summaries),
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "base", data); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func (s *server) handleDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.rm.Devices()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Intentionally returns only device metadata; tracked domain lists are
	// never included in the general device list response.
	writeJSON(w, http.StatusOK, s.summarize(devices))
}

func (s *server) handleBlock(w http.ResponseWriter, r *http.Request) {
	mac := r.PathValue("mac")

	name := mac
	if devices, err := s.rm.Devices(); err == nil {
		for _, d := range devices {
			if strings.EqualFold(d.MAC, mac) {
				if d.NickName != "" {
					name = d.NickName
				} else if d.Name != "" {
					name = d.Name
				}
				break
			}
		}
	}

	if err := s.rm.Block(mac, name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"mac": mac, "status": "blocked"})
}

func (s *server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	mac := r.PathValue("mac")

	if err := s.rm.Unblock(mac); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"mac": mac, "status": "unblocked"})
}

type trackingStatusesResponse struct {
	DefaultLimit int                               `json:"default_limit"`
	MaxLimit     int                               `json:"max_limit"`
	WindowLabel  string                            `json:"window_label"`
	Devices      map[string]tracker.TrackingStatus `json:"devices"`
}

func (s *server) handleTrackingStatuses(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	devices := map[string]tracker.TrackingStatus{}
	if s.tracker != nil {
		devices = s.tracker.TrackingStatuses()
	}
	writeJSON(w, http.StatusOK, trackingStatusesResponse{
		DefaultLimit: s.defaultLimit,
		MaxLimit:     s.maxLimit,
		WindowLabel:  s.windowLabel,
		Devices:      devices,
	})
}

func (s *server) handleDeviceDomains(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	mac := r.PathValue("mac")
	if strings.TrimSpace(mac) == "" {
		writeError(w, http.StatusBadRequest, "missing device MAC")
		return
	}
	if s.tracker == nil {
		writeError(w, http.StatusServiceUnavailable, "domain tracker unavailable")
		return
	}

	limitOverride := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		limitOverride = n
	}

	writeJSON(w, http.StatusOK, s.tracker.Report(mac, limitOverride))
}

type setTrackingRequest struct {
	Enabled bool `json:"enabled"`
	Limit   int  `json:"limit,omitempty"`
}

func (s *server) handleSetDeviceTracking(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	mac := r.PathValue("mac")
	if strings.TrimSpace(mac) == "" {
		writeError(w, http.StatusBadRequest, "missing device MAC")
		return
	}
	if s.tracker == nil {
		writeError(w, http.StatusServiceUnavailable, "domain tracker unavailable")
		return
	}

	var req setTrackingRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if err := s.tracker.SetTracking(mac, req.Enabled, req.Limit); err != nil {
		writeError(w, http.StatusInternalServerError, "could not update tracking setting")
		return
	}

	if req.Enabled {
		// Trigger an immediate background poll so newly enabled devices begin
		// collecting without waiting for the next tick.
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := s.tracker.PollOnce(ctx); err != nil {
				log.Printf("domain tracker poll error: %v", err)
			}
		}()
	}

	writeJSON(w, http.StatusOK, s.tracker.Report(mac, 0))
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /api/devices", s.handleDevices)
	mux.HandleFunc("POST /api/devices/{mac}/block", s.handleBlock)
	mux.HandleFunc("POST /api/devices/{mac}/unblock", s.handleUnblock)
	mux.HandleFunc("GET /api/devices/tracking", s.handleTrackingStatuses)
	mux.HandleFunc("GET /api/devices/{mac}/domains", s.handleDeviceDomains)
	mux.HandleFunc("PUT /api/devices/{mac}/domains/tracking", s.handleSetDeviceTracking)
	return mux
}

func buildDNSSource(rm *routerManager, defaultTTL time.Duration) tracker.DNSSource {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("DOMAIN_TRACK_DNS_SOURCE")))
	if mode == "" {
		mode = "auto"
	}

	adguardURL := strings.TrimSpace(os.Getenv("ADGUARD_URL"))
	dnsmasqPath := strings.TrimSpace(os.Getenv("DNSMASQ_LOG_PATH"))

	switch mode {
	case "none", "off", "disabled":
		return tracker.NoneDNSSource{}
	case "adguard":
		if adguardURL == "" {
			log.Printf("warning: DOMAIN_TRACK_DNS_SOURCE=adguard but ADGUARD_URL is unset; falling back to none")
			return tracker.NoneDNSSource{}
		}
		return &tracker.AdGuardSource{
			BaseURL:    adguardURL,
			Username:   os.Getenv("ADGUARD_USER"),
			Password:   os.Getenv("ADGUARD_PASSWORD"),
			DefaultTTL: defaultTTL,
		}
	case "dnsmasq-log", "dnsmasq":
		if dnsmasqPath == "" {
			log.Printf("warning: DOMAIN_TRACK_DNS_SOURCE=dnsmasq-log but DNSMASQ_LOG_PATH is unset; falling back to none")
			return tracker.NoneDNSSource{}
		}
		return &tracker.DnsmasqFileSource{
			Path:       dnsmasqPath,
			DefaultTTL: defaultTTL,
		}
	case "router-log":
		return &tracker.RouterLogSource{
			FetchLog:   rm.SystemLog,
			DefaultTTL: defaultTTL,
		}
	default: // "auto"
		if adguardURL != "" {
			return &tracker.AdGuardSource{
				BaseURL:    adguardURL,
				Username:   os.Getenv("ADGUARD_USER"),
				Password:   os.Getenv("ADGUARD_PASSWORD"),
				DefaultTTL: defaultTTL,
			}
		}
		if dnsmasqPath != "" {
			return &tracker.DnsmasqFileSource{
				Path:       dnsmasqPath,
				DefaultTTL: defaultTTL,
			}
		}
		return &tracker.RouterLogSource{
			FetchLog:   rm.SystemLog,
			DefaultTTL: defaultTTL,
		}
	}
}

func envDuration(name string, fallback time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		log.Printf("warning: invalid %s=%q, using %s", name, raw, fallback)
		return fallback
	}
	return d
}

func envInt(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		log.Printf("warning: invalid %s=%q, using %d", name, raw, fallback)
		return fallback
	}
	return n
}

func envBool(name string, fallback bool) bool {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(name)))
	if raw == "" {
		return fallback
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		log.Printf("warning: invalid %s=%q, using %v", name, raw, fallback)
		return fallback
	}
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

func main() {
	if _, err := os.Stat(".env"); err == nil {
		if err := godotenv.Load(); err != nil {
			log.Printf("note: could not load .env: %v", err)
		}
	}

	username := os.Getenv("R_USER")
	password := os.Getenv("R_PASSWORD")
	if username == "" || password == "" {
		log.Fatal("R_USER and R_PASSWORD must be set (via env or .env file)")
	}

	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	var db oui.DB
	if path := os.Getenv("OUI_DB"); path != "" {
		var err error
		if db, err = oui.Load(path); err != nil {
			log.Printf("warning: could not load OUI DB: %v", err)
		}
	}

	routerURL := os.Getenv("ROUTER_URL")
	if routerURL == "" {
		routerURL = defaultRouterURL
	}

	storePath := strings.TrimSpace(os.Getenv("DOMAIN_TRACK_STORE"))
	if storePath == "" {
		storePath = defaultStorePath
	}
	window := envDuration("DOMAIN_TRACK_WINDOW", defaultTrackWindow)
	pollInterval := envDuration("DOMAIN_TRACK_POLL_INTERVAL", defaultPollInterval)
	defaultLimit := envInt("DOMAIN_TRACK_LIMIT", defaultTrackLimit)
	maxDomains := envInt("DOMAIN_TRACK_MAX_DOMAINS", defaultMaxDomains)
	dnsTTL := envDuration("DOMAIN_TRACK_DNS_TTL", defaultDNSTTL)
	enablePTR := envBool("DOMAIN_TRACK_PTR", true)

	rm := newRouterManager(routerURL, username, password)
	dnsSource := buildDNSSource(rm, dnsTTL)

	var ptrResolver tracker.PTRResolver
	if enablePTR {
		ptrResolver = tracker.NewCachingPTRResolver()
	}

	tr, err := tracker.New(tracker.Config{
		StorePath:           storePath,
		Window:              window,
		PollInterval:        pollInterval,
		DefaultLimit:        defaultLimit,
		MaxLimit:            defaultMaxLimit,
		MaxDomainsPerDevice: maxDomains,
	}, rm, dnsSource, ptrResolver)
	if err != nil {
		log.Fatalf("initialize domain tracker: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go tr.Start(ctx)
	log.Printf("domain tracker ready (poll=%s, window=%s, limit=%d, dns_source=%s, ptr=%v)",
		pollInterval, formatWindowLabel(window), defaultLimit, dnsSource.Name(), enablePTR)

	s := &server{
		rm:           rm,
		db:           db,
		tracker:      tr,
		defaultLimit: defaultLimit,
		maxLimit:     defaultMaxLimit,
		windowLabel:  formatWindowLabel(window),
	}

	httpServer := &http.Server{
		Addr:    addr,
		Handler: s.routes(),
	}

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()

	log.Printf("listening on %s", addr)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
