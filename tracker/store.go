package tracker

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const storeVersion = 1

// Bucket stores bounded aggregate counts for a single time slice.
// No raw connection details (ports, destination IPs, timestamps) or DNS query logs
// are ever stored here.
type Bucket struct {
	Start           time.Time      `json:"start"`
	Domains         map[string]int `json:"domains,omitempty"`
	UnattributedIPs map[string]int `json:"unattributed_ips,omitempty"`
	InferredServers map[string]int `json:"inferred_servers,omitempty"`
	Attributed      int            `json:"attributed"`
	Ambiguous       int            `json:"ambiguous"`
	NoDNS           int            `json:"no_dns"`
}

type persistedDevice struct {
	Enabled   bool      `json:"enabled"`
	Limit     int       `json:"limit"`
	EnabledAt time.Time `json:"enabled_at"`
	Buckets   []Bucket  `json:"buckets,omitempty"`
}

type storeFile struct {
	Version int                         `json:"version"`
	Devices map[string]*persistedDevice `json:"devices"`
}

func loadStore(path string) (*storeFile, error) {
	if path == "" {
		return &storeFile{Version: storeVersion, Devices: make(map[string]*persistedDevice)}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &storeFile{Version: storeVersion, Devices: make(map[string]*persistedDevice)}, nil
		}
		return nil, fmt.Errorf("read domain store: %w", err)
	}
	var sf storeFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("decode domain store: %w", err)
	}
	if sf.Devices == nil {
		sf.Devices = make(map[string]*persistedDevice)
	}
	return &sf, nil
}

func saveStoreAtomic(path string, sf *storeFile) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create domain store directory: %w", err)
		}
	}

	data, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return fmt.Errorf("encode domain store: %w", err)
	}
	data = append(data, '\n')

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create temp domain store: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("write temp domain store: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("sync temp domain store: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("close temp domain store: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename domain store: %w", err)
	}
	return nil
}

func clonePersistedDevice(d *persistedDevice) *persistedDevice {
	cp := &persistedDevice{
		Enabled:   d.Enabled,
		Limit:     d.Limit,
		EnabledAt: d.EnabledAt,
		Buckets:   make([]Bucket, len(d.Buckets)),
	}
	for i, b := range d.Buckets {
		bc := Bucket{
			Start:      b.Start,
			Attributed: b.Attributed,
			Ambiguous:  b.Ambiguous,
			NoDNS:      b.NoDNS,
		}
		if len(b.Domains) > 0 {
			bc.Domains = make(map[string]int, len(b.Domains))
			for k, v := range b.Domains {
				bc.Domains[k] = v
			}
		}
		if len(b.UnattributedIPs) > 0 {
			bc.UnattributedIPs = make(map[string]int, len(b.UnattributedIPs))
			for k, v := range b.UnattributedIPs {
				bc.UnattributedIPs[k] = v
			}
		}
		if len(b.InferredServers) > 0 {
			bc.InferredServers = make(map[string]int, len(b.InferredServers))
			for k, v := range b.InferredServers {
				bc.InferredServers[k] = v
			}
		}
		cp.Buckets[i] = bc
	}
	return cp
}
