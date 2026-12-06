// Package store manages persistent user preferences on disk.
package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// AppConfig stores user-configurable preferences across app launches.
type AppConfig struct {
	ClashEnabled bool   `json:"clashEnabled"`
	ClashURL     string `json:"clashUrl"`
	ClashSecret  string `json:"clashSecret"`
	MaskDirectIP bool   `json:"maskDirectIp"`
	Concurrency  int    `json:"concurrency"`
}

// Default returns sensible zero-configuration defaults for ordinary users.
func Default() AppConfig {
	return AppConfig{
		ClashEnabled: false,
		ClashURL:     "http://127.0.0.1:9090",
		ClashSecret:  "",
		MaskDirectIP: true,
		Concurrency:  16,
	}
}

// Store safely reads and writes AppConfig to disk.
type Store struct {
	mu   sync.Mutex
	path string
	cfg  AppConfig
}

// New loads AppConfig from dir/config.json or initializes defaults.
func New(dir string) *Store {
	s := &Store{
		cfg: Default(),
	}
	if dir != "" {
		s.path = filepath.Join(dir, "config.json")
		if data, err := os.ReadFile(s.path); err == nil {
			var loaded AppConfig
			if json.Unmarshal(data, &loaded) == nil {
				if loaded.ClashURL == "" {
					loaded.ClashURL = "http://127.0.0.1:9090"
				}
				if loaded.Concurrency <= 0 || loaded.Concurrency > 32 {
					loaded.Concurrency = 16
				}
				s.cfg = loaded
			}
		}
	}
	return s
}

// Get returns a copy of the current AppConfig.
func (s *Store) Get() AppConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

// Save updates and persists AppConfig to disk.
func (s *Store) Save(cfg AppConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cfg.ClashURL == "" {
		cfg.ClashURL = "http://127.0.0.1:9090"
	}
	if cfg.Concurrency <= 0 || cfg.Concurrency > 32 {
		cfg.Concurrency = 16
	}
	s.cfg = cfg

	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, data, 0o600)
}
