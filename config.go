package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

const (
	defaultMtoolDir   = ".mtool"
	defaultConfigPath = ".mtool/config.json"
	defaultCertsDir   = ".mtool/certs"
)

type appConfig struct {
	Serve serveConfig `json:"serve"`
	Sync  syncConfig  `json:"sync"`
}

type serveConfig struct {
	Dir           string            `json:"dir"`
	Dirs          map[string]string `json:"dirs,omitempty"`
	Addr          string            `json:"addr"`
	CA            string            `json:"ca"`
	Cert          string            `json:"cert"`
	Key           string            `json:"key"`
	Push          *bool             `json:"push"`
	WatchInterval string            `json:"watch_interval"`
	Daemon        *bool             `json:"daemon"`
	Log           string            `json:"log"`
	Cache         string            `json:"cache"`
}

type syncConfig struct {
	URL         string            `json:"url"`
	Dir         string            `json:"dir"`
	Dirs        map[string]string `json:"dirs,omitempty"`
	CA          string            `json:"ca"`
	Cert        string `json:"cert"`
	Key         string `json:"key"`
	Workers     int    `json:"workers"`
	ChunkMB     int    `json:"chunk_mb"`
	ThresholdMB int    `json:"threshold_mb"`
	OnConflict  string `json:"on_conflict"`
	Interval    string `json:"interval"`
	Push        *bool  `json:"push"`
	PushOnly    *bool  `json:"push_only"`
	Daemon      *bool  `json:"daemon"`
	Log         string `json:"log"`
	Cache       string `json:"cache"`
}

// findConfigFlag scans args for -config / --config before flag.FlagSet.Parse so
// config.json values can serve as defaults overridden by explicit CLI flags.
func findConfigFlag(args []string) (path string, explicit bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if a == "-config" || a == "--config" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", true
		}
		if strings.HasPrefix(a, "-config=") {
			return strings.TrimPrefix(a, "-config="), true
		}
		if strings.HasPrefix(a, "--config=") {
			return strings.TrimPrefix(a, "--config="), true
		}
	}
	return defaultConfigPath, false
}

func loadConfig(path string, explicit bool) (*appConfig, error) {
	if path == "" {
		if explicit {
			return nil, fmt.Errorf("--config requires a file path")
		}
		return &appConfig{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			return &appConfig{}, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg appConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	return &cfg, nil
}
