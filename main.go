package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "serve":
		err = cmdServe(os.Args[2:])
	case "sync":
		err = cmdSync(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `mtool - portable mTLS append-only segmented file sync

Usage:
  mtool keygen [flags]              Generate Ed25519 X.509 CA and combined server/client PEMs
  mtool serve  [flags] [dir]        Serve one or more directories over HTTPS with strict mTLS (default :21022)
  mtool sync   [flags] <host> [dir] Sync server -> local (never deletes local files)

Reads ./.mtool/config.json automatically if present (override with --config <path>).
Run "mtool <command> -h" for flags.
`)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	var opts keygenOptions
	fs.StringVar(&opts.outDir, "out", defaultCertsDir, "output directory for certs and keys")
	fs.StringVar(&opts.hosts, "hosts", "localhost,127.0.0.1", "comma-separated DNS names and IPs for server cert SANs")
	fs.IntVar(&opts.days, "days", 3650, "certificate validity in days")
	fs.StringVar(&opts.clientName, "client-name", "client", "output base name and CN for client cert")
	fs.BoolVar(&opts.clientOnly, "client-only", false, "sign a new client cert using existing ca.crt/ca.key in --out")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := runKeygen(opts); err != nil {
		return err
	}
	if opts.clientOnly {
		fmt.Printf("generated combined client PEM in %s: %s.pem\n", opts.outDir, opts.clientName)
	} else {
		fmt.Printf("generated mTLS certs in %s: ca.crt, ca.key, server.pem, %s.pem\n", opts.outDir, opts.clientName)
	}
	return nil
}

type stringSliceFlag struct {
	values []string
	set    bool
}

func (f *stringSliceFlag) String() string {
	return ""
}

func (f *stringSliceFlag) Set(val string) error {
	f.set = true
	f.values = append(f.values, val)
	return nil
}

func cmdServe(args []string) error {
	cfgPath, cfgExplicit := findConfigFlag(args)
	cfg, err := loadConfig(cfgPath, cfgExplicit)
	if err != nil {
		return err
	}

	opts := serveOptions{
		dir:           ".",
		addr:          ":" + defaultPort,
		caPath:        defaultCertsDir + "/ca.crt",
		certPath:      defaultCertsDir + "/server.pem",
		push:          true,
		watchInterval: defaultWatchInterval,
		cachePath:     defaultServeCachePath,
	}
	watchStr := defaultWatchInterval.String()
	if cfg.Serve.Dir != "" && len(cfg.Serve.Dirs) > 0 {
		return fmt.Errorf("config serve: specify either \"dir\" or \"dirs\", not both")
	}
	if cfg.Serve.Dir != "" {
		opts.dir = cfg.Serve.Dir
	}
	if cfg.Serve.Addr != "" {
		opts.addr = cfg.Serve.Addr
	}
	if cfg.Serve.CA != "" {
		opts.caPath = cfg.Serve.CA
	}
	if cfg.Serve.Cert != "" {
		opts.certPath = cfg.Serve.Cert
	}
	if cfg.Serve.Key != "" {
		opts.keyPath = cfg.Serve.Key
	}
	if cfg.Serve.Push != nil {
		opts.push = *cfg.Serve.Push
	}
	if cfg.Serve.WatchInterval != "" {
		watchStr = cfg.Serve.WatchInterval
	}
	if cfg.Serve.Cache != "" {
		opts.cachePath = cfg.Serve.Cache
	}

	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var configFlag string
	var dirFlags stringSliceFlag
	var daemon bool
	logPath := "mtool-serve.log"
	if cfg.Serve.Daemon != nil {
		daemon = *cfg.Serve.Daemon
	}
	if cfg.Serve.Log != "" {
		logPath = cfg.Serve.Log
	}
	fs.StringVar(&configFlag, "config", cfgPath, "path to config.json")
	fs.Var(&dirFlags, "dir", "directory to serve (repeatable; use name=/path to mount under a prefix)")
	fs.StringVar(&opts.addr, "addr", opts.addr, "listen address")
	fs.StringVar(&opts.caPath, "ca", opts.caPath, "CA cert used to verify clients")
	fs.StringVar(&opts.certPath, "cert", opts.certPath, "server TLS cert (combined cert+key PEM, or cert file if --key is set)")
	fs.StringVar(&opts.keyPath, "key", opts.keyPath, "optional separate server TLS private key")
	fs.BoolVar(&opts.push, "push", opts.push, "enable SSE push notifications for new/changed files")
	fs.StringVar(&watchStr, "watch-interval", watchStr, "polling fallback interval when fanotify/inotify are unavailable (0 disables watching)")
	fs.StringVar(&opts.cachePath, "cache", opts.cachePath, "path to checksum cache file (empty disables)")
	fs.BoolVar(&opts.webui, "webui", false, "enable embedded Web UI on the main mTLS listener")
	fs.StringVar(&opts.webuiAddr, "webui-addr", opts.webuiAddr, "optional HTTPS address for Web UI without mTLS (implies --webui; e.g. :21023 or 127.0.0.1:21023)")
	fs.StringVar(&opts.webuiAcmeIP, "webui-acme-ip", opts.webuiAcmeIP, "public IPv4/IPv6 (or 'auto') for Let's Encrypt shortlived IP certificate")
	fs.StringVar(&opts.webuiAcmeHTTP, "webui-acme-http", defaultACMEHTTPAddr, "listen address for ACME http-01 challenge server")
	fs.StringVar(&opts.webuiAcmeDir, "webui-acme-dir", defaultACMEDir, "directory to store ACME account key and issued certificate")
	fs.BoolVar(&opts.webuiAcmeStaging, "webui-acme-staging", false, "use Let's Encrypt staging directory for Web UI ACME")
	fs.BoolVar(&opts.debug, "debug", false, "enable verbose debug logging (e.g. Web UI requests)")
	fs.BoolVar(&daemon, "d", daemon, "run in the background (daemonize)")
	fs.StringVar(&logPath, "log", logPath, "log file path when running with -d")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case dirFlags.set:
		roots, err := parseServeDirSpecs(dirFlags.values)
		if err != nil {
			return err
		}
		opts.dirs = roots
	case len(cfg.Serve.Dirs) > 0:
		roots, err := parseServeDirsMap(cfg.Serve.Dirs)
		if err != nil {
			return err
		}
		opts.dirs = roots
	default:
		if fs.NArg() > 0 && opts.dir == "." {
			opts.dir = fs.Arg(0)
		}
		roots, err := parseServeDirSpecs([]string{opts.dir})
		if err != nil {
			return err
		}
		opts.dirs = roots
	}
	if opts.push && watchStr != "" && watchStr != "0" {
		d, err := time.ParseDuration(watchStr)
		if err != nil {
			return fmt.Errorf("invalid --watch-interval: %w", err)
		}
		opts.watchInterval = d
	} else if !opts.push || watchStr == "0" {
		opts.watchInterval = 0
	}
	if daemon && !isDaemonChild() {
		pid, err := startDaemon(logPath)
		if err != nil {
			return err
		}
		fmt.Printf("mtool serve started in background (pid=%d, log=%s)\n", pid, logPath)
		return nil
	}
	return runServe(opts)
}

func cmdSync(args []string) error {
	cfgPath, cfgExplicit := findConfigFlag(args)
	cfg, err := loadConfig(cfgPath, cfgExplicit)
	if err != nil {
		return err
	}

	opts := syncOptions{
		dir:         ".",
		caPath:      defaultCertsDir + "/ca.crt",
		certPath:    defaultCertsDir + "/client.pem",
		workers:     8,
		chunkMB:     8,
		thresholdMB: 8,
		onConflict:  "overwrite",
		interval:    60 * time.Minute,
		push:        true,
		cachePath:   defaultSyncCachePath,
	}
	intervalStr := "60m"
	if cfg.Sync.Dir != "" && len(cfg.Sync.Dirs) > 0 {
		return fmt.Errorf("config sync: specify either \"dir\" or \"dirs\", not both")
	}
	if cfg.Sync.URL != "" {
		opts.serverURL = cfg.Sync.URL
	}
	if cfg.Sync.Dir != "" {
		opts.dir = cfg.Sync.Dir
	}
	if cfg.Sync.CA != "" {
		opts.caPath = cfg.Sync.CA
	}
	if cfg.Sync.Cert != "" {
		opts.certPath = cfg.Sync.Cert
	}
	if cfg.Sync.Key != "" {
		opts.keyPath = cfg.Sync.Key
	}
	if cfg.Sync.Workers > 0 {
		opts.workers = cfg.Sync.Workers
	}
	if cfg.Sync.ChunkMB > 0 {
		opts.chunkMB = cfg.Sync.ChunkMB
	}
	if cfg.Sync.ThresholdMB > 0 {
		opts.thresholdMB = cfg.Sync.ThresholdMB
	}
	if cfg.Sync.OnConflict != "" {
		opts.onConflict = cfg.Sync.OnConflict
	}
	if cfg.Sync.Interval != "" {
		intervalStr = cfg.Sync.Interval
	}
	if cfg.Sync.Push != nil {
		opts.push = *cfg.Sync.Push
	}
	if cfg.Sync.PushOnly != nil {
		opts.pushOnly = *cfg.Sync.PushOnly
	}
	if cfg.Sync.Cache != "" {
		opts.cachePath = cfg.Sync.Cache
	}

	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	var configFlag string
	var dirFlags stringSliceFlag
	var daemon bool
	logPath := "mtool-sync.log"
	if cfg.Sync.Daemon != nil {
		daemon = *cfg.Sync.Daemon
	}
	if cfg.Sync.Log != "" {
		logPath = cfg.Sync.Log
	}
	fs.StringVar(&configFlag, "config", cfgPath, "path to config.json")
	fs.StringVar(&opts.serverURL, "url", opts.serverURL, "server IP, hostname, or URL (assumes https:// and port 21022)")
	fs.Var(&dirFlags, "dir", "local destination directory (repeatable; use name=/path to map a server mount)")
	fs.StringVar(&opts.caPath, "ca", opts.caPath, "CA cert used to verify server")
	fs.StringVar(&opts.certPath, "cert", opts.certPath, "client TLS cert (combined cert+key PEM, or cert file if --key is set)")
	fs.StringVar(&opts.keyPath, "key", opts.keyPath, "optional separate client TLS private key")
	fs.IntVar(&opts.workers, "workers", opts.workers, "concurrent download workers / TCP connections")
	fs.IntVar(&opts.chunkMB, "chunk-mb", opts.chunkMB, "segment size in MB for large files")
	fs.IntVar(&opts.thresholdMB, "threshold-mb", opts.thresholdMB, "file size threshold in MB to enable segmented download")
	fs.StringVar(&opts.onConflict, "on-conflict", opts.onConflict, "action when remote file differs from local: overwrite, skip, or version")
	fs.StringVar(&intervalStr, "interval", intervalStr, "poll interval (e.g. 60m, 5m, 30s); 0 runs once")
	fs.BoolVar(&opts.push, "push", opts.push, "subscribe to server SSE push notifications for immediate sync")
	fs.BoolVar(&opts.pushOnly, "push-only", opts.pushOnly, "disable periodic polling; sync on start to catch up and wait for server SSE pushes")
	fs.BoolVar(&opts.dry, "dry", opts.dry, "dry run: list planned actions without making any changes")
	fs.StringVar(&opts.cachePath, "cache", opts.cachePath, "path to local checksum cache file (empty disables)")
	fs.BoolVar(&daemon, "d", daemon, "run in the background (daemonize)")
	fs.StringVar(&logPath, "log", logPath, "log file path when running with -d")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pos := fs.Args()
	if len(pos) > 0 && opts.serverURL == "" {
		opts.serverURL = pos[0]
		pos = pos[1:]
	}
	switch {
	case dirFlags.set:
		roots, err := parseServeDirSpecs(dirFlags.values)
		if err != nil {
			return err
		}
		opts.dirs = roots
	case len(cfg.Sync.Dirs) > 0:
		roots, err := parseServeDirsMap(cfg.Sync.Dirs)
		if err != nil {
			return err
		}
		opts.dirs = roots
	default:
		if len(pos) > 0 && opts.dir == "." {
			opts.dir = pos[0]
		}
		roots, err := parseServeDirSpecs([]string{opts.dir})
		if err != nil {
			return err
		}
		opts.dirs = roots
	}
	if opts.serverURL == "" {
		return fmt.Errorf("server address is required (e.g. mtool sync 10.0.0.5 /data/local)")
	}
	if intervalStr == "0" {
		opts.interval = 0
	} else if intervalStr != "" {
		d, err := time.ParseDuration(intervalStr)
		if err != nil {
			return fmt.Errorf("invalid --interval: %w", err)
		}
		opts.interval = d
	}

	if daemon && !opts.dry && !isDaemonChild() {
		pid, err := startDaemon(logPath)
		if err != nil {
			return err
		}
		fmt.Printf("mtool sync started in background (pid=%d, log=%s)\n", pid, logPath)
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runSync(ctx, opts)
}
