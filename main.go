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
  mtool serve  [flags] [dir]        Serve a directory over HTTPS with strict mTLS (default :21022)
  mtool sync   [flags] <host> [dir] Sync server -> local (never deletes local files)

Run "mtool <command> -h" for flags.
`)
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	var opts keygenOptions
	fs.StringVar(&opts.outDir, "out", "./certs", "output directory for certs and keys")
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

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var opts serveOptions
	fs.StringVar(&opts.dir, "dir", ".", "directory to serve")
	fs.StringVar(&opts.addr, "addr", ":"+defaultPort, "listen address")
	fs.StringVar(&opts.caPath, "ca", "./certs/ca.crt", "CA cert used to verify clients")
	fs.StringVar(&opts.certPath, "cert", "./certs/server.pem", "server TLS cert (combined cert+key PEM, or cert file if --key is set)")
	fs.StringVar(&opts.keyPath, "key", "", "optional separate server TLS private key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 && opts.dir == "." {
		opts.dir = fs.Arg(0)
	}
	return runServe(opts)
}

func cmdSync(args []string) error {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	var opts syncOptions
	var intervalStr string
	opts.interval = 60 * time.Minute
	fs.StringVar(&opts.serverURL, "url", "", "server IP, hostname, or URL (assumes https:// and port 21022)")
	fs.StringVar(&opts.dir, "dir", ".", "local destination directory")
	fs.StringVar(&opts.caPath, "ca", "./certs/ca.crt", "CA cert used to verify server")
	fs.StringVar(&opts.certPath, "cert", "./certs/client.pem", "client TLS cert (combined cert+key PEM, or cert file if --key is set)")
	fs.StringVar(&opts.keyPath, "key", "", "optional separate client TLS private key")
	fs.IntVar(&opts.workers, "workers", 8, "concurrent download workers / TCP connections")
	fs.IntVar(&opts.chunkMB, "chunk-mb", 8, "segment size in MB for large files")
	fs.IntVar(&opts.thresholdMB, "threshold-mb", 8, "file size threshold in MB to enable segmented download")
	fs.StringVar(&opts.onConflict, "on-conflict", "overwrite", "action when remote file differs from local: overwrite, skip, or version")
	fs.StringVar(&intervalStr, "interval", "60m", "poll interval (e.g. 60m, 5m, 30s); 0 runs once")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pos := fs.Args()
	if opts.serverURL == "" && len(pos) > 0 {
		opts.serverURL = pos[0]
		pos = pos[1:]
	}
	if opts.dir == "." && len(pos) > 0 {
		opts.dir = pos[0]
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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runSync(ctx, opts)
}
