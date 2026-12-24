// rootferret-agent reports security facts about this host to a dashboard.
// Standard library only: one static binary, no runtime dependencies.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"rootferret-agent/internal/checks"
	"rootferret-agent/internal/collect"
	"rootferret-agent/internal/config"
	"rootferret-agent/internal/deps"
	"rootferret-agent/internal/transport"
)

const Version = "0.4.0"

func main() {
	configPath := flag.String("config", "", "config file (default "+config.DefaultPath()+")")
	once := flag.Bool("once", false, "send one report, including a malware scan, and exit")
	print := flag.Bool("print", false, "print the report as JSON instead of sending it")
	version := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *version {
		fmt.Println(Version)
		return
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	client := transport.New(cfg.ServerURL, cfg.EnrollToken, cfg.InsecureTLS)
	sqli := &checks.SQLi{Globs: cfg.WebLogs}
	var malware []checks.Finding
	var lastScan *time.Time
	var apps []deps.Source // set until the dashboard has received it
	var appsAt *time.Time

	report := func() transport.Report {
		facts, pkgs, err := collect.Host(cfg.HostnameOverride)
		if err != nil {
			log.Printf("inventory: %v", err)
		}
		if pkgs == nil {
			pkgs = []collect.Package{}
		}
		f := append(checks.Fast(facts.PkgManager), sqli.Run())
		return transport.Report{
			AgentVersion: Version, Timestamp: time.Now().UTC(), Host: facts, Packages: pkgs,
			Findings: append(f, malware...), Metrics: collect.CollectMetrics(),
			ConfigHashes: collect.ConfigHashes(cfg.WatchFiles), LastScan: lastScan,
			Apps: apps, AppsAt: appsAt,
		}
	}
	findApps := func() []deps.Source {
		deadline := time.Now().Add(20 * time.Minute)
		found := deps.Host(cfg.AppPaths, deadline)
		if cfg.Containers && runtime.GOOS == "linux" {
			found = append(found, deps.Containers(deadline)...)
		}
		if found == nil {
			found = []deps.Source{}
		}
		return found
	}
	setApps := func(a []deps.Source) {
		now := time.Now().UTC()
		apps, appsAt = a, &now
	}
	scan := func() []checks.Finding { return checks.Malware(cfg.ScanPaths, cfg.WebRoots) }
	send := func() (scanNow, ok bool) {
		r := report()
		reply, err := client.Send(r)
		if err != nil {
			log.Printf("report send failed: %v", err)
			return false, false
		}
		msg := fmt.Sprintf("report sent: %d packages, %d checks", len(r.Packages), len(r.Findings))
		if apps != nil {
			msg += fmt.Sprintf(", %d applications and containers", len(apps))
		}
		log.Print(msg)
		apps, appsAt = nil, nil
		return reply.ScanNow, true
	}

	if *once || *print {
		if cfg.ScanInterval > 0 {
			setApps(findApps())
			malware = scan()
			now := time.Now().UTC()
			lastScan = &now
		}
		if *print {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(report())
			return
		}
		if _, ok := send(); !ok {
			os.Exit(1)
		}
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("rootferret-agent %s: reporting to %s every %s", Version, cfg.ServerURL, cfg.Interval)

	// The scan can take an hour, so it runs beside the report loop.
	found := make(chan []deps.Source, 1)
	done := make(chan []checks.Finding, 1)
	scanning := false
	startScan := func() {
		if !scanning {
			scanning = true
			log.Print("scan started")
			go func() {
				found <- findApps()
				done <- scan()
			}()
		}
	}
	cycle := func() {
		now, _ := send()
		due := cfg.ScanInterval > 0 && (lastScan == nil || time.Since(*lastScan) >= cfg.ScanInterval)
		if now || due {
			startScan()
		}
	}
	cycle()
	tick := time.NewTicker(cfg.Interval)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			cycle()
		case a := <-found:
			setApps(a)
			send()
		case malware = <-done:
			scanning = false
			t := time.Now().UTC()
			lastScan = &t
			log.Print("scan finished")
			send()
		case <-ctx.Done():
			log.Print("shutting down")
			return
		}
	}
}
