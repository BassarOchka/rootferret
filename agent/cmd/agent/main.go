// rootferret-agent reports security facts about this host to a dashboard.
// Standard library only: one static binary, no runtime dependencies.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"rootferret-agent/internal/antivirus"
	"rootferret-agent/internal/checks"
	"rootferret-agent/internal/collect"
	"rootferret-agent/internal/config"
	"rootferret-agent/internal/deps"
	"rootferret-agent/internal/policy"
	"rootferret-agent/internal/transport"
)

const Version = "0.6.4"

// guard keeps the agent alive if a file breaks one of the parsers.
func guard[T any](what string, scan func() []T, onPanic []T) (out []T) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("%s failed: %v", what, r)
			out = onPanic
		}
	}()
	return scan()
}

// cacheDir holds the antivirus result and the list of images already read.
func cacheDir() string {
	if d := os.Getenv("CACHE_DIRECTORY"); d != "" { // from systemd
		return d
	}
	d := "/var/cache/rootferret"
	if runtime.GOOS == "windows" {
		d = filepath.Join(os.Getenv("ProgramData"), "rootferret", "cache")
	}
	if err := os.MkdirAll(d, 0o711); err != nil {
		log.Printf("cache directory: %v", err)
	}
	return d
}

type agent struct {
	cfg    *config.Config
	client *transport.Client
	sqli   *checks.SQLi
	av     *antivirus.Scanner
	cache  string

	policy  policy.Policy
	known   bool // the policy is the dashboard's, not the default
	modules []policy.Status

	malware  []checks.Finding
	lastScan *time.Time
	apps     []deps.Source // set until the dashboard has received it
	appsAt   *time.Time
	progress transport.Progress
}

func (a *agent) on(m string) bool { return policy.Active(a.modules, m) }

func (a *agent) report() transport.Report {
	a.modules = policy.Evaluate(a.policy, a.cfg)
	facts, pkgs, err := collect.Host(a.cfg.HostnameOverride)
	if err != nil {
		log.Printf("inventory: %v", err)
	}
	if pkgs == nil {
		pkgs = []collect.Package{}
	}
	f := []checks.Finding{}
	if a.on(policy.System) {
		f = append(f, checks.Fast(facts.PkgManager)...)
	}
	if a.on(policy.WebLogs) {
		f = append(f, a.sqli.Run())
	}
	for _, m := range a.malware {
		if m.Check != "webshells" || a.on(policy.Webshells) {
			f = append(f, m)
		}
	}
	if a.on(policy.Antivirus) && runtime.GOOS != "windows" {
		if v, ok := a.av.Latest(); ok {
			f = append(f, v)
		}
	}
	hashes := map[string]string{}
	if a.on(policy.Config) {
		hashes = collect.ConfigHashes(a.cfg.WatchFiles)
	}
	return transport.Report{
		AgentVersion: Version, Timestamp: time.Now().UTC(), Host: facts, Packages: pkgs,
		Findings: f, Metrics: collect.CollectMetrics(), ConfigHashes: hashes, LastScan: a.lastScan,
		Apps: a.apps, AppsAt: a.appsAt, Modules: a.modules, PolicyLocal: a.cfg.LocalPolicy,
	}
}

// step runs one part of the scan and shows it in the dashboard.
func (a *agent) step(st []policy.Status, module string, f func()) {
	if policy.Active(st, module) {
		a.progress.Set(module, "run", "")
		defer a.progress.Set(module, "done", "")
		f()
	}
}

func (a *agent) findApps(st []policy.Status) []deps.Source {
	const limit = 20 * time.Minute // for each of the two
	found := []deps.Source{}
	a.step(st, policy.Apps, func() { found = append(found, deps.Host(a.cfg.AppPaths, time.Now().Add(limit))...) })
	used := map[string]bool{}
	a.step(st, policy.Containers, func() { found = append(found, deps.Containers(time.Now().Add(limit), used)...) })
	a.step(st, policy.Images, func() {
		found = append(found, deps.Images(a.cache, used, time.Now().Add(2*time.Hour), func(n string) { a.progress.Set(policy.Images, "run", n) })...)
	})
	return found
}

func (a *agent) scan(st []policy.Status) []checks.Finding {
	out := []checks.Finding{}
	a.step(st, policy.Webshells, func() { out = append(out, checks.Webshells(a.cfg.WebRoots)) })
	if runtime.GOOS == "windows" {
		a.step(st, policy.Antivirus, func() { out = append(out, checks.Defender()) })
	}
	return out
}

func (a *agent) setApps(s []deps.Source) {
	now := time.Now().UTC()
	a.apps, a.appsAt = s, &now
}

// apply takes over a policy and reports whether it changed something.
func (a *agent) apply(p *policy.Policy) bool {
	if p == nil || a.cfg.LocalPolicy {
		return false
	}
	next := policy.Clean(*p)
	changed := !a.known || !policy.Same(next, a.policy)
	a.policy, a.known = next, true
	if changed {
		a.modules = policy.Evaluate(next, a.cfg)
		log.Printf("policy %q: %s", next.Name, policy.ActiveList(a.modules))
	}
	return changed
}

func (a *agent) fetchPolicy() error {
	if a.cfg.LocalPolicy || a.known {
		return nil
	}
	p, err := a.client.Policy()
	if err == nil {
		a.apply(p)
	}
	return err
}

func (a *agent) send() (reply transport.Reply, ok bool) {
	r := a.report()
	reply, err := a.client.Send(r)
	if err != nil {
		log.Printf("report send failed: %v", err)
		return reply, false
	}
	msg := fmt.Sprintf("report sent: %d packages, %d checks", len(r.Packages), len(r.Findings))
	if a.apps != nil {
		msg += fmt.Sprintf(", %d applications, containers and images", len(a.apps))
	}
	log.Print(msg)
	a.apps, a.appsAt = nil, nil
	return reply, true
}

// checkConnection is run by the installers, and by hand when no report arrives.
func (a *agent) checkConnection() bool {
	log.SetOutput(io.Discard) // the errors are printed below
	err := a.fetchPolicy()
	var r transport.Report
	if err == nil {
		r = a.report()
		_, err = a.client.Send(r)
	}
	if err != nil {
		fmt.Printf("NOT CONNECTED to %s\n  %v\n", a.cfg.ServerURL, err)
		return false
	}
	fmt.Printf("CONNECTED to %s\n  %s: %d packages reported\n", a.cfg.ServerURL, r.Host.Hostname, len(r.Packages))
	name := a.policy.Name
	if a.cfg.LocalPolicy {
		name = "local, set in agent.conf"
	} else if name == "" {
		name = "defaults, this dashboard is older than 0.6"
	}
	fmt.Printf("  policy: %s\n  checked here: %s\n", name, policy.ActiveList(r.Modules))
	for _, m := range r.Modules {
		if !m.Active {
			fmt.Printf("  not checked: %s (%s)\n", m.Module, m.Reason)
		}
	}
	return true
}

func main() {
	configPath := flag.String("config", "", "config file (default "+config.DefaultPath()+")")
	once := flag.Bool("once", false, "send one report, including the slow scan, and exit")
	check := flag.Bool("check", false, "send one report without the slow scan, say whether it worked, and exit")
	print := flag.Bool("print", false, "print the report as JSON instead of sending it")
	version := flag.Bool("version", false, "print the version and exit")
	clam := flag.Bool("clamav", false, "run one ClamAV scan (used by rootferret-clamav.service)")
	clamEnd := flag.String("clamav-end", "", "record how that service ended")
	dir := flag.String("dir", "", "cache directory")
	flag.Parse()
	if *version {
		fmt.Println(Version)
		return
	}
	if *dir == "" {
		*dir = cacheDir()
	}
	if *clamEnd != "" {
		antivirus.End(*dir, *clamEnd)
		return
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *clam {
		if err := antivirus.Scan(*dir, cfg.ScanPaths); err != nil {
			log.Fatalf("clamav: %v", err)
		}
		return
	}
	a := &agent{
		cfg: cfg, client: transport.New(cfg.ServerURL, cfg.EnrollToken, cfg.InsecureTLS), cache: *dir,
		sqli: &checks.SQLi{Globs: cfg.WebLogs}, av: &antivirus.Scanner{Dir: *dir, ConfigPath: *configPath},
		policy: policy.Clean(policy.Policy{Name: "local", ScanHours: 24}),
	}

	if *check {
		if !a.checkConnection() {
			os.Exit(1)
		}
		return
	}
	if *once || *print {
		if !*print {
			if err := a.fetchPolicy(); err != nil {
				log.Printf("policy: %v", err)
			}
		}
		a.modules = policy.Evaluate(a.policy, cfg)
		if policy.Interval(a.policy, cfg) > 0 {
			a.setApps(a.findApps(a.modules))
			a.malware = a.scan(a.modules)
			if a.on(policy.Antivirus) && runtime.GOOS != "windows" {
				if err := antivirus.Scan(*dir, cfg.ScanPaths); err != nil {
					log.Printf("clamav: %v", err)
				}
			}
			now := time.Now().UTC()
			a.lastScan = &now
		}
		if *print {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(a.report())
			return
		}
		if _, ok := a.send(); !ok {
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
	scanning, again, avBusy := false, false, false
	var nextStatus time.Time
	startScan := func() {
		if scanning {
			return
		}
		scanning = true
		st := policy.Evaluate(a.policy, cfg)
		log.Printf("scan started: %s", policy.ActiveList(st))
		steps := []string{}
		for _, m := range []string{policy.Apps, policy.Containers, policy.Images, policy.Webshells, policy.Antivirus} {
			if policy.Active(st, m) {
				steps = append(steps, m)
			}
		}
		a.progress.Begin(steps)
		defer func() { nextStatus = time.Time{} }() // tell the dashboard at once
		if policy.Active(st, policy.Antivirus) && runtime.GOOS != "windows" {
			if err := a.av.Start(); err != nil {
				log.Printf("clamav: %v", err)
				a.progress.Set(policy.Antivirus, "done", "")
			} else {
				avBusy = true
				a.progress.Set(policy.Antivirus, "run", "")
			}
		}
		go func() {
			found <- guard("application scan", func() []deps.Source { return a.findApps(st) }, nil)
			done <- guard("malware scan", func() []checks.Finding { return a.scan(st) }, []checks.Finding{{
				Check: "webshells", Category: "malware", Severity: checks.Warn, Detail: "the scan failed, see the agent's log",
				Paths: []string{}, Verify: []string{"sudo journalctl -u rootferret-agent -n 50"},
			}})
		}()
	}
	avSeen := a.av.Finished()
	handle := func(reply transport.Reply) (changed bool) {
		changed = a.apply(reply.Policy)
		every := policy.Interval(a.policy, cfg)
		due := every > 0 && (a.lastScan == nil || time.Since(*a.lastScan) >= every)
		if changed && scanning {
			again = true // the running scan still follows the old policy
		}
		if reply.ScanNow || due || (changed && every > 0) {
			startScan()
		}
		return changed
	}
	cycle := func() {
		if err := a.fetchPolicy(); err != nil {
			log.Printf("policy: %v", err)
			return // nobody to report to either
		}
		if reply, ok := a.send(); ok {
			handle(reply)
		}
	}
	// The short sign of life: twice a minute, and every 10 s during a scan.
	status := func() {
		if !a.known && !cfg.LocalPolicy {
			return // no contact yet
		}
		if !scanning && !avBusy {
			a.progress.End()
		}
		wait := 30 * time.Second
		if a.progress.Now() != nil {
			wait = 10 * time.Second
		}
		reply, err := a.client.Status(a.progress.Now())
		if errors.Is(err, transport.ErrNoStatus) {
			wait = 10 * time.Minute
		}
		nextStatus = time.Now().Add(wait - time.Second) // before handle, which can start a scan
		if err == nil && handle(reply) {
			cycle() // show the new list of modules
		}
	}
	cycle()
	status()
	tick := time.NewTicker(cfg.Interval)
	defer tick.Stop()
	clamTick := time.NewTicker(10 * time.Second)
	defer clamTick.Stop()
	for {
		select {
		case <-tick.C:
			cycle()
		case <-clamTick.C:
			if t := a.av.Finished(); t.After(avSeen) {
				avSeen = t
				log.Print("ClamAV scan finished")
				avBusy = a.av.Running()
				cycle()
			} else if avBusy && !a.av.Running() { // it never started, the report says so
				avBusy = false
				cycle()
			}
			if avBusy {
				a.progress.Set(policy.Antivirus, "run", "")
			} else if runtime.GOOS != "windows" {
				a.progress.Set(policy.Antivirus, "done", "")
			}
			if time.Now().After(nextStatus) {
				status()
			}
		case s := <-found:
			if s != nil { // failed: the dashboard keeps the previous list
				a.setApps(s)
				cycle()
			}
		case a.malware = <-done:
			scanning = false
			t := time.Now().UTC()
			a.lastScan = &t
			log.Print("scan finished")
			cycle()
			if again {
				again = false
				startScan()
			}
			status()
		case <-ctx.Done():
			log.Print("shutting down")
			return
		}
	}
}
