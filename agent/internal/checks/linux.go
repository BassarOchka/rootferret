package checks

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"rootferret-agent/internal/run"
)

// Marker paths and module names of publicly documented rootkits: the same
// class of defensive signatures that chkrootkit and rkhunter ship.
var iocPathList = []string{
	"/dev/.lib", "/dev/ptyr", "/dev/ptyp", "/dev/ptyq", "/dev/hdx1", "/dev/hdx2", // t0rn, Ark, OBSD
	"/usr/src/.puta", "/usr/info/.t0rn", // t0rn
	"/etc/ld.so.hash", "/lib/libext-2.so.7", "/lib/libsh.so", "/usr/lib/libsh", "/usr/include/file.h", // SHV4/SHV5
	"/lib64/tls/libkeyutils.so.1", "/lib64/tls/libkeyutils.so.1.5", "/lib64/libns2.so", // Ebury
	"/reptile", "/lib/udev/reptile", // Reptile
	"/usr/share/.aPa", "/usr/lib/.fx", "/usr/include/.i", // aPa, FreeBSD/Linux kits
	"/tmp/.bugtraq.c", "/tmp/.unlock", "/tmp/.cinik", // Slapper worm family
}

var iocModuleList = []string{"diamorphine", "reptile", "reptile_module", "suterusu", "adore", "adore_ng", "knark", "kbeast", "ipsecs_kbeast_v1", "nurupo_rootkit", "phalanx"}

func rk(check string, sev Severity, detail string, paths []string, verify ...string) Finding {
	return newFinding("rootkit", check, sev, detail, paths, verify...)
}

// hiddenProcesses looks for PIDs that answer signal 0 but are missing from a
// /proc listing: what a rootkit hiding entries from readdir() looks like. Each
// suspect is re-checked, so ordinary process churn doesn't trigger it.
func hiddenProcesses() Finding {
	verify := []string{"sudo ps -eLf | less", "sudo unhide proc sys   # package: unhide"}
	max := 32768
	if b, err := os.ReadFile("/proc/sys/kernel/pid_max"); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n < max {
			max = n
		}
	}
	// highest live PID may exceed 32768; cover it without walking 4 million
	listed := func() map[int]bool {
		m := map[int]bool{}
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			if n, err := strconv.Atoi(e.Name()); err == nil {
				m[n] = true
				if n > max {
					max = n
				}
			}
		}
		return m
	}
	seen := listed()
	if len(seen) == 0 {
		return rk("hidden_processes", Warn, "could not list /proc", nil, verify...)
	}
	if max > 200000 {
		max = 200000
	}
	var hidden []string
	for pid := 1; pid <= max; pid++ {
		if seen[pid] || !pidExists(pid) {
			continue
		}
		// kill() also answers for thread IDs, which /proc never lists.
		tgid := statusField(pid, "Tgid:")
		if tgid != "" && tgid != strconv.Itoa(pid) {
			continue
		}
		time.Sleep(20 * time.Millisecond)
		if pidExists(pid) && !listed()[pid] {
			hidden = append(hidden, fmt.Sprintf("/proc/%d", pid))
			if len(hidden) >= maxPaths {
				break
			}
		}
	}
	if len(hidden) == 0 {
		return rk("hidden_processes", Info, "no processes hidden from /proc", nil, verify...)
	}
	return rk("hidden_processes", Crit, fmt.Sprintf("%d process(es) respond to signals but are hidden from the /proc listing", len(hidden)),
		hidden, append(each(hidden, "sudo ls -l %s/exe"), verify...)...)
}

func statusField(pid int, key string) string {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, key) {
			return strings.TrimSpace(line[len(key):])
		}
	}
	return ""
}

func ldPreload() Finding {
	const p = "/etc/ld.so.preload"
	b, err := os.ReadFile(p)
	if err != nil || strings.TrimSpace(string(b)) == "" {
		return rk("ld_preload", Info, "ld.so.preload is absent or empty", nil, "cat "+p)
	}
	libs := strings.Fields(string(b))
	return rk("ld_preload", Crit, "ld.so.preload forces every process to load a library, a common persistence method", append([]string{p}, libs...),
		append([]string{"cat " + p}, each(libs, "ls -l %[1]s; sha256sum %[1]s")...)...)
}

// kernelTaint: an unsigned/out-of-tree module leaves a flag that survives the
// module hiding itself from lsmod.
func kernelTaint() Finding {
	b, err := os.ReadFile("/proc/sys/kernel/tainted")
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	verify := []string{"cat /proc/sys/kernel/tainted", "sudo dmesg | grep -i taint", "for m in $(lsmod | awk 'NR>1{print $1}'); do modinfo -F signer $m | grep -q . || echo \"unsigned: $m\"; done"}
	if err != nil || n&(1<<12|1<<13) == 0 {
		return rk("kernel_taint", Info, "no out-of-tree or unsigned kernel modules were loaded", nil, verify...)
	}
	var mods []string
	dirs, _ := filepath.Glob("/sys/module/*/taint")
	for _, d := range dirs {
		if t, err := os.ReadFile(d); err == nil && strings.ContainsAny(string(t), "OE") {
			mods = append(mods, filepath.Dir(d))
		}
	}
	if len(mods) == 0 {
		return rk("kernel_taint", Warn, "kernel is tainted by an out-of-tree or unsigned module, but no loaded module admits to it: it was unloaded or is hiding", nil, verify...)
	}
	return rk("kernel_taint", Info, "out-of-tree or unsigned modules are loaded (normal for NVIDIA, ZFS, VirtualBox, DKMS)", mods, verify...)
}

func iocModules() Finding {
	b, err := os.ReadFile("/proc/modules")
	if os.IsNotExist(err) {
		return rk("known_rootkit_modules", Info, "this kernel has no loadable module support", nil)
	}
	if err != nil {
		return rk("known_rootkit_modules", Warn, "could not read /proc/modules", nil, "lsmod")
	}
	loaded := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			loaded[f[0]] = true
		}
	}
	var hit []string
	for _, m := range iocModuleList {
		if _, err := os.Stat("/sys/module/" + m); loaded[m] || err == nil {
			hit = append(hit, "/sys/module/"+m)
		}
	}
	if len(hit) == 0 {
		return rk("known_rootkit_modules", Info, "no kernel modules with known rootkit names", nil, "lsmod")
	}
	return rk("known_rootkit_modules", Crit, "kernel module name matches a known rootkit", hit, "lsmod", "modinfo "+q(filepath.Base(hit[0])))
}

func iocPaths() Finding {
	var hit []string
	for _, p := range iocPathList {
		if _, err := os.Lstat(p); err == nil {
			hit = append(hit, p)
		}
	}
	if len(hit) == 0 {
		return rk("known_rootkit_files", Info, fmt.Sprintf("none of %d known rootkit marker paths exist", len(iocPathList)), nil, "sudo rkhunter --check --sk   # package: rkhunter")
	}
	return rk("known_rootkit_files", Crit, "path(s) used by known rootkits exist", hit,
		append(each(hit, "sudo ls -la %s"), each(hit, "sudo file %s")...)...)
}

func promiscInterfaces() Finding {
	var hit []string
	files, _ := filepath.Glob("/sys/class/net/*/flags")
	for _, p := range files {
		b, _ := os.ReadFile(p)
		v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 0, 64)
		if err == nil && v&0x100 != 0 {
			hit = append(hit, filepath.Dir(p))
		}
	}
	if len(hit) == 0 {
		return rk("promiscuous_nic", Info, "no interfaces in promiscuous mode", nil, "ip -d link")
	}
	return rk("promiscuous_nic", Warn, "interface(s) in promiscuous mode: normal for bridges, VMs and packet capture, otherwise a sign of sniffing", hit,
		"ip -d link | grep -B1 promiscuity", "sudo ss -0 -p   # who holds raw sockets")
}

func unpackagedSUID(mgr string) Finding {
	seen := map[string]bool{}
	var bad []string
	for _, d := range []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/lib/openssh", "/usr/libexec", "/opt", "/tmp", "/var/tmp", "/dev/shm"} {
		entries, _ := os.ReadDir(d)
		for _, e := range entries {
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid) == 0 {
				continue
			}
			p := filepath.Join(d, e.Name())
			// merged-usr: /bin and /usr/bin are the same directory
			if c, err := filepath.EvalSymlinks(p); err == nil {
				p = c
			}
			if !seen[p] {
				seen[p] = true
				if !owned(p, mgr) {
					bad = append(bad, p)
				}
			}
		}
	}
	if len(bad) == 0 {
		return rk("unpackaged_suid", Info, fmt.Sprintf("all %d setuid/setgid binaries belong to a package", len(seen)), nil,
			"sudo find / -xdev -type f -perm /6000 -ls")
	}
	return rk("unpackaged_suid", Warn, "setuid/setgid binaries that no package owns: a manual install or a privilege backdoor", bad,
		append(each(bad, "ls -l %[1]s; sha256sum %[1]s"), ownerCmd(bad[0], mgr))...)
}

func ownerCmd(p, mgr string) string {
	switch mgr {
	case "apt":
		return "dpkg -S " + q(p)
	case "pacman":
		return "pacman -Qo " + q(p)
	case "rpm":
		return "rpm -qf " + q(p)
	case "apk":
		return "apk info --who-owns " + q(p)
	}
	return "file " + q(p)
}

func owned(p, mgr string) bool {
	const t = 15 * time.Second
	var args []string
	switch mgr {
	case "apt":
		args = []string{"dpkg", "-S"}
	case "pacman":
		args = []string{"pacman", "-Qo"}
	case "rpm":
		args = []string{"rpm", "-qf"}
	case "apk":
		args = []string{"apk", "info", "--who-owns"}
	default:
		return true // unknown distro: don't flag everything
	}
	cands := []string{p}
	if strings.HasPrefix(p, "/usr/") { // recorded under the pre-merge path
		cands = append(cands, strings.TrimPrefix(p, "/usr"))
	}
	for _, c := range cands {
		if _, code, _ := run.Cmd(t, args[0], append(args[1:], c)...); code == 0 {
			return true
		}
	}
	return false
}

func worldWritablePath() Finding {
	var bad []string
	for _, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		if st, err := os.Stat(d); err == nil && st.IsDir() && st.Mode().Perm()&0o002 != 0 {
			bad = append(bad, d)
		}
	}
	if len(bad) == 0 {
		return newFinding("exposure", "world_writable_path", Info, "system binary directories are not world-writable", nil)
	}
	return newFinding("exposure", "world_writable_path", Crit, "any user can replace binaries in these directories", bad, each(bad, "ls -ld %s")...)
}

// tempProcesses: miners and droppers typically run from temp directories or
// straight from memory.
func tempProcesses() Finding {
	var hit, verify []string
	links, _ := filepath.Glob("/proc/[0-9]*/exe")
	for _, l := range links {
		t, err := os.Readlink(l)
		if err != nil || !suspiciousExe(t) {
			continue
		}
		pid := strings.Split(l, "/")[2]
		if pid == strconv.Itoa(os.Getpid()) {
			continue // the agent itself, when run from an unpacked archive
		}
		hit = append(hit, t+" (pid "+pid+")")
		if len(verify) < 6 {
			verify = append(verify, "sudo ls -l /proc/"+pid+"/exe /proc/"+pid+"/cwd; sudo tr '\\0' ' ' </proc/"+pid+"/cmdline", "sudo sha256sum /proc/"+pid+"/exe")
		}
	}
	if len(hit) == 0 {
		return newFinding("malware", "process_from_temp", Info, "no processes running from temp directories or memory", nil, "sudo ls -l /proc/*/exe 2>/dev/null | grep -E '/tmp|/dev/shm|memfd'")
	}
	return newFinding("malware", "process_from_temp", Crit, "process(es) running from a temp directory or directly from memory, typical for miners and droppers", hit, verify...)
}

func suspiciousExe(t string) bool {
	for _, p := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	// runc re-executes itself from a memfd; that one is legitimate
	return strings.HasPrefix(t, "/memfd:") && !strings.HasPrefix(t, "/memfd:runc")
}

func acct(check string, sev Severity, detail string, paths []string, verify ...string) Finding {
	return newFinding("accounts", check, sev, detail, paths, verify...)
}

func duplicateUIDZero(passwd string) Finding {
	verify := "awk -F: '$3==0' /etc/passwd"
	b, err := os.ReadFile(passwd)
	if err != nil {
		return acct("uid0_accounts", Info, "could not read "+passwd, nil, verify)
	}
	var extra []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Split(line, ":"); len(f) > 2 && f[2] == "0" && f[0] != "root" {
			extra = append(extra, "user:"+f[0])
		}
	}
	if len(extra) == 0 {
		return acct("uid0_accounts", Info, "only root has UID 0", nil, verify)
	}
	return acct("uid0_accounts", Crit, "extra account(s) with UID 0, i.e. full root rights", extra, verify, "sudo lastlog -u "+q(strings.TrimPrefix(extra[0], "user:")))
}

func emptyPasswords(shadow string) Finding {
	verify := `sudo awk -F: '$2=="" {print $1}' /etc/shadow`
	b, err := os.ReadFile(shadow)
	if err != nil {
		return acct("empty_passwords", Warn, "could not read "+shadow+": the agent must run as root", nil, verify)
	}
	var bad []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Split(line, ":"); len(f) > 1 && f[1] == "" {
			bad = append(bad, "user:"+f[0])
		}
	}
	if len(bad) == 0 {
		return acct("empty_passwords", Info, "no accounts with an empty password", nil, verify)
	}
	return acct("empty_passwords", Crit, "account(s) that need no password", bad, verify)
}

func sshdConfig() Finding {
	files := []string{"/etc/ssh/sshd_config"}
	more, _ := filepath.Glob("/etc/ssh/sshd_config.d/*.conf")
	files = append(more, files...) // drop-ins are included first, and the first value wins
	val, where := map[string]string{}, map[string]string{}
	found := false
	for _, p := range files {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		found = true
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 || strings.HasPrefix(f[0], "#") {
				continue
			}
			k := strings.ToLower(f[0])
			if k == "match" {
				break // conditional section, not the global setting
			}
			if _, dup := val[k]; !dup {
				val[k], where[k] = strings.ToLower(f[1]), p
			}
		}
	}
	verify := "sudo sshd -T | grep -Ei 'permitrootlogin|passwordauthentication|permitemptypasswords'"
	if !found {
		return acct("sshd_config", Info, "no OpenSSH server config found", nil)
	}
	var msg, paths []string
	for _, r := range [][3]string{
		{"permitrootlogin", "yes", "root can log in with a password"},
		{"passwordauthentication", "yes", "password logins are explicitly enabled"},
		{"permitemptypasswords", "yes", "empty passwords are accepted"},
	} {
		if val[r[0]] == r[1] {
			msg, paths = append(msg, r[2]), append(paths, where[r[0]])
		}
	}
	if len(msg) == 0 {
		return acct("sshd_config", Info, "no risky options set in sshd config", nil, verify)
	}
	return acct("sshd_config", Warn, "SSH: "+strings.Join(msg, "; "), uniq(paths), verify)
}

func uniq(in []string) (out []string) {
	seen := map[string]bool{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return
}

var secretName = regexp.MustCompile(`^(\.env(\..+)?|id_(rsa|dsa|ecdsa|ed25519)|.+\.key|\.netrc|\.pgpass|\.my\.cnf|wp-config\.php|credentials(\.json)?|secrets?\.ya?ml|\.npmrc|\.git-credentials|kubeconfig)$`)

// exposedSecrets matches on file NAME and permissions only; files are never opened.
func exposedSecrets() Finding {
	var hit []string
	for _, root := range []string{"/etc", "/opt", "/srv", "/var/www", "/root", "/home"} {
		if st, err := os.Stat(root); err != nil || st.Mode().Perm()&0o001 == 0 {
			continue // other users can't enter it at all
		}
		walk(root, 5, 100000, func(p string, d fs.DirEntry) {
			if !secretName.MatchString(d.Name()) || strings.Contains(d.Name(), "example") || strings.Contains(d.Name(), "sample") {
				return
			}
			if info, err := d.Info(); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o004 != 0 && reachable(root, p) {
				hit = append(hit, p)
			}
		})
	}
	if len(hit) == 0 {
		return newFinding("exposure", "exposed_secrets", Info, "no world-readable files with credential-like names", nil)
	}
	sort.Strings(hit)
	return newFinding("exposure", "exposed_secrets", Warn, "files whose names suggest credentials are readable by every local user (contents were not opened)", hit,
		append(each(hit, "ls -l %s"), "sudo chmod o-r "+q(hit[0])+"   # fix, if nothing else needs it")...)
}

// reachable: every directory between root and p is traversable by others.
func reachable(root, p string) bool {
	for d := filepath.Dir(p); len(d) >= len(root); d = filepath.Dir(d) {
		if st, err := os.Stat(d); err != nil || st.Mode().Perm()&0o001 == 0 {
			return false
		}
		if d == "/" {
			break
		}
	}
	return true
}

// walk visits regular entries, bounded by depth and total entry count.
func walk(root string, maxDepth, maxEntries int, fn func(string, fs.DirEntry)) {
	base, n := strings.Count(root, string(os.PathSeparator)), 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if n++; n > maxEntries {
			return filepath.SkipAll
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", ".cache":
				return filepath.SkipDir
			}
			if strings.Count(p, string(os.PathSeparator))-base >= maxDepth {
				return filepath.SkipDir
			}
			return nil
		}
		fn(p, d)
		return nil
	})
}
