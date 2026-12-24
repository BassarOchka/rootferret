package checks

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// SQLi searches web access logs for SQL injection ATTEMPTS. It never sends
// requests itself: this is detection, not a vulnerability scanner.
type SQLi struct {
	Globs []string
	cache map[string]logStats // only re-read a log that changed
}

type logStats struct {
	size, mtime int64
	hits, ok    int
	ips         map[string]int
	sample      string
}

const tailBytes = 4 << 20

var sqliRx = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`union(\s|/\*.*?\*/|\()+(all\s+)?select\b`,
	`['")]\s*(or|and)\s+['"(]*\w+['"]?\s*(=|like\b)\s*['"(]*\w+`,
	`\b(sleep|benchmark|pg_sleep|extractvalue|updatexml|load_file)\s*\(`,
	`waitfor\s+delay\b`, `information_schema\b`, `\bxp_cmdshell\b`, `into\s+(out|dump)file\b`,
	`['"]?\s*;\s*(drop|alter|truncate)\s+table\b`, `\bsqlmap/`,
}, "|"))

var okStatus = regexp.MustCompile(`" 2\d\d `)

func (s *SQLi) Run() Finding {
	if s.cache == nil {
		s.cache = map[string]logStats{}
	}
	var files []string
	for _, g := range s.Globs {
		m, _ := filepath.Glob(g)
		files = append(files, m...)
	}
	files = uniq(files)
	if len(files) == 0 {
		return newFinding("sqli", "sql_injection_attempts", Info, "no web access logs found (set web_logs in agent.conf, for example for containers)", nil)
	}
	total, ok := 0, 0
	ips := map[string]int{}
	var paths []string
	sample := ""
	for _, p := range files {
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		c, cached := s.cache[p]
		if !cached || c.size != st.Size() || c.mtime != st.ModTime().UnixNano() {
			c = scanLog(p, st.Size())
			c.size, c.mtime = st.Size(), st.ModTime().UnixNano()
			s.cache[p] = c
		}
		if c.hits == 0 {
			continue
		}
		total, ok, paths, sample = total+c.hits, ok+c.ok, append(paths, p), c.sample
		for ip, n := range c.ips {
			ips[ip] += n
		}
	}
	if total == 0 {
		return newFinding("sqli", "sql_injection_attempts", Info, fmt.Sprintf("no SQL injection attempts in recent entries of %d log(s)", len(files)), nil)
	}
	top := make([]string, 0, len(ips))
	for ip := range ips {
		top = append(top, ip)
	}
	sort.Slice(top, func(i, j int) bool {
		if ips[top[i]] != ips[top[j]] {
			return ips[top[i]] > ips[top[j]]
		}
		return top[i] < top[j]
	})
	if len(top) > 5 {
		top = top[:5]
	}
	return newFinding("sqli", "sql_injection_attempts", Warn,
		fmt.Sprintf("%d SQL injection attempt(s) in recent logs, %d answered with 2xx (check those first; a 2xx alone does not prove the attack worked). Top sources: %s. Example: %s",
			total, ok, strings.Join(top, ", "), sample),
		paths, append(each(paths, `sudo grep -iE 'union.{1,20}select|sleep\(|information_schema|sqlmap' %s | tail -n 20`),
			"# test your own app: sqlmap -u 'https://YOUR-APP/page?id=1' --batch")...)
}

func scanLog(p string, size int64) logStats {
	r := logStats{ips: map[string]int{}}
	f, err := os.Open(p)
	if err != nil {
		return r
	}
	defer f.Close()
	if size > tailBytes {
		_, _ = f.Seek(size-tailBytes, io.SeekStart)
	}
	b, _ := io.ReadAll(io.LimitReader(f, tailBytes))
	for _, line := range strings.Split(string(b), "\n") {
		if !IsSQLi(line) {
			continue
		}
		r.hits++
		if okStatus.MatchString(line) {
			r.ok++
		}
		if ip, _, found := strings.Cut(line, " "); found && len(r.ips) < 10000 {
			r.ips[ip]++
		}
		if len(line) > 200 {
			line = line[:200] + "..."
		}
		r.sample = strings.ToValidUTF8(line, "?")
	}
	return r
}

// IsSQLi checks a log line as is and after URL-decoding (once and twice).
func IsSQLi(line string) bool {
	for i := 0; i < 3; i++ {
		if sqliRx.MatchString(line) {
			return true
		}
		// decode leniently: one bad %-escape must not hide the rest
		dec := pct.ReplaceAllStringFunc(strings.ReplaceAll(line, "+", " "), func(m string) string {
			d, err := url.PathUnescape(m)
			if err != nil {
				return m
			}
			return d
		})
		if dec == line {
			return false
		}
		line = dec
	}
	return false
}

var pct = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
