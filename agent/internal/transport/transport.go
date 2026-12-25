// Package transport sends reports to the dashboard.
package transport

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"rootferret-agent/internal/checks"
	"rootferret-agent/internal/collect"
	"rootferret-agent/internal/deps"
	"rootferret-agent/internal/policy"
)

type Report struct {
	AgentVersion string            `json:"agent_version"`
	Timestamp    time.Time         `json:"timestamp"`
	Host         collect.HostFacts `json:"host"`
	Packages     []collect.Package `json:"packages"`
	Findings     []checks.Finding  `json:"findings"`
	Metrics      collect.Metrics   `json:"metrics"`
	ConfigHashes map[string]string `json:"config_hashes"`
	LastScan     *time.Time        `json:"last_scan"`
	// Applications and containers. Sent only when there is a new result: the
	// dashboard keeps the previous one while these are null.
	Apps   []deps.Source `json:"apps"`
	AppsAt *time.Time    `json:"apps_at"`
	// What runs here and why the rest doesn't.
	Modules     []policy.Status `json:"modules"`
	PolicyLocal bool            `json:"policy_local"`
}

// Reply is everything the dashboard can ask of an agent: a scan, and which
// modules to run. There is no way to make it run a command or read a path.
type Reply struct {
	ScanNow bool           `json:"scan_now"`
	Policy  *policy.Policy `json:"policy"` // nil: a dashboard older than 0.6
}

type Client struct {
	url, token string
	http       *http.Client
}

func New(serverURL, token string, insecureTLS bool) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if insecureTLS {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // opt-in, for self-signed labs
	}
	return &Client{serverURL + "/api/agent/", token, &http.Client{
		Timeout: 60 * time.Second, Transport: tr,
		// a redirect would send the report to an address nobody configured
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Policy is asked for once at the start, so that a module the policy switches
// off doesn't run even the first time. A dashboard older than 0.6 has none.
func (c *Client) Policy() (*policy.Policy, error) {
	req, err := http.NewRequest(http.MethodGet, c.url+"policy", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusNotFound {
		return &policy.Policy{ScanHours: 24}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("dashboard returned %d: %s", resp.StatusCode, b)
	}
	var r Reply
	if err = json.Unmarshal(b, &r); err == nil && r.Policy == nil {
		err = fmt.Errorf("no policy in the answer")
	}
	return r.Policy, err
}

func (c *Client) Send(r Report) (Reply, error) {
	var reply Reply
	body, err := json.Marshal(r)
	if err != nil {
		return reply, err
	}
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt*2) * time.Second)
		}
		req, e := http.NewRequest(http.MethodPost, c.url+"report", bytes.NewReader(body))
		if e != nil {
			return reply, e
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+c.token)
		resp, e := c.http.Do(req)
		if e != nil {
			err = e
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			_ = json.Unmarshal(b, &reply)
			return reply, nil
		}
		err = fmt.Errorf("dashboard returned %d: %s", resp.StatusCode, b)
		if resp.StatusCode/100 == 3 {
			return reply, fmt.Errorf("dashboard redirects to %s: put that address into server_url", resp.Header.Get("Location"))
		}
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return reply, fmt.Errorf("%w (the token is wrong or the server was removed; use Add server and reinstall)", err)
		}
	}
	return reply, err
}
