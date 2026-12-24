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
}

// Reply is everything the dashboard can ask of an agent: one boolean. There
// is deliberately no way to make an agent run arbitrary commands.
type Reply struct {
	ScanNow bool `json:"scan_now"`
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
	return &Client{serverURL + "/api/agent/report", token, &http.Client{Timeout: 60 * time.Second, Transport: tr}}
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
		req, e := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(body))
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
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			_ = json.Unmarshal(b, &reply)
			return reply, nil
		}
		err = fmt.Errorf("dashboard returned %d: %s", resp.StatusCode, b)
		if resp.StatusCode == 401 || resp.StatusCode == 403 {
			return reply, fmt.Errorf("%w (the token is wrong or the server was removed; use Add server and reinstall)", err)
		}
	}
	return reply, err
}
