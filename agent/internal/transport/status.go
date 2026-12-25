package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"
)

// Progress of the slow scan, shown in the dashboard while it runs.
type Progress struct {
	mu      sync.Mutex
	started time.Time
	steps   []Step
}

type Step struct {
	Module string `json:"module"`
	State  string `json:"state"`            // wait, run or done
	Detail string `json:"detail,omitempty"` // such as "3 of 12"
}

type Scan struct {
	Started time.Time `json:"started"`
	Steps   []Step    `json:"steps"`
}

// Begin starts a new scan with these modules.
func (p *Progress) Begin(modules []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.started, p.steps = time.Now().UTC(), nil
	for _, m := range modules {
		p.steps = append(p.steps, Step{Module: m, State: "wait"})
	}
}

// Set does nothing for a module that isn't part of the scan.
func (p *Progress) Set(module, state, detail string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.steps {
		if p.steps[i].Module == module {
			p.steps[i].State, p.steps[i].Detail = state, detail
		}
	}
}

func (p *Progress) End() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.steps = nil
}

// Now is nil when nothing runs.
func (p *Progress) Now() *Scan {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.steps == nil {
		return nil
	}
	return &Scan{p.started, slices.Clone(p.steps)}
}

var ErrNoStatus = errors.New("the dashboard is older than 0.6.1")

// Status is a short sign of life between reports. The answer can bring a scan
// request or a new policy, so neither waits for the next report.
func (c *Client) Status(s *Scan) (Reply, error) {
	var reply Reply
	body, err := json.Marshal(map[string]any{"scan": s})
	if err != nil {
		return reply, err
	}
	req, err := http.NewRequest(http.MethodPost, c.url+"status", bytes.NewReader(body))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return reply, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch resp.StatusCode {
	case http.StatusOK:
		return reply, json.Unmarshal(b, &reply)
	case http.StatusNotFound:
		return reply, ErrNoStatus
	}
	return reply, fmt.Errorf("dashboard returned %d", resp.StatusCode)
}
