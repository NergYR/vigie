// Package notify pushes alerts to chat tools and webhooks. Events are batched
// (every 20 s) so that a burst of advisories produces one digest, not a flood.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
)

// Event is a notification candidate.
type Event struct {
	Kind string // new, escalated
	Vuln model.Vuln
}

// Dispatcher routes events to the configured notifiers.
type Dispatcher struct {
	mu        sync.Mutex
	notifiers []config.Notifier
	queues    map[string][]Event
	baseURL   string
	client    *http.Client
	log       *slog.Logger
	tmpls     map[string]*template.Template
	MaxBatch  int
	Interval  time.Duration
	OnSent    func(notifier string, err error)
}

// New builds a dispatcher.
func New(n []config.Notifier, baseURL string, log *slog.Logger) *Dispatcher {
	d := &Dispatcher{client: &http.Client{Timeout: 15 * time.Second}, log: log, MaxBatch: 10, Interval: 20 * time.Second}
	d.Update(n, baseURL)
	return d
}

// Update replaces the notifier list (hot reload).
func (d *Dispatcher) Update(n []config.Notifier, baseURL string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.notifiers = n
	d.baseURL = strings.TrimSuffix(baseURL, "/")
	d.queues = map[string][]Event{}
	d.tmpls = map[string]*template.Template{}
	for _, x := range n {
		if x.Template == "" {
			continue
		}
		t, err := template.New(x.Name).Funcs(funcs).Parse(x.Template)
		if err != nil {
			d.log.Error("notifier template", "notifier", x.Name, "err", err)
			continue
		}
		d.tmpls[x.Name] = t
	}
}

// Notifiers returns the configured notifiers.
func (d *Dispatcher) Notifiers() []config.Notifier {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]config.Notifier(nil), d.notifiers...)
}

// Enqueue adds an event for a notifier.
func (d *Dispatcher) Enqueue(notifier string, ev Event) {
	d.mu.Lock()
	d.queues[notifier] = append(d.queues[notifier], ev)
	d.mu.Unlock()
}

// Run flushes the queues periodically until ctx is done.
func (d *Dispatcher) Run(ctx context.Context) {
	t := time.NewTicker(d.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			d.Flush(context.Background())
			return
		case <-t.C:
			d.Flush(ctx)
		}
	}
}

// Flush sends every pending batch.
func (d *Dispatcher) Flush(ctx context.Context) {
	d.mu.Lock()
	queues := d.queues
	d.queues = map[string][]Event{}
	byName := map[string]config.Notifier{}
	for _, n := range d.notifiers {
		byName[n.Name] = n
	}
	d.mu.Unlock()
	for name, evs := range queues {
		n, ok := byName[name]
		if !ok || len(evs) == 0 {
			continue
		}
		err := d.send(ctx, n, evs)
		if err != nil {
			d.log.Warn("notification failed", "notifier", name, "err", err)
		}
		if d.OnSent != nil {
			d.OnSent(name, err)
		}
	}
}

// Test sends a sample notification.
func (d *Dispatcher) Test(ctx context.Context, name string) error {
	for _, n := range d.Notifiers() {
		if n.Name == name {
			v := model.Vuln{ID: "CVE-0000-0000", Title: "Vigie test notification", Severity: model.SevCritical, CVSS: 9.8, Score: 99,
				Summary: "If you can read this, the notifier works.", Matches: []model.Match{{Asset: "demo", Component: "demo", Reason: "test"}}}
			return d.send(ctx, n, []Event{{Kind: "test", Vuln: v}})
		}
	}
	return fmt.Errorf("notifier %q not found", name)
}

var funcs = template.FuncMap{
	"upper": strings.ToUpper,
	"join":  strings.Join,
	"trunc": func(n int, s string) string {
		if len([]rune(s)) <= n {
			return s
		}
		return string([]rune(s)[:n]) + "…"
	},
	"assets": func(v model.Vuln) string {
		var out []string
		for _, m := range v.Matches {
			out = append(out, m.Asset)
		}
		return strings.Join(out, ", ")
	},
}

func sevEmoji(s model.Severity) string {
	switch s {
	case model.SevCritical:
		return "🟥"
	case model.SevHigh:
		return "🟧"
	case model.SevMedium:
		return "🟨"
	case model.SevLow:
		return "🟦"
	}
	return "⬜"
}

func sevColor(s model.Severity) int {
	switch s {
	case model.SevCritical:
		return 0xE5484D
	case model.SevHigh:
		return 0xF76B15
	case model.SevMedium:
		return 0xFFC53D
	case model.SevLow:
		return 0x3E63DD
	}
	return 0x8B8D98
}

func (d *Dispatcher) link(v model.Vuln) string {
	if d.baseURL != "" {
		return d.baseURL + "/#/vuln/" + v.ID
	}
	for _, s := range v.Sources {
		if s.URL != "" {
			return s.URL
		}
	}
	return ""
}

// line renders one event as a single markdown line.
func (d *Dispatcher) line(ev Event) string {
	v := ev.Vuln
	var b strings.Builder
	b.WriteString(sevEmoji(v.Severity) + " ")
	if l := d.link(v); l != "" {
		fmt.Fprintf(&b, "[%s](%s)", v.ID, l)
	} else {
		b.WriteString(v.ID)
	}
	if v.Title != "" && v.Title != v.ID {
		b.WriteString(" — " + v.Title)
	}
	var tags []string
	if v.CVSS > 0 {
		tags = append(tags, fmt.Sprintf("CVSS %.1f", v.CVSS))
	}
	if v.EPSS > 0 {
		tags = append(tags, fmt.Sprintf("EPSS %.0f%%", v.EPSS*100))
	}
	if v.KEV {
		tags = append(tags, "KEV")
	} else if v.Exploited {
		tags = append(tags, "exploited")
	}
	tags = append(tags, fmt.Sprintf("score %.0f", v.Score))
	b.WriteString(" (" + strings.Join(tags, " · ") + ")")
	if len(v.Matches) > 0 {
		b.WriteString("\n   ↳ 🎯 impacts: " + funcs["assets"].(func(model.Vuln) string)(v))
	}
	if ev.Kind == "escalated" {
		b.WriteString(" ⬆ escalated")
	}
	return b.String()
}

func (d *Dispatcher) render(n config.Notifier, evs []Event) (title, text string) {
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].Vuln.Score > evs[j].Vuln.Score })
	extra := 0
	if len(evs) > d.MaxBatch {
		extra = len(evs) - d.MaxBatch
		evs = evs[:d.MaxBatch]
	}
	if len(evs) == 1 {
		title = fmt.Sprintf("%s %s %s", sevEmoji(evs[0].Vuln.Severity), strings.ToUpper(string(evs[0].Vuln.Severity)), evs[0].Vuln.ID)
	} else {
		title = fmt.Sprintf("Vigie: %d new vulnerability alerts", len(evs)+extra)
	}
	d.mu.Lock()
	t := d.tmpls[n.Name]
	d.mu.Unlock()
	var lines []string
	for _, ev := range evs {
		if t != nil {
			var buf bytes.Buffer
			if err := t.Execute(&buf, map[string]any{"Event": ev.Kind, "Vuln": ev.Vuln, "Link": d.link(ev.Vuln)}); err == nil {
				lines = append(lines, buf.String())
				continue
			}
		}
		lines = append(lines, d.line(ev))
	}
	if extra > 0 {
		lines = append(lines, fmt.Sprintf("…and %d more on the board.", extra))
	}
	return title, strings.Join(lines, "\n")
}

func (d *Dispatcher) send(ctx context.Context, n config.Notifier, evs []Event) error {
	title, text := d.render(n, evs)
	var body any
	headers := map[string]string{"Content-Type": "application/json"}
	for k, v := range n.Headers {
		headers[k] = v
	}
	target := n.URL
	top := evs[0].Vuln
	switch n.Type {
	case "slack", "mattermost":
		body = map[string]any{"text": "*" + title + "*\n" + slackLinks(text)}
	case "discord":
		body = map[string]any{"content": "", "embeds": []map[string]any{{
			"title": title, "description": Trunc(text, 4000), "color": sevColor(top.Severity), "url": d.link(top),
		}}}
	case "teams":
		body = map[string]any{"type": "message", "attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content": map[string]any{
				"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4",
				"body": []map[string]any{
					{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": title, "wrap": true},
					{"type": "TextBlock", "text": text, "wrap": true},
				},
			},
		}}}
	case "ntfy":
		headers["Content-Type"] = "text/markdown"
		headers["Title"] = asciiHeader(title)
		headers["Markdown"] = "yes"
		headers["Tags"] = "warning"
		if top.Severity == model.SevCritical || top.KEV {
			headers["Priority"] = "urgent"
		} else {
			headers["Priority"] = "high"
		}
		if l := d.link(top); l != "" {
			headers["Click"] = l
		}
		if n.Token != "" {
			headers["Authorization"] = "Bearer " + n.Token
		}
		return d.post(ctx, target, []byte(text), headers)
	case "gotify":
		target = strings.TrimSuffix(n.URL, "/") + "/message"
		headers["X-Gotify-Key"] = n.Token
		prio := 5
		if top.Severity == model.SevCritical {
			prio = 9
		}
		body = map[string]any{"title": title, "message": text, "priority": prio,
			"extras": map[string]any{"client::display": map[string]any{"contentType": "text/markdown"}}}
	default: // generic webhook: structured JSON for SOAR / automation
		vulns := make([]model.Vuln, 0, len(evs))
		kinds := make([]string, 0, len(evs))
		for _, e := range evs {
			vulns = append(vulns, e.Vuln)
			kinds = append(kinds, e.Kind)
		}
		if n.Token != "" {
			headers["Authorization"] = "Bearer " + n.Token
		}
		body = map[string]any{"source": "vigie", "title": title, "text": text, "events": kinds, "vulnerabilities": vulns}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return d.post(ctx, target, b, headers)
}

func (d *Dispatcher) post(ctx context.Context, url string, body []byte, headers map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", "Vigie")
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

// slackLinks converts [text](url) to Slack's <url|text>.
func slackLinks(s string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, "](")
		if i < 0 {
			break
		}
		open := strings.LastIndex(s[:i], "[")
		end := strings.Index(s[i:], ")")
		if open < 0 || end < 0 {
			break
		}
		b.WriteString(s[:open])
		fmt.Fprintf(&b, "<%s|%s>", s[i+2:i+end], s[open+1:i])
		s = s[i+end+1:]
	}
	b.WriteString(s)
	return b.String()
}

func asciiHeader(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r < 127 {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// Trunc shortens s to n runes.
func Trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
