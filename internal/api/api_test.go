package api

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/engine"
	"github.com/NergYR/vigie/internal/model"
	"github.com/NergYR/vigie/internal/store"
)

func newServer(t *testing.T, yaml string) (*httptest.Server, *engine.Engine) {
	t.Helper()
	cfg, err := config.Parse([]byte("includeDefaultSources: false\n" + yaml))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := engine.New("", cfg, st, log)
	static := fstest.MapFS{"index.html": {Data: []byte("<html>vigie</html>")}}
	srv := httptest.NewServer((&Server{E: e, Static: static, Version: "test", Log: log}).Handler())
	t.Cleanup(srv.Close)
	return srv, e
}

func get(t *testing.T, url, token string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestAPI(t *testing.T) {
	srv, e := newServer(t, "server: {auth: {readToken: r3ad, adminToken: adm1n}}\nassets:\n  - {name: Fort, components: [{product: nginx}]}\n")
	ctx := context.Background()
	now := time.Now().UTC()
	_, _, err := e.Ingest(ctx, "test", []*model.Vuln{
		{ID: "CVE-2026-1", Title: "nginx overflow", CVSS: 9.8, Products: []model.Product{{Vendor: "f5", Product: "nginx"}}, Sources: []model.SourceRef{{Source: "test"}}},
		{ID: "CVE-2026-2", Title: "=cmd|' /C calc'!A0", CVSS: 5.0, Sources: []model.SourceRef{{Source: "test"}}, Published: now},
	}, false)
	if err != nil {
		t.Fatal(err)
	}

	if r, _ := get(t, srv.URL+"/api/v1/vulns", ""); r.StatusCode != 401 {
		t.Fatalf("read token not enforced: %d", r.StatusCode)
	}
	if r, _ := get(t, srv.URL+"/healthz", ""); r.StatusCode != 200 {
		t.Fatal("healthz must stay public")
	}
	r, body := get(t, srv.URL+"/api/v1/vulns?matched=1&since=24h", "r3ad")
	var list struct {
		Total int          `json:"total"`
		Items []model.Vuln `json:"items"`
	}
	_ = json.Unmarshal([]byte(body), &list)
	if r.StatusCode != 200 || list.Total != 1 || list.Items[0].ID != "CVE-2026-1" {
		t.Fatalf("list: %d %s", r.StatusCode, body)
	}
	if r, _ := get(t, srv.URL+"/api/v1/vulns/cve-2026-1", "r3ad"); r.StatusCode != 200 {
		t.Fatal("lookup must be case-insensitive")
	}
	_, body = get(t, srv.URL+"/api/v1/export.csv", "r3ad")
	if !strings.Contains(body, "'=cmd") {
		t.Fatalf("CSV formula injection not neutralized: %s", body)
	}
	_, body = get(t, srv.URL+"/feed.atom?minSeverity=critical", "r3ad")
	if !strings.Contains(body, "CVE-2026-1") || strings.Contains(body, "CVE-2026-2") {
		t.Fatalf("atom: %s", body)
	}

	// Admin endpoints.
	req, _ := http.NewRequest("POST", srv.URL+"/api/v1/vulns/CVE-2026-1/ack", strings.NewReader(`{"note":"patched"}`))
	req.Header.Set("Authorization", "Bearer r3ad")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 403 {
		t.Fatalf("read token must not ack: %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("POST", srv.URL+"/api/v1/vulns/CVE-2026-1/ack", strings.NewReader(`{"note":"patched"}`))
	req.Header.Set("Authorization", "Bearer adm1n")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 200 {
		t.Fatalf("ack: %d", resp.StatusCode)
	}
	_, body = get(t, srv.URL+"/api/v1/vulns?hideAcked=1", "r3ad")
	if strings.Contains(body, "CVE-2026-1") {
		t.Fatal("acked item should be hidden")
	}

	// SBOM upload re-correlates.
	req, _ = http.NewRequest("POST", srv.URL+"/api/v1/assets/Shop/sbom", strings.NewReader(`{"bomFormat":"CycloneDX","components":[{"name":"lodash","purl":"pkg:npm/lodash@4.17.20"}]}`))
	req.Header.Set("Authorization", "Bearer adm1n")
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("sbom: %d", resp.StatusCode)
	}
	_, body = get(t, srv.URL+"/api/v1/assets", "r3ad")
	if !strings.Contains(body, `"name":"Shop"`) {
		t.Fatalf("uploaded SBOM asset missing: %s", body)
	}

	// Token in query string sets a cookie for wall screens.
	resp, _ = http.Get(srv.URL + "/wall?token=r3ad")
	if resp.StatusCode != 200 || len(resp.Cookies()) == 0 {
		t.Fatalf("wall token cookie: %d %v", resp.StatusCode, resp.Cookies())
	}

	// Metrics.
	_, body = get(t, srv.URL+"/metrics", "")
	if !strings.Contains(body, "vigie_vulnerabilities") {
		t.Fatalf("metrics: %s", body)
	}
}

func TestStream(t *testing.T) {
	srv, e := newServer(t, "")
	resp, err := http.Get(srv.URL + "/api/v1/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rd := bufio.NewReader(resp.Body)
	line, _ := rd.ReadString('\n') // retry
	if !strings.HasPrefix(line, "retry") {
		t.Fatalf("unexpected first line %q", line)
	}
	for e.Hub.Count() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	go e.Ingest(context.Background(), "test", []*model.Vuln{{ID: "CVE-2026-9", CVSS: 9.9, Sources: []model.SourceRef{{Source: "t"}}}}, false)
	deadline := time.After(3 * time.Second)
	got := make(chan string, 1)
	go func() {
		for {
			l, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(l, "event: new") {
				got <- l
				return
			}
		}
	}()
	select {
	case <-got:
	case <-deadline:
		t.Fatal("no live event received")
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "2w": 14 * 24 * time.Hour} {
		if d, err := ParseDuration(in); err != nil || d != want {
			t.Errorf("%s: %v %v", in, d, err)
		}
	}
}
