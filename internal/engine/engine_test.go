package engine

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
	"github.com/NergYR/vigie/internal/store"
)

// TestEndToEnd simulates a vendor blog reporting a CVE before NVD, then NVD
// and CISA KEV catching up, and checks merge, perimeter correlation,
// lead time, escalation and notifications.
func TestEndToEnd(t *testing.T) {
	now := time.Now().UTC()
	blog := `<rss><channel><item><title>Docker Engine security update (CVE-2026-0042)</title><link>https://blog.example/docker-42</link>
	<pubDate>` + now.Format(time.RFC1123Z) + `</pubDate><description>Upgrade now.</description></item></channel></rss>`
	nvd := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-0042","published":"` + now.Format("2006-01-02T15:04:05.000") + `",
	  "lastModified":"` + now.Format("2006-01-02T15:04:05.000") + `","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Auth bypass in Docker Engine."}],
	  "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":8.1,"vectorString":"CVSS:3.1/x"}}]},
	  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:docker:docker:*:*:*:*:*:*:*:*","versionEndExcluding":"28.0.2"}]}]}]}}]}`
	kev := `{"vulnerabilities":[{"cveID":"CVE-2026-0042","vendorProject":"Docker","product":"Engine","vulnerabilityName":"Docker Engine Authorization Bypass",
	  "dateAdded":"` + now.Format("2006-01-02") + `","shortDescription":"Exploited.","knownRansomwareCampaignUse":"Unknown"}]}`

	var mu sync.Mutex
	var hooks []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/blog":
			w.Write([]byte(blog))
		case "/nvd":
			w.Write([]byte(nvd))
		case "/kev":
			w.Write([]byte(kev))
		case "/hook":
			b, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			mu.Lock()
			hooks = append(hooks, m)
			mu.Unlock()
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg, err := config.Parse([]byte(`
includeDefaultSources: false
enrichment: {epss: false}
sources:
  - {name: docker-blog, type: rss, url: ` + srv.URL + `/blog, vendor: docker, product: docker}
  - {name: nvd, type: nvd, url: ` + srv.URL + `/nvd}
  - {name: cisa-kev, type: kev, url: ` + srv.URL + `/kev}
assets:
  - name: EndoriumFort
    criticality: critical
    components:
      - {vendor: docker, product: docker, version: "27.5.0"}
notifiers:
  - name: soc
    type: webhook
    url: ` + srv.URL + `/hook
    filter: {matchedOnly: true, exploitedOnly: true}
`))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := New("", cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()

	// A first, empty-handed run of each source would be a backfill: mark
	// them as already initialised so that the scenario is "live".
	for _, n := range []string{"docker-blog", "nvd", "cisa-kev"} {
		_ = st.PutSourceState(ctx, store.SourceState{Name: n, LastSuccess: now.Add(-time.Hour)})
	}

	// 1. The vendor blog is first.
	if err := e.RunSource(ctx, "docker-blog"); err != nil {
		t.Fatal(err)
	}
	v, err := st.Get(ctx, "CVE-2026-0042")
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Matches) != 1 || v.Matches[0].Asset != "EndoriumFort" {
		t.Fatalf("blog item should already hit the perimeter: %+v", v.Matches)
	}

	// 2. NVD catches up with CVSS and CPE data.
	time.Sleep(10 * time.Millisecond)
	if err := e.RunSource(ctx, "nvd"); err != nil {
		t.Fatal(err)
	}
	v, _ = st.Get(ctx, "CVE-2026-0042")
	if v.CVSS != 8.1 || len(v.Sources) != 2 || v.Sources[0].Source != "docker-blog" {
		t.Fatalf("merge failed: cvss=%v sources=%+v", v.CVSS, v.Sources)
	}
	if !strings.Contains(v.Matches[0].Reason, "affected") {
		t.Fatalf("version 27.5.0 < 28.0.2 should be verified as affected: %+v", v.Matches)
	}
	if v.Title != "Docker Engine security update (CVE-2026-0042)" {
		t.Fatalf("a descriptive title must win over the bare id: %q", v.Title)
	}

	// 3. CISA KEV: escalation -> notification.
	if err := e.RunSource(ctx, "cisa-kev"); err != nil {
		t.Fatal(err)
	}
	v, _ = st.Get(ctx, "CVE-2026-0042")
	if !v.KEV || !v.Exploited || v.Score < 75 {
		t.Fatalf("KEV escalation failed: kev=%v score=%v", v.KEV, v.Score)
	}
	e.Notify.Flush(ctx)
	mu.Lock()
	defer mu.Unlock()
	if len(hooks) != 1 {
		t.Fatalf("expected exactly one notification, got %d", len(hooks))
	}
	if evs, _ := hooks[0]["events"].([]any); len(evs) != 1 || evs[0] != "escalated" {
		t.Fatalf("unexpected payload: %v", hooks[0]["events"])
	}

	// Search & stats.
	items, total, err := st.Search(ctx, store.Query{Text: "docker", MatchedOnly: true, KEVOnly: true})
	if err != nil || total != 1 || items[0].ID != "CVE-2026-0042" {
		t.Fatalf("search: %v %d %v", err, total, items)
	}
	s, err := e.Stats(ctx, 24*time.Hour)
	if err != nil || s.KEV != 1 || s.Matched != 1 || s.Assets[0].Status != "alert" || s.FirstReport[0].Key != "docker-blog" {
		t.Fatalf("stats: %+v %v", s, err)
	}

	// Re-running an unchanged source must not produce updates nor notifications.
	_ = e.RunSource(ctx, "nvd")
	st2, _ := st.GetSourceState(ctx, "nvd")
	if st2.LastNew != 0 {
		t.Fatalf("idempotency: %+v", st2)
	}
}

func TestBackfillDoesNotLookNew(t *testing.T) {
	old := time.Now().Add(-400 * 24 * time.Hour).UTC()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<rss><channel><item><title>Old CVE-2020-1234</title><link>https://x/1</link><pubDate>` + old.Format(time.RFC1123Z) + `</pubDate></item></channel></rss>`))
	}))
	defer srv.Close()
	cfg, _ := config.Parse([]byte("includeDefaultSources: false\nsources:\n  - {name: f, type: rss, url: " + srv.URL + "}\n"))
	st, _ := store.Open(":memory:")
	defer st.Close()
	e := New("", cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.RunSource(context.Background(), "f"); err != nil {
		t.Fatal(err)
	}
	items, total, _ := st.Search(context.Background(), store.Query{Since: time.Now().Add(-72 * time.Hour)})
	if total != 0 {
		t.Fatalf("an old item from a first run must not appear in the 72h window: %+v", items)
	}
}

// Perimeters changed while Vigie was stopped (helm upgrade with a new assets
// file) must be applied to items already stored, not only to new ones.
func TestStartupRematch(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now().UTC()
	v := &model.Vuln{ID: "CVE-2026-0100", Title: "FortiOS heap overflow", Severity: model.SevCritical,
		Products:  []model.Product{{Vendor: "fortinet", Product: "fortios", Versions: ">=7.6.0, <7.6.10"}},
		FirstSeen: now, LastSeen: now, Published: now}
	if err := st.Put(ctx, v); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(`
includeDefaultSources: false
enrichment: {epss: false}
assets:
  - name: Client1
    components:
      - {cpe: "cpe:2.3:o:fortinet:fortios", version: "7.6.8"}
`))
	if err != nil {
		t.Fatal(err)
	}
	e := New("", cfg, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	e.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := st.Get(ctx, "CVE-2026-0100")
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Matches) == 1 && got.Matches[0].Asset == "Client1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stored item not re-matched at startup: %+v", got.Matches)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Same perimeters on the next start: nothing to redo.
	fp, _ := st.GetKV(ctx, "match-fingerprint")
	if fp == "" || fp != e.matchFingerprint(ctx) {
		t.Fatalf("fingerprint not recorded: %q", fp)
	}
}
