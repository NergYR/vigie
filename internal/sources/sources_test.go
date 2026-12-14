package sources

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
	"github.com/NergYR/vigie/internal/store"
)

const rss2 = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel><title>x</title>
<item><title>Multiples vulnérabilités dans Fortinet FortiOS (CVE-2025-0001)</title><link>https://example.org/avis/1</link>
<pubDate>Mon, 08 Dec 2025 10:00:00 +0100</pubDate><description><![CDATA[<p>Une vulnérabilité <b>activement exploitée</b>. Sévérité : critique</p>]]></description></item>
<item><title>Weekly news</title><link>https://example.org/news</link><description>nothing interesting</description></item>
</channel></rss>`

const atom = `<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom">
<entry><title>Stable Channel Update for Desktop</title><link rel="alternate" href="https://chromereleases.example/1"/>
<updated>2025-12-10T18:00:00Z</updated><content type="html">&lt;p&gt;[$NA][CVE-2025-1111] High: Use after free in V8. Google is aware that an exploit for CVE-2025-1111 exists in the wild.&lt;/p&gt;
&lt;p&gt;[$5000][CVE-2025-2222] Medium: Inappropriate implementation.&lt;/p&gt;</content></entry></feed>`

const rdf = `<?xml version="1.0"?><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" xmlns="http://purl.org/rss/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<item><title>DSA-5999-1 openssl - security update</title><link>https://www.debian.org/security/2025/dsa-5999</link><dc:date>2025-12-01</dc:date><description>CVE-2025-3333</description></item></rdf:RDF>`

const jsonFeedDoc = `{"version":"https://jsonfeed.org/version/1.1","items":[{"id":"CVE-2025-4444","url":"https://k8s.example/4444","title":"CVE-2025-4444: kubelet issue","date_published":"2025-12-05T00:00:00Z"}]}`

func TestParseFeeds(t *testing.T) {
	for name, doc := range map[string]string{"rss2": rss2, "atom": atom, "rdf": rdf, "jsonfeed": jsonFeedDoc} {
		items, err := ParseFeed([]byte(doc))
		if err != nil || len(items) == 0 {
			t.Fatalf("%s: %v %v", name, items, err)
		}
		if items[0].Link == "" || items[0].Title == "" {
			t.Errorf("%s: missing link/title: %+v", name, items[0])
		}
		if items[0].Published.IsZero() {
			t.Errorf("%s: date not parsed", name)
		}
	}
}

func testEnv(t *testing.T, cfg config.Source) *Env {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	state := store.SourceState{Name: cfg.Name}
	return &Env{Cfg: cfg, HTTP: NewFetcher(config.HTTP{Timeout: 5 * time.Second, UserAgent: "test"}), State: &state, Store: st,
		Now: time.Now().UTC(), Log: slog.Default()}
}

func serve(t *testing.T, routes map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRSSPipeline(t *testing.T) {
	srv := serve(t, map[string]string{"/feed": rss2})
	env := testEnv(t, config.Source{Name: "cert", Type: "rss", URL: srv.URL + "/feed", Vendor: "fortinet"})
	items, err := (&RSS{}).Fetch(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("want 2 items, got %d", len(items))
	}
	v := items[0]
	if v.ID != "CVE-2025-0001" || v.Severity != model.SevCritical || !v.Exploited || v.Products[0].Vendor != "fortinet" {
		t.Fatalf("bad item: %+v", v)
	}
	if !strings.HasPrefix(items[1].ID, "cert:") {
		t.Fatalf("item without CVE should get a source-scoped id: %s", items[1].ID)
	}
	// Fingerprints are marked after ingestion; simulate it, then a second run sees 304.
	_ = env.Store.MarkLinks(context.Background(), "cert", env.PendingSeen())
	items, err = (&RSS{}).Fetch(context.Background(), env)
	if err != nil || len(items) != 0 {
		t.Fatalf("second run should be a 304: %v %v", items, err)
	}
	// Even without 304, already processed items are skipped.
	env.State.ETag = ""
	items, _ = (&RSS{}).Fetch(context.Background(), env)
	if len(items) != 0 {
		t.Fatalf("processed items should be skipped, got %d", len(items))
	}
}

func TestPatchTuesdayDoesNotFlagEverything(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<rss><channel><item><title>Patch Tuesday fixes 2 zero-days among 6 flaws</title><link>https://n.example/pt</link><description>`)
	for _, c := range []string{"CVE-2025-1", "CVE-2025-10001", "CVE-2025-10002", "CVE-2025-10003", "CVE-2025-10004", "CVE-2025-10005", "CVE-2025-10006"} {
		b.WriteString(c + " ")
	}
	b.WriteString(`actively exploited</description></item></channel></rss>`)
	srv := serve(t, map[string]string{"/f": b.String()})
	env := testEnv(t, config.Source{Name: "news", Type: "rss", URL: srv.URL + "/f"})
	items, _ := (&RSS{}).Fetch(context.Background(), env)
	if len(items) != 6 {
		t.Fatalf("want 6 CVE items, got %d", len(items))
	}
	for _, v := range items {
		if v.Exploited {
			t.Fatal("a digest article must not flag every CVE as exploited")
		}
	}
}

func TestIncludeFilterAndFollowLinks(t *testing.T) {
	feed := `<rss><channel>
	<item><title>Security advisory for FooOS</title><link>/adv/1</link><description>short</description></item>
	<item><title>Company picnic</title><link>/blog/2</link><description>fun</description></item></channel></rss>`
	page := `<html><body><nav>menu CVE-1999-0001</nav><article><h1>Advisory</h1><p>Fixes CVE-2025-5555 (CVSS 9.8).</p></article></body></html>`
	srv := serve(t, map[string]string{"/feed": feed, "/adv/1": page})
	env := testEnv(t, config.Source{Name: "vendor", Type: "rss", URL: srv.URL + "/feed", Include: []string{"advisory"}, FollowLinks: true})
	items, err := (&RSS{}).Fetch(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].ID != "CVE-2025-5555" || items[0].CVSS != 9.8 || items[0].Severity != model.SevCritical {
		t.Fatalf("unexpected: %+v", items)
	}
}

func TestScrape(t *testing.T) {
	page := `<html><body><main>
	<h2 id="a">Docker Desktop 4.44.3 security update: CVE-2025-9074</h2>
	<p>Last updated August 20, 2025</p><p>A critical vulnerability allowed containers to access the Engine API.</p>
	<h2 id="b">Docker Engine 28.0 notes</h2><p>No security content. Published 2025-08-01.</p>
	</main></body></html>`
	u, _ := url.Parse("https://docs.example/security/")
	items, err := ScrapeHTML([]byte(page), u, &config.ScrapeSpec{Item: "main h2", Summary: "::next"})
	if err != nil || len(items) != 2 {
		t.Fatalf("%v %v", items, err)
	}
	if items[0].Link != "https://docs.example/security/#a" {
		t.Errorf("link: %s", items[0].Link)
	}
	if !strings.Contains(items[0].Summary, "critical vulnerability") || strings.Contains(items[0].Summary, "No security") {
		t.Errorf("summary leaked across items: %q", items[0].Summary)
	}
	if items[0].Published.Format("2006-01-02") != "2025-08-20" || items[1].Published.Format("2006-01-02") != "2025-08-01" {
		t.Errorf("dates: %v %v", items[0].Published, items[1].Published)
	}
}

func TestJSONMapping(t *testing.T) {
	doc := `{"data":{"advisories":[{"ref":"VND-2025-01","name":"RCE in Widget","sev":"Critical","url":"/a/1","date":"2025-12-01T10:00:00Z",
	  "cves":[{"id":"CVE-2025-7777"}],"affected":{"product":"widget"}}]}}`
	var v any
	_ = json.Unmarshal([]byte(doc), &v)
	items := MapJSON(v, &config.JSONSpec{Items: "data.advisories", ID: "ref", Title: "name", Severity: "sev", Link: "url",
		Published: "date", CVEs: "cves.id", Product: "affected.product"})
	if len(items) != 1 {
		t.Fatalf("items: %v", items)
	}
	it := items[0]
	if it.Title != "RCE in Widget" || it.Severity != "Critical" || len(it.CVEs) != 1 || it.CVEs[0] != "CVE-2025-7777" || it.Product != "widget" || it.Published.IsZero() {
		t.Fatalf("bad mapping: %+v", it)
	}
}

func TestNVD(t *testing.T) {
	body := `{"resultsPerPage":2,"startIndex":0,"totalResults":2,"vulnerabilities":[
	{"cve":{"id":"CVE-2025-1000","published":"2025-12-01T10:15:00.000","lastModified":"2025-12-02T10:00:00.000","vulnStatus":"Analyzed",
	 "descriptions":[{"lang":"en","value":"Docker Engine bug"}],
	 "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.1,"baseSeverity":"CRITICAL","vectorString":"CVSS:3.1/AV:N"}}]},
	 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:docker:engine:*:*:*:*:*:*:*:*","versionEndExcluding":"28.0.1"}]}]}],
	 "references":[{"url":"https://x/1","tags":["Exploit"]}],"cisaExploitAdd":"2025-12-03","cisaVulnerabilityName":"Docker Engine Auth Bypass"}},
	{"cve":{"id":"CVE-2025-1001","vulnStatus":"Rejected","descriptions":[]}}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("lastModStartDate") == "" || r.Header.Get("apiKey") != "k" {
			http.Error(w, "bad request", 400)
			return
		}
		w.Write([]byte(body))
	}))
	defer srv.Close()
	env := testEnv(t, config.Source{Name: "nvd", Type: "nvd", URL: srv.URL, APIKey: "k"})
	items, err := (&NVD{}).Fetch(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("rejected CVE should be skipped: %d", len(items))
	}
	v := items[0]
	if v.Severity != model.SevCritical || !v.KEV || v.Title != "Docker Engine Auth Bypass" || v.Products[0].Product != "engine" || v.Products[0].Versions != "< 28.0.1" {
		t.Fatalf("bad conversion: %+v", v)
	}
	if env.State.Cursor == "" {
		t.Fatal("cursor not advanced")
	}
}

func TestEUVD(t *testing.T) {
	body := `[{"id":"EUVD-2025-1","description":"Flaw in Widget","datePublished":"Dec 1, 2025, 10:00:00 AM","dateUpdated":"Dec 2, 2025, 10:00:00 AM",
	  "baseScore":9.8,"baseScoreVector":"CVSS:3.1/AV:N","references":"https://a\nhttps://b","aliases":"CVE-2025-8888\nGHSA-xxxx-yyyy-zzzz",
	  "epss":12.5,"enisaIdProduct":[{"product":{"name":"Widget"},"product_version":"<2.0"}],"enisaIdVendor":[{"vendor":{"name":"Acme"}}]}]`
	srv := serve(t, map[string]string{"/api/exploitedvulnerabilities": body})
	env := testEnv(t, config.Source{Name: "euvd", Type: "euvd", URL: srv.URL + "/api/exploitedvulnerabilities"})
	items, err := (&EUVD{}).Fetch(context.Background(), env)
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %v", items, err)
	}
	v := items[0]
	if v.ID != "CVE-2025-8888" || v.Aliases[0] != "EUVD-2025-1" || v.EPSS != 0.125 || !v.Exploited || v.Products[0].Vendor != "acme" || v.Published.IsZero() || len(v.References) != 2 {
		t.Fatalf("bad conversion: %+v", v)
	}
}

func TestGHSA(t *testing.T) {
	now := time.Now().UTC()
	page2 := `[{"ghsa_id":"GHSA-old","updated_at":"2000-01-01T00:00:00Z"}]`
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "2" {
			w.Write([]byte(page2))
			return
		}
		w.Header().Set("Link", `<`+srv.URL+`/advisories?page=2>; rel="next"`)
		json.NewEncoder(w).Encode([]map[string]any{{
			"ghsa_id": "GHSA-aaaa", "cve_id": "CVE-2025-9999", "summary": "RCE in lib", "severity": "high",
			"cvss_severities": map[string]any{"cvss_v3": map[string]any{"score": 8.8, "vector_string": "CVSS:3.1/X"}},
			"updated_at":      now.Format(time.RFC3339), "published_at": now.Format(time.RFC3339), "html_url": "https://github.com/advisories/GHSA-aaaa",
			"vulnerabilities": []map[string]any{{"package": map[string]any{"ecosystem": "npm", "name": "lib"}, "vulnerable_version_range": "< 1.2.3"}},
		}})
	}))
	defer srv.Close()
	env := testEnv(t, config.Source{Name: "ghsa", Type: "ghsa", URL: srv.URL + "/advisories"})
	items, err := (&GHSA{}).Fetch(context.Background(), env)
	if err != nil || len(items) != 1 {
		t.Fatalf("%v %v", items, err)
	}
	v := items[0]
	if v.ID != "CVE-2025-9999" || v.Aliases[0] != "GHSA-aaaa" || v.CVSS != 8.8 || v.Products[0].Package != "lib" {
		t.Fatalf("bad conversion: %+v", v)
	}
}

func TestAnalyze(t *testing.T) {
	s := Analyze("Severity: High. CVSS v3.1 base score: 7.5. Exploited in the wild.", nil)
	if s.Severity != model.SevHigh || s.CVSS != 7.5 || !s.Exploited {
		t.Fatalf("%+v", s)
	}
	s = Analyze("critical infrastructure news", nil)
	if s.Severity != model.SevUnknown {
		t.Fatalf("free word 'critical' must not set severity: %+v", s)
	}
	s = Analyze("Patch now", map[string][]string{"critical": {"patch now"}, "exploited": {"patch now"}})
	if s.Severity != model.SevCritical || !s.Exploited {
		t.Fatalf("custom keywords: %+v", s)
	}
}

func TestParseDate(t *testing.T) {
	for _, s := range []string{"Mon, 08 Dec 2025 10:00:00 +0100", "2025-12-08T10:00:00Z", "2025-12-08", "8 décembre 2025", "Dec 8, 2025, 3:04:05 PM", "1765188000"} {
		if ParseDate(s).IsZero() {
			t.Errorf("could not parse %q", s)
		}
	}
}
