// Package sources implements every feed type Vigie can ingest: official APIs
// (NVD, CISA KEV, EUVD, GitHub advisories), RSS/Atom/JSON feeds, generic JSON
// APIs and HTML pages scraped with CSS selectors.
package sources

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
	"github.com/NergYR/vigie/internal/store"
)

// Source fetches vulnerabilities from one feed.
type Source interface {
	Fetch(ctx context.Context, env *Env) ([]*model.Vuln, error)
}

// New builds the Source implementation for a configuration entry.
func New(cfg config.Source) (Source, error) {
	switch cfg.Type {
	case "nvd":
		return &NVD{}, nil
	case "kev":
		return &KEV{}, nil
	case "ghsa":
		return &GHSA{}, nil
	case "euvd":
		return &EUVD{}, nil
	case "rss":
		return &RSS{}, nil
	case "scrape":
		return &Scrape{}, nil
	case "json":
		return &JSONSource{}, nil
	}
	return nil, fmt.Errorf("unknown source type %q", cfg.Type)
}

// Env is everything a source needs during one run.
type Env struct {
	Cfg   config.Source
	HTTP  *Fetcher
	State *store.SourceState
	Store *store.Store
	Now   time.Time
	Log   *slog.Logger
	// FirstRun is true when the source never succeeded before (backfill).
	FirstRun bool
	// pendingSeen are item fingerprints to persist once ingestion succeeded.
	pendingSeen []string
}

// PendingSeen returns fingerprints to mark as processed after a successful ingest.
func (e *Env) PendingSeen() []string { return e.pendingSeen }

// Since returns the start of the incremental window for API sources.
func (e *Env) Since() time.Time {
	if t, err := time.Parse(time.RFC3339, e.State.Cursor); err == nil && !t.IsZero() {
		return t.Add(-15 * time.Minute) // overlap to absorb clock skew and late indexing
	}
	lb := e.Cfg.Lookback
	if lb <= 0 {
		lb = 72 * time.Hour
	}
	return e.Now.Add(-lb)
}

// Fetcher is a polite HTTP client: conditional requests, size limits, UA.
type Fetcher struct {
	Client    *http.Client
	UserAgent string
	MaxBytes  int64
}

// NewFetcher builds a Fetcher from the HTTP configuration.
func NewFetcher(c config.HTTP) *Fetcher {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if c.Proxy != "" {
		if u, err := url.Parse(c.Proxy); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	tr.MaxIdleConnsPerHost = 4
	return &Fetcher{
		Client:    &http.Client{Timeout: c.Timeout, Transport: tr},
		UserAgent: c.UserAgent,
		MaxBytes:  c.MaxBodyBytes,
	}
}

// Response is the result of a fetch.
type Response struct {
	Body         []byte
	NotModified  bool
	ETag         string
	LastModified string
	Header       http.Header
	URL          *url.URL
}

// ErrStatus is returned for unexpected HTTP status codes.
type ErrStatus struct {
	Code int
	URL  string
}

func (e *ErrStatus) Error() string { return fmt.Sprintf("GET %s: HTTP %d", e.URL, e.Code) }

// Get fetches rawURL. etag/lastMod enable conditional requests (304).
func (f *Fetcher) Get(ctx context.Context, rawURL string, headers map[string]string, etag, lastMod string) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", f.UserAgent)
	req.Header.Set("Accept", "application/json, application/rss+xml, application/atom+xml, application/xml, text/xml, text/html;q=0.9, */*;q=0.5")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastMod != "" {
		req.Header.Set("If-Modified-Since", lastMod)
	}
	for k, v := range headers {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out := &Response{ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"), Header: resp.Header, URL: resp.Request.URL}
	if resp.StatusCode == http.StatusNotModified {
		out.NotModified = true
		return out, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return nil, &ErrStatus{Code: resp.StatusCode, URL: rawURL}
	}
	max := f.MaxBytes
	if max <= 0 {
		max = 32 << 20
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("response too large")
	}
	out.Body = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	return out, nil
}

// getConditional fetches the source URL using the persisted validators.
func (e *Env) getConditional(ctx context.Context, rawURL string, headers map[string]string) (*Response, error) {
	resp, err := e.HTTP.Get(ctx, rawURL, headers, e.State.ETag, e.State.LastModified)
	if err != nil {
		return nil, err
	}
	if !resp.NotModified {
		e.State.ETag, e.State.LastModified = resp.ETag, resp.LastModified
	}
	return resp, nil
}

func (e *Env) ref(link, title string, sev model.Severity) model.SourceRef {
	return model.SourceRef{Source: e.Cfg.Name, URL: link, Title: title, SeenAt: e.Now, Severity: sev}
}

func shortHash(parts ...string) string {
	h := sha1.Sum([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:6])
}

// defaultProduct returns the vendor/product configured on the source, if any.
func (e *Env) defaultProduct() []model.Product {
	if e.Cfg.Vendor == "" && e.Cfg.Product == "" {
		return nil
	}
	return []model.Product{{Vendor: e.Cfg.Vendor, Product: e.Cfg.Product}}
}

// Filter applies the generic source filters to built items.
func (e *Env) Filter(items []*model.Vuln) []*model.Vuln {
	min := model.ParseSeverity(e.Cfg.MinSeverity)
	out := items[:0]
	for _, v := range items {
		if min != model.SevUnknown && v.Severity.Rank() < min.Rank() && !v.KEV && !v.Exploited {
			continue
		}
		out = append(out, v)
	}
	return out
}
