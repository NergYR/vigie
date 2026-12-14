package engine

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/NergYR/vigie/internal/model"
)

type epssResponse struct {
	Data []struct {
		CVE        string `json:"cve"`
		EPSS       string `json:"epss"`
		Percentile string `json:"percentile"`
	} `json:"data"`
}

// enrichEPSS refreshes FIRST.org EPSS scores for recently active CVEs.
func (e *Engine) enrichEPSS(ctx context.Context) {
	cfg := e.Config()
	if !cfg.Enrich.EPSS {
		return
	}
	ids, err := e.Store.CVEsForEnrichment(ctx, e.now().Add(-14*24*time.Hour), 3000)
	if err != nil || len(ids) == 0 {
		return
	}
	f := e.fetcher.Load()
	updated := 0
	for i := 0; i < len(ids); i += 100 {
		end := min(i+100, len(ids))
		u := cfg.Enrich.EPSSURL + "?cve=" + url.QueryEscape(strings.Join(ids[i:end], ","))
		resp, err := f.Get(ctx, u, nil, "", "")
		if err != nil {
			e.Log.Warn("epss enrichment", "err", err)
			return
		}
		var r epssResponse
		if err := json.Unmarshal(resp.Body, &r); err != nil {
			e.Log.Warn("epss decode", "err", err)
			return
		}
		e.ingestMu.Lock()
		for _, d := range r.Data {
			p, _ := strconv.ParseFloat(d.EPSS, 64)
			pct, _ := strconv.ParseFloat(d.Percentile, 64)
			if p <= 0 {
				continue
			}
			in := &model.Vuln{ID: d.CVE, EPSS: p, EPSSPct: pct}
			in.Normalize(e.now())
			in.FirstSeen = time.Time{} // enrichment is not a sighting
			if kind, err := e.upsert(ctx, in, true, false); err == nil && kind != "" {
				updated++
			}
		}
		e.ingestMu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	e.Log.Info("epss enrichment done", "checked", len(ids), "updated", updated)
}
