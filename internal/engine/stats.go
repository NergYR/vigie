package engine

import (
	"context"
	"sort"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
	"github.com/NergYR/vigie/internal/store"
)

// Stats is the aggregated view used by dashboards and wall screens.
type Stats struct {
	Window      string         `json:"window"`
	Since       time.Time      `json:"since"`
	Total       int            `json:"total"`
	Stored      int            `json:"stored"`
	BySeverity  map[string]int `json:"bySeverity"`
	KEV         int            `json:"kev"`
	Exploited   int            `json:"exploited"`
	Matched     int            `json:"matched"`
	TopVendors  []store.KV     `json:"topVendors"`
	BySource    []store.KV     `json:"bySource"`
	Assets      []AssetStat    `json:"assets"`
	Timeline    []Bucket       `json:"timeline"`
	FirstReport []store.KV     `json:"firstReport"`
	Generated   time.Time      `json:"generated"`
}

// AssetStat summarizes the exposure of one asset.
type AssetStat struct {
	Name        string  `json:"name"`
	Criticality string  `json:"criticality,omitempty"`
	Total       int     `json:"total"`
	Critical    int     `json:"critical"`
	High        int     `json:"high"`
	Exploited   int     `json:"exploited"`
	MaxScore    float64 `json:"maxScore"`
	Status      string  `json:"status"` // ok, watch, warning, alert
}

// Bucket is one point of the activity timeline.
type Bucket struct {
	T        time.Time `json:"t"`
	Critical int       `json:"critical"`
	High     int       `json:"high"`
	Medium   int       `json:"medium"`
	Low      int       `json:"low"`
	Unknown  int       `json:"unknown"`
}

var sevName = map[int]string{4: "critical", 3: "high", 2: "medium", 1: "low", 0: "unknown"}

// Stats computes aggregates over items active since now-window.
func (e *Engine) Stats(ctx context.Context, window time.Duration) (*Stats, error) {
	now := e.now()
	since := now.Add(-window)
	rows, err := e.Store.Rows(ctx, since)
	if err != nil {
		return nil, err
	}
	s := &Stats{Window: window.String(), Since: since, Total: len(rows), Stored: e.Store.Count(ctx),
		BySeverity: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}, Generated: now}
	vendors, srcs, first := map[string]int{}, map[string]int{}, map[string]int{}
	assets := map[string]*AssetStat{}
	for _, a := range e.EffectiveAssets(ctx) {
		assets[a.Name] = &AssetStat{Name: a.Name, Criticality: a.Criticality}
	}
	step := time.Hour
	if window > 72*time.Hour {
		step = 24 * time.Hour
	}
	nb := int(window/step) + 1
	if nb > 400 {
		nb = 400
	}
	buckets := make([]Bucket, nb)
	start := now.Truncate(step).Add(-time.Duration(nb-1) * step)
	for i := range buckets {
		buckets[i].T = start.Add(time.Duration(i) * step)
	}
	for _, r := range rows {
		s.BySeverity[sevName[r.Severity]]++
		if r.KEV {
			s.KEV++
		}
		if r.Exploited {
			s.Exploited++
		}
		if r.Matched {
			s.Matched++
		}
		if v := mainVendor(r.Vendors); v != "" {
			vendors[v]++
		}
		for i, src := range r.Sources {
			srcs[src]++
			if i == 0 {
				first[src]++
			}
		}
		for _, a := range r.Assets {
			for name, st := range assets {
				if equalFold(name, a) {
					st.Total++
					switch r.Severity {
					case 4:
						st.Critical++
					case 3:
						st.High++
					}
					if r.Exploited {
						st.Exploited++
					}
					if r.Score > st.MaxScore {
						st.MaxScore = r.Score
					}
				}
			}
		}
		if idx := int(r.Activity.Sub(start) / step); idx >= 0 && idx < nb {
			b := &buckets[idx]
			switch r.Severity {
			case 4:
				b.Critical++
			case 3:
				b.High++
			case 2:
				b.Medium++
			case 1:
				b.Low++
			default:
				b.Unknown++
			}
		}
	}
	s.TopVendors = store.TopN(vendors, 12)
	s.BySource = store.TopN(srcs, 50)
	s.FirstReport = store.TopN(first, 20)
	for _, a := range assets {
		switch {
		case a.Exploited > 0 || a.Critical > 0:
			a.Status = "alert"
		case a.High > 0:
			a.Status = "warning"
		case a.Total > 0:
			a.Status = "watch"
		default:
			a.Status = "ok"
		}
		s.Assets = append(s.Assets, *a)
	}
	sort.Slice(s.Assets, func(i, j int) bool {
		if s.Assets[i].MaxScore == s.Assets[j].MaxScore {
			return s.Assets[i].Name < s.Assets[j].Name
		}
		return s.Assets[i].MaxScore > s.Assets[j].MaxScore
	})
	s.Timeline = buckets
	return s, nil
}

// mainVendor picks the vendor of a row, falling back on the product name.
func mainVendor(keys []string) string {
	prod := ""
	for _, k := range keys {
		if len(k) > 2 && k[:2] == "v:" {
			return k[2:]
		}
		if prod == "" && len(k) > 2 && k[:2] == "p:" {
			prod = k[2:]
		}
	}
	return prod
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// SourceStatus merges configuration and runtime state of a source.
type SourceStatus struct {
	config.Source
	Enabled bool              `json:"enabled"`
	Running bool              `json:"running"`
	State   store.SourceState `json:"state"`
	Health  string            `json:"health"` // ok, error, stale, idle, disabled
}

// Sources returns the status of every configured source.
func (e *Engine) Sources(ctx context.Context) []SourceStatus {
	var out []SourceStatus
	now := e.now()
	for _, sc := range e.Config().Sources {
		st, _ := e.Store.GetSourceState(ctx, sc.Name)
		ss := SourceStatus{Source: sc, Enabled: sc.IsEnabled(), Running: e.IsRunning(sc.Name), State: st}
		ss.Interval = sc.Interval / time.Second // seconds in JSON
		switch {
		case !sc.IsEnabled():
			ss.Health = "disabled"
		case st.LastError != "":
			ss.Health = "error"
		case st.LastSuccess.IsZero():
			ss.Health = "idle"
		case now.Sub(st.LastSuccess) > 3*sc.Interval+10*time.Minute:
			ss.Health = "stale"
		default:
			ss.Health = "ok"
		}
		out = append(out, ss)
	}
	return out
}

// Vulnerability helpers for the API.
func severityList(ss []string) []model.Severity {
	var out []model.Severity
	for _, s := range ss {
		if sv := model.ParseSeverity(s); sv != model.SevUnknown || s == "unknown" {
			out = append(out, sv)
		}
	}
	return out
}

// SeverityList is exported for the API layer.
var SeverityList = severityList
