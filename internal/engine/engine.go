// Package engine orchestrates sources, ingestion, correlation, enrichment,
// notifications and live updates.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/match"
	"github.com/NergYR/vigie/internal/model"
	"github.com/NergYR/vigie/internal/notify"
	"github.com/NergYR/vigie/internal/sources"
	"github.com/NergYR/vigie/internal/store"
)

// ErrRunning is returned when a source is already being fetched.
var ErrRunning = errors.New("source already running")

// Engine is the heart of Vigie.
type Engine struct {
	cfgPath string
	cfg     atomic.Pointer[config.Config]
	fetcher atomic.Pointer[sources.Fetcher]

	Store   *store.Store
	Matcher *match.Matcher
	Hub     *Hub
	Notify  *notify.Dispatcher
	Metrics *Metrics
	Log     *slog.Logger
	Started time.Time

	ingestMu sync.Mutex
	running  sync.Map
	sem      chan struct{}

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	now         func() time.Time
}

// New creates an engine from a loaded configuration.
func New(cfgPath string, cfg *config.Config, st *store.Store, log *slog.Logger) *Engine {
	e := &Engine{
		cfgPath: cfgPath,
		Store:   st,
		Hub:     NewHub(),
		Metrics: NewMetrics(),
		Log:     log,
		Started: time.Now().UTC(),
		sem:     make(chan struct{}, cfg.HTTP.Concurrency),
		now:     func() time.Time { return time.Now().UTC() },
	}
	e.cfg.Store(cfg)
	e.fetcher.Store(sources.NewFetcher(cfg.HTTP))
	e.Matcher = match.New(nil)
	e.Notify = notify.New(cfg.Notifiers, cfg.Server.BaseURL, log)
	e.Notify.OnSent = func(n string, err error) {
		status := "ok"
		if err != nil {
			status = "error"
		}
		e.Metrics.Add("vigie_notifications_total", 1, "notifier", n, "status", status)
	}
	e.Matcher.Update(e.EffectiveAssets(context.Background()))
	return e
}

// Config returns the current configuration (hot-reloadable).
func (e *Engine) Config() *config.Config { return e.cfg.Load() }

// Start launches every background loop. It returns immediately.
func (e *Engine) Start(ctx context.Context) {
	e.restartScheduler(ctx)
	go e.Notify.Run(ctx)
	go e.loop(ctx, time.Hour, 2*time.Minute, e.enrichEPSS)
	go e.loop(ctx, 24*time.Hour, 5*time.Minute, e.prune)
	if e.cfgPath != "" {
		go e.watchConfig(ctx)
	}
	go e.rematchIfChanged(ctx)
}

// matchRevision changes when matching or scoring logic changes, so that an
// upgrade re-evaluates stored items too.
const matchRevision = "2"

// matchFingerprint identifies what matches and scores depend on: perimeters
// (SBOMs included), scoring weights and the matching logic revision.
func (e *Engine) matchFingerprint(ctx context.Context) string {
	b, _ := json.Marshal(struct {
		Rev     string
		Assets  []config.Asset
		Scoring config.Scoring
	}{matchRevision, e.EffectiveAssets(ctx), e.Config().Scoring})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// rematchIfChanged re-evaluates stored items at startup when perimeters or
// scoring changed while Vigie was stopped (helm upgrade, edited file, new
// version): hot reloads already do it, restarts did not.
func (e *Engine) rematchIfChanged(ctx context.Context) {
	fp := e.matchFingerprint(ctx)
	if old, _ := e.Store.GetKV(ctx, "match-fingerprint"); old == fp {
		return
	}
	if err := e.Rematch(ctx); err != nil {
		e.Log.Error("rematch", "err", err)
		return
	}
	_ = e.Store.PutKV(ctx, "match-fingerprint", fp)
}

func (e *Engine) loop(ctx context.Context, every, first time.Duration, fn func(context.Context)) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fn(ctx)
			t.Reset(every)
		}
	}
}

func (e *Engine) restartScheduler(parent context.Context) {
	e.schedMu.Lock()
	defer e.schedMu.Unlock()
	if e.schedCancel != nil {
		e.schedCancel()
	}
	ctx, cancel := context.WithCancel(parent)
	e.schedCancel = cancel
	for _, sc := range e.Config().Sources {
		if !sc.IsEnabled() {
			continue
		}
		go e.schedule(ctx, sc)
	}
}

func (e *Engine) schedule(ctx context.Context, sc config.Source) {
	st, _ := e.Store.GetSourceState(ctx, sc.Name)
	wait := time.Duration(0)
	if !st.LastRun.IsZero() {
		wait = time.Until(st.LastRun.Add(sc.Interval))
		if wait < 0 {
			wait = 0
		}
	}
	// Jitter spreads the startup burst and avoids synchronized polling.
	wait += time.Duration(rand.Int64N(int64(15 * time.Second)))
	t := time.NewTimer(wait)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			err := e.RunSource(ctx, sc.Name)
			next := sc.Interval
			if err != nil && !errors.Is(err, ErrRunning) && next < 5*time.Minute {
				next = 5 * time.Minute
			}
			t.Reset(next + time.Duration(rand.Int64N(int64(next/20+1))))
		}
	}
}

func (e *Engine) sourceConfig(name string) (config.Source, bool) {
	for _, s := range e.Config().Sources {
		if s.Name == name {
			return s, true
		}
	}
	return config.Source{}, false
}

// IsRunning reports whether a source is being fetched.
func (e *Engine) IsRunning(name string) bool {
	_, ok := e.running.Load(name)
	return ok
}

// RunSource fetches one source now and ingests its items.
func (e *Engine) RunSource(ctx context.Context, name string) error {
	sc, ok := e.sourceConfig(name)
	if !ok {
		return fmt.Errorf("unknown source %q", name)
	}
	if _, busy := e.running.LoadOrStore(name, true); busy {
		return ErrRunning
	}
	defer e.running.Delete(name)
	select {
	case e.sem <- struct{}{}:
		defer func() { <-e.sem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	e.Hub.Publish(Update{Kind: "source", Data: map[string]any{"name": name, "running": true}})

	src, err := sources.New(sc)
	if err != nil {
		return err
	}
	st, err := e.Store.GetSourceState(ctx, name)
	if err != nil {
		return err
	}
	start := time.Now()
	env := &sources.Env{
		Cfg: sc, HTTP: e.fetcher.Load(), State: &st, Store: e.Store, Now: e.now(),
		Log: e.Log.With("source", name), FirstRun: st.LastSuccess.IsZero(),
	}
	fctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	items, ferr := src.Fetch(fctx, env)
	cancel()
	created, updated, ierr := e.Ingest(ctx, name, items, env.FirstRun)
	if ierr == nil {
		if err := e.Store.MarkLinks(ctx, name, env.PendingSeen()); err != nil {
			e.Log.Warn("mark links", "source", name, "err", err)
		}
	}
	st.LastRun = e.now()
	st.DurationMS = time.Since(start).Milliseconds()
	st.LastItems = len(items)
	st.LastNew = created
	st.TotalItems += len(items)
	runErr := errors.Join(ferr, ierr)
	if runErr != nil {
		st.LastError = runErr.Error()
		e.Metrics.Add("vigie_source_runs_total", 1, "source", name, "status", "error")
		e.Log.Warn("source failed", "source", name, "err", runErr, "items", len(items))
	} else {
		st.LastError = ""
		st.LastSuccess = st.LastRun
		e.Metrics.Add("vigie_source_runs_total", 1, "source", name, "status", "ok")
		e.Metrics.Set("vigie_source_last_success_seconds", float64(st.LastSuccess.Unix()), "source", name)
		e.Log.Info("source done", "source", name, "items", len(items), "new", created, "updated", updated, "ms", st.DurationMS)
	}
	e.Metrics.Add("vigie_source_items_total", float64(len(items)), "source", name)
	e.Metrics.Add("vigie_source_new_total", float64(created), "source", name)
	e.Metrics.Set("vigie_source_duration_seconds", time.Since(start).Seconds(), "source", name)
	if err := e.Store.PutSourceState(ctx, st); err != nil {
		e.Log.Error("save source state", "source", name, "err", err)
	}
	e.Hub.Publish(Update{Kind: "source", Data: map[string]any{"name": name, "running": false, "new": created, "error": st.LastError}})
	return runErr
}

// Ingest merges items into the store, correlates them with assets, scores
// them and emits live updates and notifications.
func (e *Engine) Ingest(ctx context.Context, source string, items []*model.Vuln, backfill bool) (created, updated int, err error) {
	e.ingestMu.Lock()
	defer e.ingestMu.Unlock()
	now := e.now()
	for _, in := range items {
		if in == nil || in.ID == "" {
			continue
		}
		// Old records re-surfaced by an API (NVD re-analysis of a 2019 CVE)
		// are not news: anchor their sighting on the publication date.
		if in.FirstSeen.IsZero() && !in.Published.IsZero() && in.Published.Before(now) &&
			(backfill || now.Sub(in.Published) > 14*24*time.Hour) {
			in.FirstSeen = in.Published
			for i := range in.Sources {
				in.Sources[i].SeenAt = in.Published
			}
		}
		in.Normalize(now)
		kind, uerr := e.upsert(ctx, in, false, backfill)
		if uerr != nil {
			err = errors.Join(err, fmt.Errorf("%s: %w", in.ID, uerr))
			continue
		}
		switch kind {
		case "new":
			created++
		case "update", "escalated":
			updated++
		}
	}
	e.Metrics.Set("vigie_vulnerabilities", float64(e.Store.Count(ctx)))
	return created, updated, err
}

// upsert merges one record. Returns "new", "update", "escalated" or "" (unchanged).
func (e *Engine) upsert(ctx context.Context, in *model.Vuln, onlyExisting, quiet bool) (string, error) {
	cands := append([]string{in.ID}, in.Aliases...)
	existingID, found := e.Store.Resolve(ctx, cands...)
	if !found && onlyExisting {
		return "", nil
	}
	var old *model.Vuln
	merged := &model.Vuln{}
	if found {
		var err error
		old, err = e.Store.Get(ctx, existingID)
		if err != nil {
			return "", err
		}
		cp := *old
		merged = &cp
		merged.Merge(in)
		// Prefer the CVE identifier as canonical ID when a GHSA/EUVD record gets one.
		if existingID != in.ID && model.IsCVE(in.ID) && !model.IsCVE(existingID) {
			merged.ID = in.ID
			merged.Aliases = append(merged.Aliases, existingID)
			merged.Normalize(e.now())
			if err := e.Store.Delete(ctx, existingID); err != nil {
				return "", err
			}
		}
	} else {
		merged = in
	}
	now := e.now()
	cfg := e.Config()
	merged.Matches = e.Matcher.Match(merged)
	escalated := old != nil && escalation(old, merged)
	if escalated {
		at := in.FirstSeen
		if at.IsZero() || at.After(now) {
			at = now
		}
		if at.After(merged.SignalAt) {
			merged.SignalAt = at
		}
	}
	merged.Score = match.Score(merged, cfg.Scoring, e.Matcher.Criticality, now)
	if old != nil && sameContent(old, merged) {
		return "", nil
	}
	merged.LastSeen = now
	if err := e.Store.Put(ctx, merged); err != nil {
		return "", err
	}
	kind := "update"
	switch {
	case old == nil:
		kind = "new"
	case escalated:
		kind = "escalated"
	}
	fresh := now.Sub(merged.Activity()) < 48*time.Hour
	if !quiet && fresh && (kind == "new" || kind == "escalated") {
		v := *merged
		e.Hub.Publish(Update{Kind: kind, Vuln: &v})
		e.dispatch(old, merged, kind)
	}
	return kind, nil
}

func escalation(old, nw *model.Vuln) bool {
	return (!old.KEV && nw.KEV) ||
		(!old.Exploited && nw.Exploited) ||
		(len(old.Matches) == 0 && len(nw.Matches) > 0) ||
		(nw.Severity.Rank() > old.Severity.Rank() && nw.Severity.Rank() >= model.SevHigh.Rank()) ||
		(old.EPSS < 0.1 && nw.EPSS >= 0.1)
}

// sameContent compares two records ignoring bookkeeping timestamps.
func sameContent(a, b *model.Vuln) bool {
	strip := func(v *model.Vuln) []byte {
		c := *v
		c.LastSeen, c.Score = time.Time{}, 0
		c.Sources = make([]model.SourceRef, len(v.Sources))
		copy(c.Sources, v.Sources)
		for i := range c.Sources {
			c.Sources[i].SeenAt = time.Time{}
		}
		out, _ := json.Marshal(c)
		return out
	}
	return string(strip(a)) == string(strip(b)) && abs(a.Score-b.Score) < 0.5
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

func (e *Engine) dispatch(old, nw *model.Vuln, kind string) {
	for _, n := range e.Notify.Notifiers() {
		if !n.IsEnabled() {
			continue
		}
		if match.Passes(nw, n.Filter) && (old == nil || !match.Passes(old, n.Filter) || kind == "escalated") {
			e.Notify.Enqueue(n.Name, notify.Event{Kind: kind, Vuln: *nw})
		}
	}
}

// Rematch recomputes perimeter matches and scores for every stored item.
func (e *Engine) Rematch(ctx context.Context) error {
	e.ingestMu.Lock()
	defer e.ingestMu.Unlock()
	cfg := e.Config()
	now := e.now()
	n := 0
	err := e.Store.Each(ctx, func(v *model.Vuln) error {
		oldMatches, _ := json.Marshal(v.Matches)
		oldScore := v.Score
		v.Matches = e.Matcher.Match(v)
		v.Score = match.Score(v, cfg.Scoring, e.Matcher.Criticality, now)
		newMatches, _ := json.Marshal(v.Matches)
		if string(oldMatches) == string(newMatches) && abs(oldScore-v.Score) < 0.5 {
			return nil
		}
		n++
		return e.Store.Put(ctx, v)
	})
	e.Log.Info("rematch done", "updated", n)
	e.Hub.Publish(Update{Kind: "reload"})
	return err
}

// EffectiveAssets returns configured assets enriched with SBOM components.
func (e *Engine) EffectiveAssets(ctx context.Context) []config.Asset {
	cfg := e.Config()
	assets := make([]config.Asset, 0, len(cfg.Assets))
	byName := map[string]int{}
	baseDir := "."
	if e.cfgPath != "" {
		baseDir = filepath.Dir(e.cfgPath)
	}
	for _, a := range cfg.Assets {
		a.Components = append([]config.Component(nil), a.Components...)
		for _, f := range a.SBOM {
			if !filepath.IsAbs(f) {
				f = filepath.Join(baseDir, f)
			}
			b, err := os.ReadFile(f)
			if err != nil {
				e.Log.Warn("read SBOM", "asset", a.Name, "file", f, "err", err)
				continue
			}
			comps, err := match.ParseSBOM(b)
			if err != nil {
				e.Log.Warn("parse SBOM", "asset", a.Name, "file", f, "err", err)
				continue
			}
			a.Components = append(a.Components, comps...)
		}
		byName[a.Name] = len(assets)
		assets = append(assets, a)
	}
	// SBOMs uploaded through the API.
	if raw, ok := e.Store.GetKV(ctx, "sbom-index"); ok {
		var names []string
		_ = json.Unmarshal([]byte(raw), &names)
		for _, name := range names {
			b, ok := e.Store.GetKV(ctx, "sbom:"+name)
			if !ok {
				continue
			}
			var comps []config.Component
			if json.Unmarshal([]byte(b), &comps) != nil {
				continue
			}
			if i, ok := byName[name]; ok {
				assets[i].Components = append(assets[i].Components, comps...)
			} else {
				byName[name] = len(assets)
				assets = append(assets, config.Asset{Name: name, Criticality: "medium", Components: comps, Description: "SBOM uploaded via API"})
			}
		}
	}
	return assets
}

// UploadSBOM stores an SBOM for an asset and re-correlates the database.
func (e *Engine) UploadSBOM(ctx context.Context, asset string, data []byte) (int, error) {
	comps, err := match.ParseSBOM(data)
	if err != nil {
		return 0, err
	}
	b, _ := json.Marshal(comps)
	if err := e.Store.PutKV(ctx, "sbom:"+asset, string(b)); err != nil {
		return 0, err
	}
	var names []string
	if raw, ok := e.Store.GetKV(ctx, "sbom-index"); ok {
		_ = json.Unmarshal([]byte(raw), &names)
	}
	found := false
	for _, n := range names {
		if n == asset {
			found = true
		}
	}
	if !found {
		names = append(names, asset)
		nb, _ := json.Marshal(names)
		if err := e.Store.PutKV(ctx, "sbom-index", string(nb)); err != nil {
			return 0, err
		}
	}
	e.Matcher.Update(e.EffectiveAssets(ctx))
	go e.rematchIfChanged(context.Background())
	return len(comps), nil
}

// Reload re-reads the configuration file and applies it without restart.
func (e *Engine) Reload(ctx context.Context) error {
	if e.cfgPath == "" {
		return errors.New("no configuration file")
	}
	cfg, err := config.Load(e.cfgPath)
	if err != nil {
		return err
	}
	old := e.Config()
	e.cfg.Store(cfg)
	e.fetcher.Store(sources.NewFetcher(cfg.HTTP))
	e.Notify.Update(cfg.Notifiers, cfg.Server.BaseURL)
	e.Matcher.Update(e.EffectiveAssets(ctx))
	if !reflect.DeepEqual(old.Sources, cfg.Sources) {
		e.restartScheduler(ctx)
	}
	e.Log.Info("configuration reloaded", "sources", len(cfg.Sources), "assets", len(cfg.Assets))
	go e.rematchIfChanged(context.Background())
	return nil
}

func (e *Engine) watchConfig(ctx context.Context) {
	stat := func() string {
		fi, err := os.Stat(e.cfgPath)
		if err != nil {
			return ""
		}
		return fmt.Sprint(fi.ModTime().UnixNano(), fi.Size())
	}
	last := stat()
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if cur := stat(); cur != "" && cur != last {
				last = cur
				if err := e.Reload(ctx); err != nil {
					e.Log.Error("config reload failed, keeping previous configuration", "err", err)
				}
			}
		}
	}
}

func (e *Engine) prune(ctx context.Context) {
	days := e.Config().Storage.RetentionDays
	if days <= 0 {
		return
	}
	n, err := e.Store.Prune(ctx, e.now().Add(-time.Duration(days)*24*time.Hour))
	if err != nil {
		e.Log.Error("prune", "err", err)
		return
	}
	if n > 0 {
		e.Log.Info("pruned old items", "count", n)
	}
}

// Ack marks an item as handled (hidden from wall screens) with a note.
func (e *Engine) Ack(ctx context.Context, id string, acked bool, note string) (*model.Vuln, error) {
	e.ingestMu.Lock()
	defer e.ingestMu.Unlock()
	v, err := e.Store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	v.Acked, v.AckNote = acked, note
	if err := e.Store.Put(ctx, v); err != nil {
		return nil, err
	}
	e.Hub.Publish(Update{Kind: "ack", Vuln: v})
	return v, nil
}
