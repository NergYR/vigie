// Package store persists vulnerabilities in an embedded SQLite database
// (pure Go, no CGO) with full-text search.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/NergYR/vigie/internal/model"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS vulns (
  id TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  severity_rank INTEGER NOT NULL DEFAULT 0,
  score REAL NOT NULL DEFAULT 0,
  cvss REAL NOT NULL DEFAULT 0,
  epss REAL NOT NULL DEFAULT 0,
  kev INTEGER NOT NULL DEFAULT 0,
  exploited INTEGER NOT NULL DEFAULT 0,
  matched INTEGER NOT NULL DEFAULT 0,
  acked INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  activity INTEGER NOT NULL DEFAULT 0,
  published INTEGER NOT NULL DEFAULT 0,
  vendors TEXT NOT NULL DEFAULT '',
  sources TEXT NOT NULL DEFAULT '',
  assets TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS vulns_first_seen ON vulns(first_seen);
CREATE INDEX IF NOT EXISTS vulns_score ON vulns(score);
CREATE INDEX IF NOT EXISTS vulns_last_seen ON vulns(last_seen);
CREATE INDEX IF NOT EXISTS vulns_activity ON vulns(activity);
CREATE VIRTUAL TABLE IF NOT EXISTS vulns_fts USING fts5(id UNINDEXED, body, tokenize='unicode61 remove_diacritics 2');
CREATE TABLE IF NOT EXISTS aliases (alias TEXT PRIMARY KEY, id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS source_state (
  name TEXT PRIMARY KEY,
  last_run INTEGER NOT NULL DEFAULT 0,
  last_success INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  last_items INTEGER NOT NULL DEFAULT 0,
  last_new INTEGER NOT NULL DEFAULT 0,
  total_items INTEGER NOT NULL DEFAULT 0,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  etag TEXT NOT NULL DEFAULT '',
  last_modified TEXT NOT NULL DEFAULT '',
  cursor TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS seen_links (source TEXT NOT NULL, url TEXT NOT NULL, at INTEGER NOT NULL, PRIMARY KEY(source, url));
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
`

// Store wraps the SQLite database.
type Store struct {
	db *sql.DB
}

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_txlock=immediate", path)
	if path == ":memory:" {
		dsn = "file::memory:?cache=shared&_pragma=busy_timeout(10000)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	if path == ":memory:" {
		db.SetMaxOpenConns(1)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// Ping checks the database is usable.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// ErrNotFound is returned when an item does not exist.
var ErrNotFound = errors.New("not found")

// Resolve returns the canonical ID for id (which may be an alias).
func (s *Store) Resolve(ctx context.Context, ids ...string) (string, bool) {
	for _, id := range ids {
		if id == "" {
			continue
		}
		var c string
		if err := s.db.QueryRowContext(ctx, `SELECT id FROM vulns WHERE id = ?`, id).Scan(&c); err == nil {
			return c, true
		}
		if err := s.db.QueryRowContext(ctx, `SELECT id FROM aliases WHERE alias = ?`, id).Scan(&c); err == nil {
			return c, true
		}
	}
	return "", false
}

// Get loads a vulnerability by ID or alias.
func (s *Store) Get(ctx context.Context, id string) (*model.Vuln, error) {
	c, ok := s.Resolve(ctx, id, strings.ToUpper(id))
	if !ok {
		return nil, ErrNotFound
	}
	var data string
	if err := s.db.QueryRowContext(ctx, `SELECT data FROM vulns WHERE id = ?`, c).Scan(&data); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	v := &model.Vuln{}
	return v, json.Unmarshal([]byte(data), v)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func pipeJoin(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return "|" + strings.Join(items, "|") + "|"
}

// vendorsOf returns "v:<vendor>" and "p:<product>" keys used for filtering
// and statistics.
func vendorsOf(v *model.Vuln) []string {
	seen := map[string]bool{}
	var out []string
	add := func(prefix, s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[prefix+s] {
			seen[prefix+s] = true
			out = append(out, prefix+s)
		}
	}
	for _, p := range v.Products {
		add("v:", p.Vendor)
		add("p:", p.Product)
		if p.Package != "" {
			add("p:", p.Package)
		}
	}
	return out
}

// Put inserts or replaces a vulnerability.
func (s *Store) Put(ctx context.Context, v *model.Vuln) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var srcs, assets []string
	for _, r := range v.Sources {
		srcs = append(srcs, r.Source)
	}
	for _, m := range v.Matches {
		assets = append(assets, strings.ToLower(m.Asset))
	}
	vendors := vendorsOf(v)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `INSERT INTO vulns(id,data,severity_rank,score,cvss,epss,kev,exploited,matched,acked,first_seen,last_seen,activity,published,vendors,sources,assets)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET data=excluded.data,severity_rank=excluded.severity_rank,score=excluded.score,cvss=excluded.cvss,epss=excluded.epss,
kev=excluded.kev,exploited=excluded.exploited,matched=excluded.matched,acked=excluded.acked,first_seen=excluded.first_seen,last_seen=excluded.last_seen,activity=excluded.activity,
published=excluded.published,vendors=excluded.vendors,sources=excluded.sources,assets=excluded.assets`,
		v.ID, string(data), v.Severity.Rank(), v.Score, v.CVSS, v.EPSS, b2i(v.KEV), b2i(v.Exploited), b2i(len(v.Matches) > 0), b2i(v.Acked),
		v.FirstSeen.Unix(), v.LastSeen.Unix(), v.Activity().Unix(), unix(v.Published), pipeJoin(vendors), pipeJoin(srcs), pipeJoin(assets))
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM vulns_fts WHERE id = ?`, v.ID); err != nil {
		return err
	}
	var prods []string
	for _, p := range v.Products {
		prods = append(prods, p.Vendor, p.Product, p.Package, p.Ecosystem)
	}
	body := strings.Join([]string{v.ID, strings.Join(v.Aliases, " "), v.Title, v.Summary, strings.Join(prods, " "), strings.Join(v.Tags, " ")}, "\n")
	if _, err = tx.ExecContext(ctx, `INSERT INTO vulns_fts(id, body) VALUES(?, ?)`, v.ID, body); err != nil {
		return err
	}
	for _, a := range v.Aliases {
		if a == "" || a == v.ID {
			continue
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO aliases(alias,id) VALUES(?,?) ON CONFLICT(alias) DO UPDATE SET id=excluded.id`, a, v.ID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Delete removes an item (used when two records are merged under one ID).
func (s *Store) Delete(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM vulns WHERE id = ?; `, id)
	if err == nil {
		_, err = s.db.ExecContext(ctx, `DELETE FROM vulns_fts WHERE id = ?`, id)
	}
	return err
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// Query describes a search.
type Query struct {
	Text        string
	MinSeverity model.Severity
	Severities  []model.Severity
	Since       time.Time // activity (new or escalated) since
	NewSince    time.Time // first seen since
	Until       time.Time
	Vendor      string
	Source      string
	Asset       string
	MatchedOnly bool
	KEVOnly     bool
	Exploited   bool
	HideAcked   bool
	MinScore    float64
	MinEPSS     float64
	Sort        string // score (default), recent, published, cvss, epss
	Limit       int
	Offset      int
}

// ftsQuery turns user input into a safe FTS5 query (prefix match on every term).
func ftsQuery(q string) string {
	var parts []string
	for _, f := range strings.Fields(q) {
		f = strings.ReplaceAll(f, `"`, "")
		if f == "" {
			continue
		}
		parts = append(parts, `"`+f+`"*`)
	}
	return strings.Join(parts, " AND ")
}

// Search runs a query and returns matching items and the total count.
func (s *Store) Search(ctx context.Context, q Query) ([]model.Vuln, int, error) {
	var where []string
	var args []any
	if t := strings.TrimSpace(q.Text); t != "" {
		if model.IsCVE(t) {
			if id, ok := s.Resolve(ctx, strings.ToUpper(t)); ok {
				where = append(where, "id = ?")
				args = append(args, id)
			} else {
				where = append(where, "0")
			}
		} else if fq := ftsQuery(t); fq != "" {
			where = append(where, "id IN (SELECT id FROM vulns_fts WHERE vulns_fts MATCH ?)")
			args = append(args, fq)
		}
	}
	if q.MinSeverity != "" && q.MinSeverity != model.SevUnknown {
		where = append(where, "severity_rank >= ?")
		args = append(args, q.MinSeverity.Rank())
	}
	if len(q.Severities) > 0 {
		ph := make([]string, len(q.Severities))
		for i, sv := range q.Severities {
			ph[i] = "?"
			args = append(args, sv.Rank())
		}
		where = append(where, "severity_rank IN ("+strings.Join(ph, ",")+")")
	}
	if !q.Since.IsZero() {
		where = append(where, "activity >= ?")
		args = append(args, q.Since.Unix())
	}
	if !q.NewSince.IsZero() {
		where = append(where, "first_seen >= ?")
		args = append(args, q.NewSince.Unix())
	}
	if !q.Until.IsZero() {
		where = append(where, "activity < ?")
		args = append(args, q.Until.Unix())
	}
	if q.Vendor != "" {
		where = append(where, "vendors LIKE ?")
		args = append(args, "%:"+strings.ToLower(q.Vendor)+"|%")
	}
	for _, f := range []struct {
		val, col string
	}{{q.Source, "sources"}, {q.Asset, "assets"}} {
		if f.val != "" {
			where = append(where, f.col+" LIKE ?")
			args = append(args, "%|"+strings.ToLower(f.val)+"|%")
		}
	}
	if q.MatchedOnly {
		where = append(where, "matched = 1")
	}
	if q.KEVOnly {
		where = append(where, "kev = 1")
	}
	if q.Exploited {
		where = append(where, "exploited = 1")
	}
	if q.HideAcked {
		where = append(where, "acked = 0")
	}
	if q.MinScore > 0 {
		where = append(where, "score >= ?")
		args = append(args, q.MinScore)
	}
	if q.MinEPSS > 0 {
		where = append(where, "epss >= ?")
		args = append(args, q.MinEPSS)
	}
	w := ""
	if len(where) > 0 {
		w = " WHERE " + strings.Join(where, " AND ")
	}
	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM vulns"+w, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	order := "score DESC, first_seen DESC"
	switch q.Sort {
	case "recent":
		order = "activity DESC, score DESC"
	case "published":
		order = "published DESC, first_seen DESC"
	case "cvss":
		order = "cvss DESC, first_seen DESC"
	case "epss":
		order = "epss DESC, first_seen DESC"
	case "severity":
		order = "severity_rank DESC, score DESC, first_seen DESC"
	}
	if q.Limit <= 0 || q.Limit > 1000 {
		q.Limit = 100
	}
	rows, err := s.db.QueryContext(ctx, "SELECT data FROM vulns"+w+" ORDER BY "+order+" LIMIT ? OFFSET ?", append(args, q.Limit, q.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := make([]model.Vuln, 0, q.Limit)
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, 0, err
		}
		var v model.Vuln
		if err := json.Unmarshal([]byte(data), &v); err == nil {
			out = append(out, v)
		}
	}
	return out, total, rows.Err()
}

// Each iterates over every stored item (used to re-match after an asset change).
func (s *Store) Each(ctx context.Context, fn func(*model.Vuln) error) error {
	rows, err := s.db.QueryContext(ctx, `SELECT data FROM vulns`)
	if err != nil {
		return err
	}
	var all []model.Vuln
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			rows.Close()
			return err
		}
		var v model.Vuln
		if json.Unmarshal([]byte(data), &v) == nil {
			all = append(all, v)
		}
	}
	rows.Close()
	for i := range all {
		if err := fn(&all[i]); err != nil {
			return err
		}
	}
	return nil
}

// CVEsForEnrichment returns CVE IDs active since t, for EPSS refresh.
func (s *Store) CVEsForEnrichment(ctx context.Context, since time.Time, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM vulns WHERE id LIKE 'CVE-%' AND activity >= ? ORDER BY activity DESC LIMIT ?`, since.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// Prune deletes items last seen before t.
func (s *Store) Prune(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM vulns WHERE activity < ? AND last_seen < ? AND matched = 0`, before.Unix(), before.Unix())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, _ = s.db.ExecContext(ctx, `DELETE FROM vulns_fts WHERE id NOT IN (SELECT id FROM vulns)`)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM aliases WHERE id NOT IN (SELECT id FROM vulns)`)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM seen_links WHERE at < ?`, before.Unix())
	return n, nil
}

// SourceState is the persisted status of a source.
type SourceState struct {
	Name         string    `json:"name"`
	LastRun      time.Time `json:"lastRun"`
	LastSuccess  time.Time `json:"lastSuccess"`
	LastError    string    `json:"lastError,omitempty"`
	LastItems    int       `json:"lastItems"`
	LastNew      int       `json:"lastNew"`
	TotalItems   int       `json:"totalItems"`
	DurationMS   int64     `json:"durationMs"`
	ETag         string    `json:"-"`
	LastModified string    `json:"-"`
	Cursor       string    `json:"-"`
}

func fromUnix(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0).UTC()
}

// GetSourceState returns the state of a source (zero value if never run).
func (s *Store) GetSourceState(ctx context.Context, name string) (SourceState, error) {
	st := SourceState{Name: name}
	var lr, ls int64
	err := s.db.QueryRowContext(ctx, `SELECT last_run,last_success,last_error,last_items,last_new,total_items,duration_ms,etag,last_modified,cursor FROM source_state WHERE name = ?`, name).
		Scan(&lr, &ls, &st.LastError, &st.LastItems, &st.LastNew, &st.TotalItems, &st.DurationMS, &st.ETag, &st.LastModified, &st.Cursor)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	st.LastRun, st.LastSuccess = fromUnix(lr), fromUnix(ls)
	return st, err
}

// PutSourceState saves a source state.
func (s *Store) PutSourceState(ctx context.Context, st SourceState) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO source_state(name,last_run,last_success,last_error,last_items,last_new,total_items,duration_ms,etag,last_modified,cursor)
VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET last_run=excluded.last_run,last_success=excluded.last_success,last_error=excluded.last_error,
last_items=excluded.last_items,last_new=excluded.last_new,total_items=excluded.total_items,duration_ms=excluded.duration_ms,etag=excluded.etag,
last_modified=excluded.last_modified,cursor=excluded.cursor`,
		st.Name, unix(st.LastRun), unix(st.LastSuccess), st.LastError, st.LastItems, st.LastNew, st.TotalItems, st.DurationMS, st.ETag, st.LastModified, st.Cursor)
	return err
}

// LinkSeen reports whether a fingerprint was already processed for source.
func (s *Store) LinkSeen(ctx context.Context, source, fp string) bool {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM seen_links WHERE source = ? AND url = ?`, source, fp).Scan(&n)
	return n > 0
}

// MarkLinks records processed fingerprints for source.
func (s *Store) MarkLinks(ctx context.Context, source string, fps []string) error {
	if len(fps) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().Unix()
	for _, fp := range fps {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO seen_links(source,url,at) VALUES(?,?,?)`, source, fp, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ForgetSource drops every fingerprint of a source so that it is fully re-read.
func (s *Store) ForgetSource(ctx context.Context, source string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM seen_links WHERE source = ?`, source)
	return err
}

// KV helpers for small persisted values (e.g. acknowledgements, cursors).
func (s *Store) GetKV(ctx context.Context, k string) (string, bool) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT v FROM kv WHERE k = ?`, k).Scan(&v)
	return v, err == nil
}

func (s *Store) PutKV(ctx context.Context, k, v string) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
	return err
}

// Row is a light projection used for statistics.
type Row struct {
	ID        string
	Severity  int
	Score     float64
	KEV       bool
	Exploited bool
	Matched   bool
	FirstSeen time.Time
	Activity  time.Time
	Vendors   []string
	Sources   []string
	Assets    []string
}

func splitPipes(s string) []string {
	s = strings.Trim(s, "|")
	if s == "" {
		return nil
	}
	return strings.Split(s, "|")
}

// Rows returns light rows first seen since t.
func (s *Store) Rows(ctx context.Context, since time.Time) ([]Row, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,severity_rank,score,kev,exploited,matched,first_seen,activity,vendors,sources,assets FROM vulns WHERE activity >= ?`, since.Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		var kev, ex, m int
		var fs, act int64
		var vendors, sources, assets string
		if err := rows.Scan(&r.ID, &r.Severity, &r.Score, &kev, &ex, &m, &fs, &act, &vendors, &sources, &assets); err != nil {
			return nil, err
		}
		r.KEV, r.Exploited, r.Matched = kev == 1, ex == 1, m == 1
		r.FirstSeen = time.Unix(fs, 0).UTC()
		r.Activity = time.Unix(act, 0).UTC()
		r.Vendors, r.Sources, r.Assets = splitPipes(vendors), splitPipes(sources), splitPipes(assets)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Count returns the total number of stored items.
func (s *Store) Count(ctx context.Context) int {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM vulns`).Scan(&n)
	return n
}

// TopN is a helper to rank a frequency map.
func TopN(m map[string]int, n int) []KV {
	out := make([]KV, 0, len(m))
	for k, v := range m {
		out = append(out, KV{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Key < out[j].Key
		}
		return out[i].Count > out[j].Count
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// KV is a key/count pair.
type KV struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}
