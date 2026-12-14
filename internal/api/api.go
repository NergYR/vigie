// Package api exposes the REST API, the live stream, outgoing feeds and the
// embedded web UI.
package api

import (
	"context"
	"crypto/subtle"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/engine"
	"github.com/NergYR/vigie/internal/model"
	"github.com/NergYR/vigie/internal/store"
)

// Server is the HTTP layer.
type Server struct {
	E       *engine.Engine
	Static  fs.FS
	Version string
	Log     *slog.Logger
}

// Handler builds the HTTP router.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /metrics", s.metrics)

	mux.HandleFunc("GET /api/v1/vulns", s.read(s.listVulns))
	mux.HandleFunc("GET /api/v1/vulns/{id}", s.read(s.getVuln))
	mux.HandleFunc("POST /api/v1/vulns/{id}/ack", s.admin(s.ackVuln))
	mux.HandleFunc("GET /api/v1/stats", s.read(s.stats))
	mux.HandleFunc("GET /api/v1/sources", s.read(s.listSources))
	mux.HandleFunc("POST /api/v1/sources/{name}/run", s.admin(s.runSource))
	mux.HandleFunc("GET /api/v1/assets", s.read(s.listAssets))
	mux.HandleFunc("POST /api/v1/assets/{name}/sbom", s.admin(s.uploadSBOM))
	mux.HandleFunc("GET /api/v1/notifiers", s.read(s.listNotifiers))
	mux.HandleFunc("POST /api/v1/notifiers/{name}/test", s.admin(s.testNotifier))
	mux.HandleFunc("POST /api/v1/reload", s.admin(s.reload))
	mux.HandleFunc("GET /api/v1/ui", s.read(s.ui))
	mux.HandleFunc("GET /api/v1/stream", s.read(s.stream))
	mux.HandleFunc("GET /api/v1/export.csv", s.read(s.exportCSV))
	mux.HandleFunc("GET /feed.atom", s.read(s.atom))
	mux.HandleFunc("GET /custom.css", s.customCSS)
	mux.Handle("GET /", s.static())
	return s.middleware(mux)
}

// ---------------------------------------------------------------------------
// middleware & auth
// ---------------------------------------------------------------------------

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'self'")
		cfg := s.E.Config()
		if origin := r.Header.Get("Origin"); origin != "" {
			for _, o := range cfg.Server.CORSOrigins {
				if o == "*" || o == origin {
					h.Set("Access-Control-Allow-Origin", origin)
					h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
					h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
					h.Add("Vary", "Origin")
				}
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		start := time.Now()
		next.ServeHTTP(w, r)
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/v1/stream" {
			s.Log.Debug("http", "method", r.Method, "path", r.URL.Path, "ms", time.Since(start).Milliseconds())
		}
	})
}

func tokenFrom(r *http.Request) string {
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		return strings.TrimPrefix(a, "Bearer ")
	}
	if t := r.Header.Get("X-Vigie-Token"); t != "" {
		return t
	}
	if t := r.URL.Query().Get("token"); t != "" {
		return t
	}
	if c, err := r.Cookie("vigie_token"); err == nil {
		return c.Value
	}
	return ""
}

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func (s *Server) readAllowed(r *http.Request) bool {
	auth := s.E.Config().Server.Auth
	if auth.ReadToken == "" {
		return true
	}
	t := tokenFrom(r)
	return t != "" && (eq(t, auth.ReadToken) || (auth.AdminToken != "" && eq(t, auth.AdminToken)))
}

func isLoopback(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback() && r.Header.Get("X-Forwarded-For") == ""
}

func (s *Server) adminAllowed(r *http.Request) bool {
	auth := s.E.Config().Server.Auth
	if auth.AdminToken == "" {
		return isLoopback(r) // no token configured: local administration only
	}
	t := tokenFrom(r)
	return t != "" && eq(t, auth.AdminToken)
}

func (s *Server) read(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.readAllowed(r) {
			writeErr(w, http.StatusUnauthorized, errors.New("token required"))
			return
		}
		h(w, r)
	}
}

func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.adminAllowed(r) {
			writeErr(w, http.StatusForbidden, errors.New("admin token required (server.auth.adminToken)"))
			return
		}
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------

func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.E.Store.Ping(ctx); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err)
		return
	}
	w.Write([]byte("ready"))
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	s.E.Metrics.Set("vigie_sse_clients", float64(s.E.Hub.Count()))
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	s.E.Metrics.Write(w)
}

// ParseDuration accepts Go durations plus "d" and "w" suffixes.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	mult := time.Duration(0)
	switch {
	case strings.HasSuffix(s, "d"):
		mult = 24 * time.Hour
	case strings.HasSuffix(s, "w"):
		mult = 7 * 24 * time.Hour
	}
	if mult > 0 {
		n, err := strconv.ParseFloat(s[:len(s)-1], 64)
		if err != nil {
			return 0, err
		}
		return time.Duration(n * float64(mult)), nil
	}
	return time.ParseDuration(s)
}

func boolParam(r *http.Request, k string) bool {
	v := r.URL.Query().Get(k)
	return v == "1" || v == "true" || v == "yes"
}

func queryFrom(r *http.Request) (store.Query, error) {
	p := r.URL.Query()
	q := store.Query{
		Text:        p.Get("q"),
		MinSeverity: model.ParseSeverity(p.Get("minSeverity")),
		Vendor:      p.Get("vendor"),
		Source:      p.Get("source"),
		Asset:       p.Get("asset"),
		MatchedOnly: boolParam(r, "matched"),
		KEVOnly:     boolParam(r, "kev"),
		Exploited:   boolParam(r, "exploited"),
		HideAcked:   boolParam(r, "hideAcked"),
		Sort:        p.Get("sort"),
	}
	if sv := p.Get("severity"); sv != "" {
		q.Severities = engine.SeverityList(strings.Split(sv, ","))
	}
	q.MinScore, _ = strconv.ParseFloat(p.Get("minScore"), 64)
	q.MinEPSS, _ = strconv.ParseFloat(p.Get("minEpss"), 64)
	q.Limit, _ = strconv.Atoi(p.Get("limit"))
	q.Offset, _ = strconv.Atoi(p.Get("offset"))
	if since := p.Get("since"); since != "" {
		if t, err := time.Parse(time.RFC3339, since); err == nil {
			q.Since = t
		} else {
			d, err := ParseDuration(since)
			if err != nil {
				return q, fmt.Errorf("invalid since: %w", err)
			}
			q.Since = time.Now().Add(-d)
		}
		if boolParam(r, "new") {
			q.NewSince, q.Since = q.Since, time.Time{}
		}
	}
	return q, nil
}

func (s *Server) listVulns(w http.ResponseWriter, r *http.Request) {
	q, err := queryFrom(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	items, total, err := s.E.Store.Search(r.Context(), q)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "items": items, "limit": q.Limit, "offset": q.Offset})
}

func (s *Server) getVuln(w http.ResponseWriter, r *http.Request) {
	v, err := s.E.Store.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) ackVuln(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Acked *bool  `json:"acked"`
		Note  string `json:"note"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body)
	acked := body.Acked == nil || *body.Acked
	v, err := s.E.Ack(r.Context(), r.PathValue("id"), acked, body.Note)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, err)
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	win, err := ParseDuration(r.URL.Query().Get("window"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if win <= 0 {
		win = 24 * time.Hour
	}
	if win > 366*24*time.Hour {
		win = 366 * 24 * time.Hour
	}
	st, err := s.E.Stats(r.Context(), win)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) listSources(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.E.Sources(r.Context()))
}

func (s *Server) runSource(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !s.sourceExists(name) {
		writeErr(w, http.StatusNotFound, fmt.Errorf("unknown source %q", name))
		return
	}
	if s.E.IsRunning(name) {
		writeErr(w, http.StatusConflict, engine.ErrRunning)
		return
	}
	go func() {
		if err := s.E.RunSource(context.Background(), name); err != nil {
			s.Log.Warn("manual run", "source", name, "err", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}

func (s *Server) sourceExists(name string) bool {
	for _, sc := range s.E.Config().Sources {
		if sc.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	assets := s.E.EffectiveAssets(r.Context())
	type out struct {
		config.Asset
		ComponentCount int `json:"componentCount"`
	}
	res := make([]out, 0, len(assets))
	for _, a := range assets {
		n := len(a.Components)
		if n > 200 { // keep payload small for huge SBOMs
			a.Components = a.Components[:200]
		}
		res = append(res, out{a, n})
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) uploadSBOM(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, 50<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	n, err := s.E.UploadSBOM(r.Context(), r.PathValue("name"), data)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"asset": r.PathValue("name"), "components": n})
}

func (s *Server) listNotifiers(w http.ResponseWriter, r *http.Request) {
	type out struct {
		Name    string        `json:"name"`
		Type    string        `json:"type"`
		Enabled bool          `json:"enabled"`
		Filter  config.Filter `json:"filter"`
	}
	var res []out
	for _, n := range s.E.Notify.Notifiers() {
		res = append(res, out{n.Name, n.Type, n.IsEnabled(), n.Filter})
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) testNotifier(w http.ResponseWriter, r *http.Request) {
	if err := s.E.Notify.Test(r.Context(), r.PathValue("name")); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}

func (s *Server) reload(w http.ResponseWriter, r *http.Request) {
	if err := s.E.Reload(r.Context()); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

func (s *Server) ui(w http.ResponseWriter, r *http.Request) {
	cfg := s.E.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"version": s.Version,
		"ui":      cfg.UI,
		"scoring": cfg.Scoring,
		"admin":   s.adminAllowed(r),
		"started": s.E.Started,
		"sources": len(cfg.Sources),
		"assets":  len(s.E.EffectiveAssets(r.Context())),
	})
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, errors.New("streaming unsupported"))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no") // nginx ingress: do not buffer
	ch, cancel := s.E.Hub.Subscribe()
	defer cancel()
	fmt.Fprintf(w, "retry: 5000\nevent: hello\ndata: {\"version\":%q}\n\n", s.Version)
	fl.Flush()
	ping := time.NewTicker(25 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case u, ok := <-ch:
			if !ok {
				return
			}
			b, _ := json.Marshal(u)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", u.Kind, b)
			fl.Flush()
		}
	}
}

func (s *Server) exportCSV(w http.ResponseWriter, r *http.Request) {
	q, err := queryFrom(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if r.URL.Query().Get("limit") == "" {
		q.Limit = 1000
	}
	items, _, err := s.E.Store.Search(r.Context(), q)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vigie-export.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "title", "severity", "cvss", "epss", "kev", "exploited", "score", "assets", "vendors", "published", "first_seen", "sources", "url"})
	for _, v := range items {
		var assets, vendors, srcs []string
		for _, m := range v.Matches {
			assets = append(assets, m.Asset)
		}
		for _, p := range v.Products {
			if p.Vendor != "" {
				vendors = append(vendors, p.Vendor)
			}
		}
		url := ""
		for _, sr := range v.Sources {
			srcs = append(srcs, sr.Source)
			if url == "" {
				url = sr.URL
			}
		}
		pub := ""
		if !v.Published.IsZero() {
			pub = v.Published.Format(time.RFC3339)
		}
		_ = cw.Write([]string{v.ID, csvSafe(v.Title), string(v.Severity), fmt.Sprintf("%.1f", v.CVSS), fmt.Sprintf("%.4f", v.EPSS),
			strconv.FormatBool(v.KEV), strconv.FormatBool(v.Exploited), fmt.Sprintf("%.1f", v.Score),
			strings.Join(assets, ";"), csvSafe(strings.Join(uniq(vendors), ";")), pub, v.FirstSeen.Format(time.RFC3339), strings.Join(srcs, ";"), url})
	}
	cw.Flush()
}

// csvSafe neutralizes spreadsheet formula injection.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func uniq(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// atom re-exports any filtered view as an Atom feed, so Vigie can feed
// other tools (RSS readers, SOAR, another Vigie...).
func (s *Server) atom(w http.ResponseWriter, r *http.Request) {
	q, err := queryFrom(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if q.Sort == "" {
		q.Sort = "recent"
	}
	if q.Limit == 0 {
		q.Limit = 100
	}
	items, _, err := s.E.Store.Search(r.Context(), q)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	cfg := s.E.Config()
	base := strings.TrimSuffix(cfg.Server.BaseURL, "/")
	type link struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr,omitempty"`
	}
	type entry struct {
		Title   string `xml:"title"`
		ID      string `xml:"id"`
		Updated string `xml:"updated"`
		Link    link   `xml:"link"`
		Summary string `xml:"summary"`
		Cat     []struct {
			Term string `xml:"term,attr"`
		} `xml:"category"`
	}
	type feed struct {
		XMLName xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
		Title   string   `xml:"title"`
		ID      string   `xml:"id"`
		Updated string   `xml:"updated"`
		Entries []entry  `xml:"entry"`
	}
	f := feed{Title: cfg.UI.Title + " — " + r.URL.RawQuery, ID: "urn:vigie:" + r.URL.RawQuery, Updated: time.Now().UTC().Format(time.RFC3339)}
	for _, v := range items {
		href := base + "/#/vuln/" + v.ID
		if base == "" && len(v.Sources) > 0 {
			href = v.Sources[0].URL
		}
		e := entry{
			Title:   fmt.Sprintf("[%s] %s — %s", strings.ToUpper(string(v.Severity)), v.ID, v.Title),
			ID:      "urn:vigie:" + v.ID,
			Updated: v.Activity().UTC().Format(time.RFC3339),
			Link:    link{Href: href},
			Summary: v.Summary,
		}
		e.Cat = append(e.Cat, struct {
			Term string `xml:"term,attr"`
		}{string(v.Severity)})
		f.Entries = append(f.Entries, e)
	}
	w.Header().Set("Content-Type", "application/atom+xml; charset=utf-8")
	io.WriteString(w, xml.Header)
	_ = xml.NewEncoder(w).Encode(f)
}

var cssKey = strings.NewReplacer("{", "", "}", "", ";", "", "<", "", ">", "")

// customCSS turns ui.colors / ui.font / ui.customCSS into a stylesheet.
func (s *Server) customCSS(w http.ResponseWriter, r *http.Request) {
	ui := s.E.Config().UI
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	var b strings.Builder
	b.WriteString(":root{")
	for k, v := range ui.Colors {
		fmt.Fprintf(&b, "--%s:%s;", cssKey.Replace(k), cssKey.Replace(v))
	}
	if ui.Font != "" {
		fmt.Fprintf(&b, "--font:%s;", cssKey.Replace(ui.Font))
	}
	b.WriteString("}\n")
	b.WriteString(ui.CustomCSS)
	io.WriteString(w, b.String())
}

func (s *Server) static() http.Handler {
	fsrv := http.FileServer(http.FS(s.Static))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/index.html" || r.URL.Path == "/wall" {
			if t := r.URL.Query().Get("token"); t != "" && s.readAllowed(r) {
				http.SetCookie(w, &http.Cookie{Name: "vigie_token", Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 365 * 24 * 3600})
			}
			w.Header().Set("Cache-Control", "no-cache")
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/"
			fsrv.ServeHTTP(w, r2)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fsrv.ServeHTTP(w, r)
	})
}
