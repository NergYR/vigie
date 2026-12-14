// Package model holds the core data types shared by every Vigie component.
package model

import (
	"regexp"
	"sort"
	"strings"
	"time"
)

// Severity is a normalized severity level.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
	SevLow      Severity = "low"
	SevUnknown  Severity = "unknown"
)

// Rank returns a sortable rank for a severity (higher is worse).
func (s Severity) Rank() int {
	switch s {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	}
	return 0
}

// ParseSeverity normalizes free text ("CRITICAL", "Critique", "important"...) to a Severity.
func ParseSeverity(s string) Severity {
	s = strings.ToLower(strings.TrimSpace(s))
	switch {
	case s == "":
		return SevUnknown
	case strings.Contains(s, "crit"):
		return SevCritical
	case strings.Contains(s, "high"), strings.Contains(s, "élev"), strings.Contains(s, "elev"), strings.Contains(s, "important"), strings.Contains(s, "severe"):
		return SevHigh
	case strings.Contains(s, "med"), strings.Contains(s, "moder"), strings.Contains(s, "moyen"):
		return SevMedium
	case strings.Contains(s, "low"), strings.Contains(s, "faible"), strings.Contains(s, "bas"), strings.Contains(s, "info"):
		return SevLow
	}
	return SevUnknown
}

// SeverityFromCVSS maps a CVSS base score (v3/v4 scale) to a Severity.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9.0:
		return SevCritical
	case score >= 7.0:
		return SevHigh
	case score >= 4.0:
		return SevMedium
	case score > 0:
		return SevLow
	}
	return SevUnknown
}

// Product is an affected vendor/product pair.
type Product struct {
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product,omitempty"`
	// Versions is a free-text description of affected versions when known.
	Versions string `json:"versions,omitempty"`
	// Ecosystem/Package identify a software package (GHSA/OSV style).
	Ecosystem string `json:"ecosystem,omitempty"`
	Package   string `json:"package,omitempty"`
	CPE       string `json:"cpe,omitempty"`
}

// SourceRef records that a given source reported the vulnerability.
type SourceRef struct {
	Source   string    `json:"source"`
	URL      string    `json:"url,omitempty"`
	Title    string    `json:"title,omitempty"`
	SeenAt   time.Time `json:"seenAt"`
	Severity Severity  `json:"severity,omitempty"`
}

// Vuln is the canonical, merged representation of a vulnerability or advisory.
type Vuln struct {
	ID         string      `json:"id"`
	Aliases    []string    `json:"aliases,omitempty"`
	Title      string      `json:"title"`
	Summary    string      `json:"summary,omitempty"`
	Severity   Severity    `json:"severity"`
	CVSS       float64     `json:"cvss,omitempty"`
	CVSSVector string      `json:"cvssVector,omitempty"`
	EPSS       float64     `json:"epss,omitempty"`
	EPSSPct    float64     `json:"epssPercentile,omitempty"`
	KEV        bool        `json:"kev,omitempty"`
	Exploited  bool        `json:"exploited,omitempty"`
	Products   []Product   `json:"products,omitempty"`
	References []string    `json:"references,omitempty"`
	Sources    []SourceRef `json:"sources,omitempty"`
	Tags       []string    `json:"tags,omitempty"`
	Published  time.Time   `json:"published,omitempty"`
	Modified   time.Time   `json:"modified,omitempty"`
	FirstSeen  time.Time   `json:"firstSeen"`
	LastSeen   time.Time   `json:"lastSeen"`
	// SignalAt is the last escalation: became exploited/KEV, hit the
	// perimeter, severity raised. Wall screens show new OR escalated items.
	SignalAt time.Time `json:"signalAt,omitempty"`
	Matches  []Match   `json:"matches,omitempty"`
	Score    float64   `json:"score"`
	Acked    bool      `json:"acked,omitempty"`
	AckNote  string    `json:"ackNote,omitempty"`
}

// Match explains why a vulnerability concerns one of the user's assets.
type Match struct {
	Asset     string `json:"asset"`
	Component string `json:"component"`
	Reason    string `json:"reason"`
}

// CVERe extracts CVE identifiers from free text.
var CVERe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)

// ExtractCVEs returns the unique, upper-cased CVE IDs found in text.
func ExtractCVEs(texts ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range texts {
		for _, m := range CVERe.FindAllString(t, -1) {
			m = strings.ToUpper(m)
			if !seen[m] {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	return out
}

// IsCVE reports whether id is a CVE identifier.
func IsCVE(id string) bool { return CVERe.MatchString(id) && len(id) == len(CVERe.FindString(id)) }

// Merge folds other into v. Fields are merged so that the most informative and
// most severe data wins, while FirstSeen keeps the earliest sighting.
func (v *Vuln) Merge(o *Vuln) {
	if o == nil {
		return
	}
	if v.ID == "" {
		v.ID = o.ID
	}
	if better(o.Title, v.Title) {
		v.Title = o.Title
	}
	if len(o.Summary) > len(v.Summary) {
		v.Summary = o.Summary
	}
	if o.CVSS > v.CVSS {
		v.CVSS, v.CVSSVector = o.CVSS, o.CVSSVector
	}
	if o.Severity.Rank() > v.Severity.Rank() {
		v.Severity = o.Severity
	}
	if v.Severity == "" {
		v.Severity = SevUnknown
	}
	if o.EPSS > 0 {
		v.EPSS, v.EPSSPct = o.EPSS, o.EPSSPct
	}
	v.KEV = v.KEV || o.KEV
	v.Exploited = v.Exploited || o.Exploited || o.KEV
	v.Aliases = union(v.Aliases, o.Aliases)
	v.References = union(v.References, o.References)
	v.Tags = union(v.Tags, o.Tags)
	v.Products = mergeProducts(v.Products, o.Products)
	v.Sources = mergeSources(v.Sources, o.Sources)
	if !o.Published.IsZero() && (v.Published.IsZero() || o.Published.Before(v.Published)) {
		v.Published = o.Published
	}
	if o.Modified.After(v.Modified) {
		v.Modified = o.Modified
	}
	if !o.FirstSeen.IsZero() && (v.FirstSeen.IsZero() || o.FirstSeen.Before(v.FirstSeen)) {
		v.FirstSeen = o.FirstSeen
	}
	if o.LastSeen.After(v.LastSeen) {
		v.LastSeen = o.LastSeen
	}
	if o.SignalAt.After(v.SignalAt) {
		v.SignalAt = o.SignalAt
	}
}

// Activity is the most recent of FirstSeen and SignalAt.
func (v *Vuln) Activity() time.Time {
	if v.SignalAt.After(v.FirstSeen) {
		return v.SignalAt
	}
	return v.FirstSeen
}

// better decides whether title a is more useful than b. A bare CVE id is a poor title.
func better(a, b string) bool {
	if a == "" {
		return false
	}
	if b == "" || IsCVE(b) {
		return !IsCVE(a) || b == ""
	}
	return false
}

func union(a, b []string) []string {
	seen := make(map[string]bool, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, s := range append(append([]string{}, a...), b...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func mergeProducts(a, b []Product) []Product {
	key := func(p Product) string {
		return strings.ToLower(p.Vendor + "|" + p.Product + "|" + p.Ecosystem + "|" + p.Package + "|" + p.CPE)
	}
	seen := map[string]bool{}
	var out []Product
	for _, p := range append(append([]Product{}, a...), b...) {
		k := key(p)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, p)
	}
	return out
}

func mergeSources(a, b []SourceRef) []SourceRef {
	idx := map[string]int{}
	var out []SourceRef
	for _, s := range append(append([]SourceRef{}, a...), b...) {
		if i, ok := idx[s.Source]; ok {
			if !s.SeenAt.IsZero() && s.SeenAt.Before(out[i].SeenAt) {
				out[i].SeenAt = s.SeenAt
			}
			if out[i].URL == "" {
				out[i].URL = s.URL
			}
			continue
		}
		idx[s.Source] = len(out)
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].SeenAt.Before(out[j].SeenAt) })
	return out
}

// Normalize fills derived fields so that every Vuln is consistent.
func (v *Vuln) Normalize(now time.Time) {
	v.ID = strings.TrimSpace(v.ID)
	if IsCVE(v.ID) {
		v.ID = strings.ToUpper(v.ID)
	}
	if v.Severity == "" || v.Severity == SevUnknown {
		if v.CVSS > 0 {
			v.Severity = SeverityFromCVSS(v.CVSS)
		} else {
			v.Severity = SevUnknown
		}
	}
	if v.Title == "" {
		v.Title = v.ID
	}
	if len(v.Summary) > 4000 {
		v.Summary = v.Summary[:4000] + "…"
	}
	if v.FirstSeen.IsZero() {
		v.FirstSeen = now
	}
	if v.LastSeen.IsZero() {
		v.LastSeen = now
	}
	for i := range v.Sources {
		if v.Sources[i].SeenAt.IsZero() {
			v.Sources[i].SeenAt = now
		}
	}
	if v.KEV {
		v.Exploited = true
	}
	// An alias identical to the ID is noise.
	var al []string
	for _, a := range v.Aliases {
		if !strings.EqualFold(a, v.ID) {
			al = append(al, a)
		}
	}
	v.Aliases = al
}
