package sources

import (
	"html"
	"regexp"
	"strconv"
	"strings"
	"time"

	xhtml "golang.org/x/net/html"

	"github.com/NergYR/vigie/internal/model"
)

var spaceRe = regexp.MustCompile(`[ \t\r\f\v]+`)
var nlRe = regexp.MustCompile(`\n{3,}`)

// HTMLToText converts an HTML fragment to readable plain text.
func HTMLToText(s string) string {
	if !strings.ContainsAny(s, "<&") {
		return cleanText(s)
	}
	if !strings.Contains(s, "<") {
		return cleanText(html.UnescapeString(s))
	}
	doc, err := xhtml.Parse(strings.NewReader(s))
	if err != nil {
		return cleanText(html.UnescapeString(s))
	}
	var b strings.Builder
	var walk func(n *xhtml.Node)
	walk = func(n *xhtml.Node) {
		if n.Type == xhtml.ElementNode {
			switch n.Data {
			case "script", "style", "noscript", "svg", "nav", "footer", "header":
				return
			case "br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "table", "ul", "ol":
				b.WriteByte('\n')
			}
		}
		if n.Type == xhtml.TextNode {
			b.WriteString(n.Data)
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
		if n.Type == xhtml.ElementNode {
			switch n.Data {
			case "p", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "td", "th":
				b.WriteByte('\n')
			}
		}
	}
	walk(doc)
	return cleanText(b.String())
}

func cleanText(s string) string {
	s = spaceRe.ReplaceAllString(s, " ")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimSpace(lines[i])
	}
	s = strings.Join(lines, "\n")
	s = nlRe.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}

// Truncate shortens s to n runes on a word boundary.
func Truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	cut := string(r[:n])
	if i := strings.LastIndexAny(cut, " \n"); i > n/2 {
		cut = cut[:i]
	}
	return cut + "…"
}

var dateLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	time.RFC1123Z,
	time.RFC1123,
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 MST",
	"Mon, 02 Jan 2006 15:04:05 -0700",
	"Mon, 02 Jan 2006 15:04 -0700",
	"02 Jan 2006 15:04:05 -0700",
	"2006-01-02T15:04:05.000",
	"2006-01-02T15:04:05",
	"2006-01-02T15:04:05Z0700",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02",
	"Jan 2, 2006, 3:04:05 PM",
	"Jan 2, 2006 3:04:05 PM",
	"January 2, 2006",
	"Jan 2, 2006",
	"2 January 2006",
	"02 January 2006",
	"2 Jan 2006",
	"02/01/2006",
	"2006/01/02",
}

var frMonths = strings.NewReplacer(
	"janvier", "January", "février", "February", "fevrier", "February", "mars", "March", "avril", "April",
	"mai", "May", "juin", "June", "juillet", "July", "août", "August", "aout", "August",
	"septembre", "September", "octobre", "October", "novembre", "November", "décembre", "December", "decembre", "December",
)

// ParseDate parses the many date formats found in feeds. Zero time if unknown.
func ParseDate(s string, extra ...string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 1e9 {
		if n > 1e12 {
			n /= 1000
		}
		return time.Unix(n, 0).UTC()
	}
	s2 := frMonths.Replace(strings.ToLower(s))
	for _, cand := range []string{s, s2, strings.Title(s2)} { //nolint:staticcheck // simple ASCII title-casing is enough here
		for _, l := range append(extra, dateLayouts...) {
			if t, err := time.Parse(l, cand); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}

var (
	exploitedRe = regexp.MustCompile(`(?i)(actively exploited|exploited in the wild|in[- ]the[- ]wild|zero[- ]day|0[- ]day|under active exploitation|known to be exploited|aware of (an )?exploit|exploitation (active|avérée|constatée)|activement exploitée|est exploitée|exploitée? dans la nature)`)
	sevLabelRe  = regexp.MustCompile(`(?i)\b(?:severity|sévérité|severite|criticité|criticite|risk|risque|impact rating|cvss severity)\s*(?:level|rating)?\s*[:\-–]?\s*(critical|critique|high|haute|élevée?|elevee?|important|medium|moderate|moyenne?|modérée?|low|faible|basse)\b`)
	cvssRe      = regexp.MustCompile(`(?i)\bCVSS\s*(?:v?[234](?:\.\d)?)?\s*(?:base)?\s*(?:score)?\s*(?:of|:|=|-)?\s*(\d{1,2}\.\d)\b`)
)

// TextSignals extracts severity and exploitation hints from free text.
type TextSignals struct {
	Severity  model.Severity
	CVSS      float64
	Exploited bool
}

// Analyze looks for severity labels, CVSS scores and exploitation wording.
func Analyze(text string, custom map[string][]string) TextSignals {
	var s TextSignals
	s.Severity = model.SevUnknown
	if exploitedRe.MatchString(text) {
		s.Exploited = true
	}
	for _, m := range cvssRe.FindAllStringSubmatch(text, -1) {
		if f, err := strconv.ParseFloat(m[1], 64); err == nil && f <= 10 && f > s.CVSS {
			s.CVSS = f
		}
	}
	for _, m := range sevLabelRe.FindAllStringSubmatch(text, -1) {
		if sv := model.ParseSeverity(m[1]); sv.Rank() > s.Severity.Rank() {
			s.Severity = sv
		}
	}
	if s.CVSS > 0 {
		if sv := model.SeverityFromCVSS(s.CVSS); sv.Rank() > s.Severity.Rank() {
			s.Severity = sv
		}
	}
	lower := strings.ToLower(text)
	for sev, words := range custom {
		sv := model.ParseSeverity(sev)
		if sev == "exploited" {
			for _, w := range words {
				if strings.Contains(lower, strings.ToLower(w)) {
					s.Exploited = true
				}
			}
			continue
		}
		for _, w := range words {
			if strings.Contains(lower, strings.ToLower(w)) && sv.Rank() > s.Severity.Rank() {
				s.Severity = sv
			}
		}
	}
	return s
}

// containsAny reports whether text contains any of the words (case-insensitive).
func containsAny(text string, words []string) bool {
	lower := strings.ToLower(text)
	for _, w := range words {
		if strings.Contains(lower, strings.ToLower(w)) {
			return true
		}
	}
	return false
}
