// Package match correlates vulnerabilities with the user's assets (their
// "perimeter") and computes a priority score.
package match

import (
	"regexp"
	"strings"
	"sync"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
)

// Matcher holds compiled asset definitions.
type Matcher struct {
	mu     sync.RWMutex
	assets []asset
}

type asset struct {
	name        string
	criticality string
	comps       []comp
}

type keyword struct {
	word string
	re   *regexp.Regexp
}

type comp struct {
	label     string
	vendor    string
	product   string
	version   string
	cpeVendor string
	cpeProd   string
	ecosystem string
	pkg       string
	keywords  []keyword
	mention   *regexp.Regexp // free-text fallback on product name
	strict    bool
}

// norm lower-cases and unifies separators so "Palo Alto Networks",
// "palo_alto_networks" and "paloaltonetworks" compare equal.
func norm(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	r := strings.NewReplacer(" ", "", "_", "", "-", "", ".", "")
	return r.Replace(s)
}

func wordRe(w string) *regexp.Regexp {
	w = strings.TrimSpace(w)
	if w == "" {
		return nil
	}
	return regexp.MustCompile(`(?i)(^|[^\pL\pN])` + regexp.QuoteMeta(w) + `($|[^\pL\pN])`)
}

// New compiles assets.
func New(assets []config.Asset) *Matcher {
	m := &Matcher{}
	m.Update(assets)
	return m
}

// Update replaces the asset definitions (hot reload, SBOM upload).
func (m *Matcher) Update(assets []config.Asset) {
	var out []asset
	for _, a := range assets {
		ca := asset{name: a.Name, criticality: a.Criticality}
		for _, c := range a.Components {
			ca.comps = append(ca.comps, compile(c))
		}
		out = append(out, ca)
	}
	m.mu.Lock()
	m.assets = out
	m.mu.Unlock()
}

// Criticality returns the configured criticality of an asset.
func (m *Matcher) Criticality(name string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, a := range m.assets {
		if a.name == name {
			return a.criticality
		}
	}
	return ""
}

func compile(c config.Component) comp {
	out := comp{vendor: norm(c.Vendor), product: norm(c.Product), version: strings.TrimSpace(c.Version), strict: c.Strict}
	if c.CPE != "" {
		parts := strings.Split(c.CPE, ":")
		if len(parts) >= 5 {
			out.cpeVendor, out.cpeProd = norm(parts[3]), norm(parts[4])
			if out.cpeProd == "*" {
				out.cpeProd = ""
			}
			if len(parts) >= 6 && out.version == "" && parts[5] != "*" && parts[5] != "-" {
				out.version = parts[5]
			}
		}
	}
	if c.Package != "" {
		eco, name, ver := ParsePackage(c.Package)
		out.ecosystem, out.pkg = eco, strings.ToLower(name)
		if out.version == "" {
			out.version = ver
		}
	}
	for _, k := range append(c.Keywords, c.Aliases...) {
		if re := wordRe(k); re != nil {
			out.keywords = append(out.keywords, keyword{k, re})
		}
	}
	name := c.Product
	if name == "" {
		name = c.Name
	}
	if name == "" && out.pkg != "" {
		name = lastElem(out.pkg)
	}
	if !c.Strict && len(name) >= 4 {
		out.mention = wordRe(name)
	}
	out.label = firstNonEmpty(c.Name, c.Product, c.Package, c.CPE, c.Vendor, strings.Join(c.Keywords, ","))
	return out
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}

func lastElem(s string) string {
	if i := strings.LastIndexAny(s, "/:"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// purl type -> GitHub advisory ecosystem.
var purlEco = map[string]string{
	"npm": "npm", "pypi": "pip", "maven": "maven", "golang": "go", "nuget": "nuget", "gem": "rubygems",
	"cargo": "rust", "composer": "composer", "hex": "erlang", "pub": "pub", "swift": "swift", "github": "actions",
}

// ParsePackage accepts "ecosystem:name[@version]", a purl, or a bare name.
func ParsePackage(s string) (eco, name, version string) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "pkg:") {
		s = strings.TrimPrefix(s, "pkg:")
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
		typ, rest, _ := strings.Cut(s, "/")
		if i := strings.LastIndex(rest, "@"); i > 0 {
			rest, version = rest[:i], rest[i+1:]
		}
		rest = strings.ReplaceAll(rest, "%40", "@")
		eco = purlEco[strings.ToLower(typ)]
		if eco == "" {
			eco = strings.ToLower(typ)
		}
		if eco == "maven" {
			rest = strings.Replace(rest, "/", ":", 1)
		}
		return eco, rest, version
	}
	if e, n, ok := strings.Cut(s, ":"); ok && !strings.Contains(e, "/") && !strings.Contains(e, ".") {
		eco, s = strings.ToLower(e), n
		if mapped, ok := purlEco[eco]; ok {
			eco = mapped
		}
	}
	if i := strings.LastIndex(s, "@"); i > 0 {
		s, version = s[:i], s[i+1:]
	}
	return eco, s, version
}

// Match returns the assets impacted by v.
func (m *Matcher) Match(v *model.Vuln) []model.Match {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []model.Match
	text := v.Title + "\n" + v.Summary
	for _, a := range m.assets {
		for _, c := range a.comps {
			if reason, ok := c.match(v, text); ok {
				out = append(out, model.Match{Asset: a.name, Component: c.label, Reason: reason})
				break // one match per asset is enough to light it up
			}
		}
	}
	return out
}

func (c comp) match(v *model.Vuln, text string) (string, bool) {
	structured := false
	// Several products can hit (vendor blog without versions, NVD with
	// ranges...): keep the most precise verdict. A "not affected" verdict
	// only wins when no product leaves the question open.
	best, bestRank := "", 0
	excluded := false // the product was identified and its version is not affected
	for _, p := range v.Products {
		pv, pp := norm(p.Vendor), norm(p.Product)
		pkg := strings.ToLower(p.Package)
		if pv != "" || pp != "" || pkg != "" {
			structured = true
		}
		hit, why := false, ""
		switch {
		case c.cpeVendor != "" && (p.CPE != "" || pv != ""):
			cv, cp := pv, pp
			if p.CPE != "" {
				a, b := cpeParts(p.CPE)
				cv, cp = norm(a), norm(b)
			}
			hit = cv == c.cpeVendor && (c.cpeProd == "" || cp == c.cpeProd)
			why = "cpe " + c.cpeVendor + ":" + c.cpeProd
		case c.pkg != "" && pkg != "":
			hit = pkg == c.pkg && (c.ecosystem == "" || p.Ecosystem == "" || c.ecosystem == strings.ToLower(p.Ecosystem))
			why = "package " + c.pkg
		case c.vendor != "" && c.product != "":
			hit = pv == c.vendor && (pp == c.product || strings.HasPrefix(pp, c.product))
			why = "product " + c.vendor + "/" + c.product
		case c.product != "":
			hit = pp == c.product || norm(lastElem(pkg)) == c.product
			why = "product " + c.product
		case c.vendor != "":
			hit = pv == c.vendor
			why = "vendor " + c.vendor
		}
		if !hit {
			continue
		}
		rank := 2 // matched, no version to check
		if c.version != "" {
			switch Affected(c.version, p.Versions, p.CPE) {
			case No:
				excluded = true
				continue
			case Yes:
				why += " (version " + c.version + " affected)"
				rank = 3
			default:
				why += " (version not verified)"
				rank = 1
			}
		}
		if rank > bestRank {
			best, bestRank = why, rank
		}
	}
	if bestRank > 0 {
		return best, true
	}
	// A structured "not affected" verdict is authoritative: keywords and the
	// free-text fallback must not light the asset up again.
	if excluded {
		return "", false
	}
	for _, k := range c.keywords {
		if k.re.MatchString(text) {
			return "keyword " + k.word, true
		}
	}
	// Free-text fallback, only while structured product data is missing
	// (fresh CVE not yet analysed, vendor blog post, news article).
	if !structured && c.mention != nil && c.mention.MatchString(text) {
		return "mentioned in text", true
	}
	return "", false
}

func cpeParts(cpe string) (string, string) {
	parts := strings.Split(cpe, ":")
	if len(parts) >= 5 {
		return parts[3], parts[4]
	}
	return "", ""
}
