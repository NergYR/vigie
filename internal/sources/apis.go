package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/NergYR/vigie/internal/model"
)

// ---------------------------------------------------------------------------
// CISA Known Exploited Vulnerabilities
// ---------------------------------------------------------------------------

// KEV ingests the CISA KEV catalog. Entries are exploited in the wild by definition.
type KEV struct{}

type kevCatalog struct {
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
		RequiredAction    string `json:"requiredAction"`
		DueDate           string `json:"dueDate"`
		Ransomware        string `json:"knownRansomwareCampaignUse"`
		Notes             string `json:"notes"`
	} `json:"vulnerabilities"`
}

// Fetch implements Source.
func (k *KEV) Fetch(ctx context.Context, env *Env) ([]*model.Vuln, error) {
	resp, err := env.getConditional(ctx, env.Cfg.URL, env.Cfg.Headers)
	if err != nil || resp.NotModified {
		return nil, err
	}
	var cat kevCatalog
	if err := json.Unmarshal(resp.Body, &cat); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var out []*model.Vuln
	for _, e := range cat.Vulnerabilities {
		added := ParseDate(e.DateAdded)
		v := &model.Vuln{
			ID:        strings.ToUpper(e.CVEID),
			Title:     e.VulnerabilityName,
			Summary:   e.ShortDescription,
			KEV:       true,
			Exploited: true,
			Products:  []model.Product{{Vendor: strings.ToLower(e.VendorProject), Product: strings.ToLower(e.Product)}},
			// A KEV addition is news on the day it is added: anchor the
			// sighting on that date, not on the time Vigie first polled.
			FirstSeen: added,
			Sources:   []model.SourceRef{env.ref("https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext="+e.CVEID, e.VulnerabilityName, model.SevCritical)},
			Tags:      []string{"kev"},
		}
		// dateAdded has a day granularity: for a same-day addition, "now" is
		// more honest than midnight (which would beat a vendor blog seen at
		// 18:00 in the "who reported first" ranking).
		if v.FirstSeen.IsZero() || env.Now.Sub(v.FirstSeen) < 24*time.Hour {
			v.FirstSeen = env.Now
		}
		v.Sources[0].SeenAt = v.FirstSeen
		if strings.EqualFold(e.Ransomware, "Known") {
			v.Tags = append(v.Tags, "ransomware")
		}
		if e.DueDate != "" {
			v.Tags = append(v.Tags, "kev-due:"+e.DueDate)
		}
		out = append(out, v)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// GitHub Security Advisories (global database)
// ---------------------------------------------------------------------------

// GHSA ingests the GitHub Advisory Database (REST API).
type GHSA struct{}

type ghsaAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	HTMLURL     string `json:"html_url"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	CVSS        struct {
		Score  float64 `json:"score"`
		Vector string  `json:"vector_string"`
	} `json:"cvss"`
	CVSSSeverities struct {
		V3 struct {
			Score  float64 `json:"score"`
			Vector string  `json:"vector_string"`
		} `json:"cvss_v3"`
		V4 struct {
			Score  float64 `json:"score"`
			Vector string  `json:"vector_string"`
		} `json:"cvss_v4"`
	} `json:"cvss_severities"`
	EPSS *struct {
		Percentage float64 `json:"percentage"`
		Percentile float64 `json:"percentile"`
	} `json:"epss"`
	References      []string `json:"references"`
	PublishedAt     string   `json:"published_at"`
	UpdatedAt       string   `json:"updated_at"`
	WithdrawnAt     *string  `json:"withdrawn_at"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableVersionRange string `json:"vulnerable_version_range"`
		FirstPatchedVersion    any    `json:"first_patched_version"`
	} `json:"vulnerabilities"`
	CWEs []struct {
		CWEID string `json:"cwe_id"`
	} `json:"cwes"`
}

var linkNextRe = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// Fetch implements Source.
func (g *GHSA) Fetch(ctx context.Context, env *Env) ([]*model.Vuln, error) {
	u := env.Cfg.URL
	if u == "" {
		u = "https://api.github.com/advisories?type=reviewed&sort=updated&direction=desc&per_page=100"
	}
	headers := map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	for k, v := range env.Cfg.Headers {
		headers[k] = v
	}
	if env.Cfg.APIKey != "" {
		headers["Authorization"] = "Bearer " + env.Cfg.APIKey
	}
	since := env.Since()
	var out []*model.Vuln
	for page := 0; page < 20 && u != ""; page++ {
		resp, err := env.HTTP.Get(ctx, u, headers, "", "")
		if err != nil {
			return out, err
		}
		var list []ghsaAdvisory
		if err := json.Unmarshal(resp.Body, &list); err != nil {
			return out, fmt.Errorf("decode: %w", err)
		}
		stop := false
		for _, a := range list {
			upd := ParseDate(a.UpdatedAt)
			if !upd.IsZero() && upd.Before(since) {
				stop = true
				break
			}
			if a.WithdrawnAt != nil {
				continue
			}
			out = append(out, convertGHSA(a, env))
		}
		if stop || len(list) == 0 {
			break
		}
		u = ""
		if m := linkNextRe.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
			u = m[1]
		}
	}
	env.State.Cursor = env.Now.UTC().Format(time.RFC3339)
	return env.Filter(out), nil
}

func convertGHSA(a ghsaAdvisory, env *Env) *model.Vuln {
	v := &model.Vuln{ID: a.GHSAID, Title: a.Summary, Summary: Truncate(a.Description, 2500)}
	if a.CVEID != "" {
		v.ID = strings.ToUpper(a.CVEID)
		v.Aliases = []string{a.GHSAID}
	}
	v.Severity = model.ParseSeverity(a.Severity)
	switch {
	case a.CVSSSeverities.V4.Score > 0:
		v.CVSS, v.CVSSVector = a.CVSSSeverities.V4.Score, a.CVSSSeverities.V4.Vector
	case a.CVSSSeverities.V3.Score > 0:
		v.CVSS, v.CVSSVector = a.CVSSSeverities.V3.Score, a.CVSSSeverities.V3.Vector
	default:
		v.CVSS, v.CVSSVector = a.CVSS.Score, a.CVSS.Vector
	}
	if a.EPSS != nil && a.EPSS.Percentage > 0 {
		v.EPSS, v.EPSSPct = a.EPSS.Percentage, a.EPSS.Percentile
	}
	v.Published = ParseDate(a.PublishedAt)
	v.Modified = ParseDate(a.UpdatedAt)
	for _, p := range a.Vulnerabilities {
		v.Products = append(v.Products, model.Product{
			Ecosystem: strings.ToLower(p.Package.Ecosystem),
			Package:   p.Package.Name,
			Product:   lastPathElem(p.Package.Name),
			Versions:  p.VulnerableVersionRange,
		})
	}
	for _, c := range a.CWEs {
		v.Tags = append(v.Tags, c.CWEID)
	}
	if len(a.References) > 25 {
		a.References = a.References[:25]
	}
	v.References = a.References
	v.Sources = []model.SourceRef{env.ref(a.HTMLURL, a.Summary, v.Severity)}
	return v
}

func lastPathElem(s string) string {
	s = strings.TrimSuffix(s, "/")
	if i := strings.LastIndexAny(s, "/:"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// ---------------------------------------------------------------------------
// ENISA European Vulnerability Database
// ---------------------------------------------------------------------------

// EUVD ingests the ENISA EU Vulnerability Database API. It is valuable because
// it carries CNA vendor/product data immediately, before NVD analysis.
type EUVD struct{}

var euvdLayouts = []string{"Jan 2, 2006, 3:04:05 PM", "Jan 2, 2006, 3:04:05 PM", "Jan 2, 2006 3:04:05 PM"}

// Fetch implements Source.
func (e *EUVD) Fetch(ctx context.Context, env *Env) ([]*model.Vuln, error) {
	resp, err := env.getConditional(ctx, env.Cfg.URL, env.Cfg.Headers)
	if err != nil || resp.NotModified {
		return nil, err
	}
	var doc any
	if err := json.Unmarshal(resp.Body, &doc); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	var items []any
	switch t := doc.(type) {
	case []any:
		items = t
	case map[string]any:
		for _, k := range []string{"items", "content", "data", "results"} {
			if arr, ok := t[k].([]any); ok {
				items = arr
				break
			}
		}
	}
	exploitedFeed := strings.Contains(env.Cfg.URL, "exploited")
	var out []*model.Vuln
	for _, it := range items {
		euvdID := jstr(it, "id")
		if euvdID == "" {
			continue
		}
		aliases := splitLines(jstr(it, "aliases"))
		cves := model.ExtractCVEs(append(aliases, euvdID)...)
		v := &model.Vuln{ID: euvdID, Summary: jstr(it, "description")}
		if len(cves) > 0 {
			v.ID = cves[0]
			v.Aliases = append([]string{euvdID}, cves[1:]...)
		}
		for _, a := range aliases {
			if strings.HasPrefix(a, "GHSA-") {
				v.Aliases = append(v.Aliases, a)
			}
		}
		v.CVSS = jfloat(it, "baseScore")
		v.CVSSVector = jstr(it, "baseScoreVector")
		v.Severity = model.SeverityFromCVSS(v.CVSS)
		if epss := jfloat(it, "epss"); epss > 0 {
			if epss > 1 { // EUVD expresses EPSS as a percentage
				epss /= 100
			}
			v.EPSS = epss
		}
		v.Published = ParseDate(jstr(it, "datePublished"), euvdLayouts...)
		v.Modified = ParseDate(jstr(it, "dateUpdated"), euvdLayouts...)
		vendors := JSONPath(it, "enisaIdVendor.vendor.name")
		products := JSONPath(it, "enisaIdProduct")
		vendor := ""
		if len(vendors) > 0 {
			vendor = strings.ToLower(toString(vendors[0]))
		}
		for _, p := range products {
			name := jstr(p, "product.name")
			if name == "" {
				continue
			}
			v.Products = append(v.Products, model.Product{Vendor: vendor, Product: strings.ToLower(name), Versions: jstr(p, "product_version")})
			if len(v.Products) >= 30 {
				break
			}
		}
		if len(v.Products) == 0 && vendor != "" {
			v.Products = []model.Product{{Vendor: vendor}}
		}
		refs := splitLines(jstr(it, "references"))
		if len(refs) > 25 {
			refs = refs[:25]
		}
		v.References = refs
		if exploitedFeed || jstr(it, "exploitedSince") != "" {
			v.Exploited = true
		}
		v.Sources = []model.SourceRef{env.ref("https://euvd.enisa.europa.eu/vulnerability/"+euvdID, "", v.Severity)}
		out = append(out, v)
	}
	return env.Filter(out), nil
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == ',' }) {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}
