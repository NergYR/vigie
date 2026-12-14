package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/NergYR/vigie/internal/model"
)

// NVD ingests the NIST National Vulnerability Database (CVE API 2.0),
// incrementally on lastModified dates.
type NVD struct{}

const nvdDefaultURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVSS struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []nvdCVSS `json:"cvssMetricV40"`
		V31 []nvdCVSS `json:"cvssMetricV31"`
		V30 []nvdCVSS `json:"cvssMetricV30"`
		V2  []nvdCVSS `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []struct {
				Vulnerable            bool   `json:"vulnerable"`
				Criteria              string `json:"criteria"`
				VersionStartIncluding string `json:"versionStartIncluding"`
				VersionStartExcluding string `json:"versionStartExcluding"`
				VersionEndIncluding   string `json:"versionEndIncluding"`
				VersionEndExcluding   string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
	CISAExploitAdd        string `json:"cisaExploitAdd"`
	CISAVulnerabilityName string `json:"cisaVulnerabilityName"`
}

const nvdTime = "2006-01-02T15:04:05.000"

// Fetch implements Source.
func (n *NVD) Fetch(ctx context.Context, env *Env) ([]*model.Vuln, error) {
	base := env.Cfg.URL
	if base == "" {
		base = nvdDefaultURL
	}
	since := env.Since()
	end := env.Now
	if end.Sub(since) > 119*24*time.Hour { // API limit: 120 days per window
		since = end.Add(-119 * 24 * time.Hour)
	}
	headers := map[string]string{}
	for k, v := range env.Cfg.Headers {
		headers[k] = v
	}
	if env.Cfg.APIKey != "" {
		headers["apiKey"] = env.Cfg.APIKey
	}
	var out []*model.Vuln
	start := 0
	for page := 0; page < 50; page++ {
		q := url.Values{}
		q.Set("lastModStartDate", since.UTC().Format(nvdTime)+"Z")
		q.Set("lastModEndDate", end.UTC().Format(nvdTime)+"Z")
		q.Set("startIndex", fmt.Sprint(start))
		q.Set("resultsPerPage", "2000")
		resp, err := env.HTTP.Get(ctx, base+"?"+q.Encode(), headers, "", "")
		if err != nil {
			return out, err
		}
		var r nvdResponse
		if err := json.Unmarshal(resp.Body, &r); err != nil {
			return out, fmt.Errorf("decode: %w", err)
		}
		for _, w := range r.Vulnerabilities {
			if v := convertNVD(w.CVE, env); v != nil {
				out = append(out, v)
			}
		}
		start += len(r.Vulnerabilities)
		if len(r.Vulnerabilities) == 0 || start >= r.TotalResults {
			break
		}
		// Public rate limit: 5 requests / 30 s without key, 50 with.
		wait := 6 * time.Second
		if env.Cfg.APIKey != "" {
			wait = 700 * time.Millisecond
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(wait):
		}
	}
	env.State.Cursor = end.UTC().Format(time.RFC3339)
	return env.Filter(out), nil
}

func bestCVSS(lists ...[]nvdCVSS) (float64, string, string) {
	for _, l := range lists {
		var pick *nvdCVSS
		for i := range l {
			if pick == nil || l[i].Type == "Primary" {
				pick = &l[i]
			}
		}
		if pick != nil && pick.CVSSData.BaseScore > 0 {
			sev := pick.CVSSData.BaseSeverity
			if sev == "" {
				sev = pick.BaseSeverity
			}
			return pick.CVSSData.BaseScore, pick.CVSSData.VectorString, sev
		}
	}
	return 0, "", ""
}

// ParseCPE returns vendor and product from a CPE 2.3 string.
func ParseCPE(cpe string) (vendor, product string) {
	parts := strings.Split(cpe, ":")
	if len(parts) >= 5 && parts[0] == "cpe" {
		vendor, product = parts[3], parts[4]
	}
	clean := func(s string) string {
		if s == "*" || s == "-" {
			return ""
		}
		return strings.ReplaceAll(s, `\`, "")
	}
	return clean(vendor), clean(product)
}

func convertNVD(c nvdCVE, env *Env) *model.Vuln {
	if strings.EqualFold(c.VulnStatus, "Rejected") {
		return nil
	}
	v := &model.Vuln{ID: c.ID}
	for _, d := range c.Descriptions {
		if d.Lang == "en" || v.Summary == "" {
			v.Summary = d.Value
		}
	}
	v.CVSS, v.CVSSVector, _ = bestCVSS(c.Metrics.V40, c.Metrics.V31, c.Metrics.V30)
	if v.CVSS == 0 {
		v.CVSS, v.CVSSVector, _ = bestCVSS(c.Metrics.V2)
	}
	v.Severity = model.SeverityFromCVSS(v.CVSS)
	v.Published = ParseDate(c.Published, nvdTime)
	v.Modified = ParseDate(c.LastModified, nvdTime)
	if c.CISAExploitAdd != "" {
		v.KEV = true
		v.Exploited = true
		if c.CISAVulnerabilityName != "" {
			v.Title = c.CISAVulnerabilityName
		}
	}
	seen := map[string]bool{}
	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				vendor, product := ParseCPE(m.Criteria)
				var ver []string
				if m.VersionStartIncluding != "" {
					ver = append(ver, ">= "+m.VersionStartIncluding)
				}
				if m.VersionStartExcluding != "" {
					ver = append(ver, "> "+m.VersionStartExcluding)
				}
				if m.VersionEndIncluding != "" {
					ver = append(ver, "<= "+m.VersionEndIncluding)
				}
				if m.VersionEndExcluding != "" {
					ver = append(ver, "< "+m.VersionEndExcluding)
				}
				p := model.Product{Vendor: vendor, Product: product, CPE: m.Criteria, Versions: strings.Join(ver, ", ")}
				k := vendor + "|" + product + "|" + p.Versions
				if !seen[k] && len(v.Products) < 50 {
					seen[k] = true
					v.Products = append(v.Products, p)
				}
			}
		}
	}
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") {
				v.Tags = append(v.Tags, d.Value)
			}
		}
	}
	for i, r := range c.References {
		if i >= 25 {
			break
		}
		v.References = append(v.References, r.URL)
		for _, t := range r.Tags {
			if t == "Exploit" {
				v.Tags = append(v.Tags, "public-exploit")
			}
		}
	}
	v.Tags = dedupe(v.Tags)
	v.Sources = []model.SourceRef{env.ref("https://nvd.nist.gov/vuln/detail/"+c.ID, "", v.Severity)}
	return v
}

func dedupe(s []string) []string {
	seen := map[string]bool{}
	out := s[:0]
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
