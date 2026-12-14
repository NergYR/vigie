package sources

import (
	"context"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"

	"github.com/NergYR/vigie/internal/model"
)

// FeedItem is an entry from an unstructured feed (RSS, scraped page, JSON).
type FeedItem struct {
	ID        string
	Title     string
	Link      string
	Summary   string
	Published time.Time
	Modified  time.Time
	Severity  string
	CVSS      float64
	CVEs      []string
	Vendor    string
	Product   string
	Tags      []string
}

// maxExplode is the number of CVEs above which per-item heuristics
// (exploited wording, severity keywords) are no longer trusted for each CVE:
// a "Patch Tuesday fixes 2 zero-days among 80 flaws" article must not flag 80
// CVEs as exploited.
const maxExplode = 3

// processItems turns feed items into vulnerabilities:
//   - skips items already processed (fingerprint = link + title + date),
//   - applies include/exclude filters,
//   - optionally follows the link to read the full article,
//   - detects CVEs, severity and exploitation wording,
//   - emits one record per CVE (merged later with NVD/EUVD/...),
//     or a standalone advisory when no CVE is known yet.
func (e *Env) processItems(ctx context.Context, items []FeedItem) []*model.Vuln {
	var out []*model.Vuln
	max := e.Cfg.MaxItems
	if max <= 0 {
		max = 200
	}
	if len(items) > max {
		items = items[:max]
	}
	for _, it := range items {
		if ctx.Err() != nil {
			break
		}
		it.Title = strings.TrimSpace(HTMLToText(it.Title))
		if it.Title == "" && it.Link == "" {
			continue
		}
		date := it.Modified
		if date.IsZero() {
			date = it.Published
		}
		fp := "item:" + shortHash(it.Link, it.Title, date.Format(time.RFC3339))
		if e.Store != nil && e.Store.LinkSeen(ctx, e.Cfg.Name, fp) {
			continue
		}
		text := it.Title + "\n" + it.Summary
		if len(e.Cfg.Include) > 0 && !containsAny(text, e.Cfg.Include) {
			e.pendingSeen = append(e.pendingSeen, fp)
			continue
		}
		if len(e.Cfg.Exclude) > 0 && containsAny(text, e.Cfg.Exclude) {
			e.pendingSeen = append(e.pendingSeen, fp)
			continue
		}
		if e.Cfg.FollowLinks && it.Link != "" {
			body, err := e.fetchDetail(ctx, it.Link)
			if err != nil {
				e.Log.Debug("follow link failed", "url", it.Link, "err", err)
				// Retried next run: fingerprint not marked, and validators
				// dropped so that the feed is not answered with a 304.
				e.State.ETag, e.State.LastModified = "", ""
				continue
			}
			text += "\n" + body
			if len(it.Summary) < 200 {
				it.Summary = Truncate(body, 1500)
			}
		}
		cves := model.ExtractCVEs(append(it.CVEs, text)...)
		if e.Cfg.RequireCVE && len(cves) == 0 {
			e.pendingSeen = append(e.pendingSeen, fp)
			continue
		}
		sig := Analyze(text, e.Cfg.SeverityKeywords)
		sev := model.ParseSeverity(it.Severity)
		if sev == model.SevUnknown {
			sev = model.ParseSeverity(e.Cfg.Severity)
		}
		trustSignals := len(cves) <= maxExplode
		if trustSignals && sig.Severity.Rank() > sev.Rank() {
			sev = sig.Severity
		}
		cvss := it.CVSS
		if cvss == 0 && trustSignals {
			cvss = sig.CVSS
		}
		products := e.defaultProduct()
		if it.Vendor != "" || it.Product != "" {
			products = append(products, model.Product{Vendor: it.Vendor, Product: it.Product})
		}
		summary := Truncate(HTMLToText(it.Summary), 1500)
		base := model.Vuln{
			Title:     it.Title,
			Summary:   summary,
			Severity:  sev,
			CVSS:      cvss,
			Exploited: trustSignals && sig.Exploited,
			Products:  products,
			Published: it.Published,
			Modified:  it.Modified,
			Tags:      it.Tags,
			Sources:   []model.SourceRef{e.ref(it.Link, it.Title, sev)},
		}
		if it.Link != "" {
			base.References = []string{it.Link}
		}
		if len(cves) == 0 {
			v := base
			v.ID = it.ID
			if v.ID == "" || !strings.Contains(v.ID, ":") {
				v.ID = e.Cfg.Name + ":" + shortHash(it.Link, it.Title)
			}
			out = append(out, &v)
		} else {
			for _, c := range cves {
				v := base
				v.ID = c
				if len(cves) > 1 {
					v.Summary = summary
				}
				v.Tags = append(append([]string{}, it.Tags...), "via:"+e.Cfg.Name)
				out = append(out, &v)
			}
		}
		e.pendingSeen = append(e.pendingSeen, fp)
	}
	return out
}

// fetchDetail downloads an article and returns its main text.
func (e *Env) fetchDetail(ctx context.Context, link string) (string, error) {
	resp, err := e.HTTP.Get(ctx, link, e.Cfg.Headers, "", "")
	if err != nil {
		return "", err
	}
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(resp.Body)))
	if err != nil {
		return "", err
	}
	sel := "article, main, .content, #content, body"
	if e.Cfg.Scrape != nil && e.Cfg.Scrape.Detail != "" {
		sel = e.Cfg.Scrape.Detail
	}
	node := doc.Find(sel).First()
	if node.Length() == 0 {
		node = doc.Find("body")
	}
	node.Find("script, style, nav, footer, header, aside").Remove()
	h, _ := node.Html()
	return Truncate(HTMLToText(h), 20000), nil
}
