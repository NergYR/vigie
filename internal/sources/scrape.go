package sources

import (
	"bytes"
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
)

// Scrape extracts items from an arbitrary HTML page (vendor blog, PSIRT page,
// release notes...) using CSS selectors. Special values:
//
//	title:   ""       -> text of the item element itself
//	link:    ""       -> first <a href> inside the item, else page URL + #id
//	summary: "::next" -> text of the following siblings until the next item
type Scrape struct{}

// Fetch implements Source.
func (s *Scrape) Fetch(ctx context.Context, env *Env) ([]*model.Vuln, error) {
	resp, err := env.getConditional(ctx, env.Cfg.URL, env.Cfg.Headers)
	if err != nil {
		return nil, err
	}
	if resp.NotModified {
		return nil, nil
	}
	items, err := ScrapeHTML(resp.Body, resp.URL, env.Cfg.Scrape)
	if err != nil {
		return nil, err
	}
	return env.processItems(ctx, items), nil
}

func resolveURL(base *url.URL, href string) string {
	href = strings.TrimSpace(href)
	if href == "" || base == nil {
		return href
	}
	u, err := url.Parse(href)
	if err != nil {
		return href
	}
	return base.ResolveReference(u).String()
}

func selText(item *goquery.Selection, sel, attr string) string {
	n := item
	if sel != "" && sel != "::self" {
		n = item.Find(sel).First()
	}
	if attr != "" {
		v, _ := n.Attr(attr)
		return strings.TrimSpace(v)
	}
	h, _ := n.Html()
	return HTMLToText(h)
}

// ScrapeHTML applies a ScrapeSpec to an HTML document.
func ScrapeHTML(body []byte, base *url.URL, spec *config.ScrapeSpec) ([]FeedItem, error) {
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	var out []FeedItem
	nodes := doc.Find(spec.Item)
	nodes.Each(func(_ int, item *goquery.Selection) {
		it := FeedItem{}
		it.Title = selText(item, spec.Title, "")
		if len(it.Title) > 300 {
			it.Title = Truncate(it.Title, 300)
		}
		// Link
		attr := spec.LinkAttr
		if attr == "" {
			attr = "href"
		}
		var href string
		switch {
		case spec.Link != "":
			href = selText(item, spec.Link, attr)
		case goquery.NodeName(item) == "a":
			href, _ = item.Attr("href")
		default:
			href, _ = item.Find("a[href]").First().Attr("href")
		}
		if href == "" && base != nil {
			if id, ok := item.Attr("id"); ok && id != "" {
				href = "#" + id
			} else {
				href = base.String()
			}
		}
		it.Link = resolveURL(base, href)
		// Date
		if spec.Date != "" || spec.DateAttr != "" {
			ds := selText(item, spec.Date, spec.DateAttr)
			var extra []string
			if spec.DateFmt != "" {
				extra = append(extra, spec.DateFmt)
			}
			it.Published = ParseDate(ds, extra...)
		}
		// Summary
		switch spec.Summary {
		case "":
		case "::next":
			var b strings.Builder
			tag := goquery.NodeName(item)
			for n := item.Next(); n.Length() > 0; n = n.Next() {
				if goquery.NodeName(n) == tag || n.Is(spec.Item) {
					break
				}
				h, _ := n.Html()
				b.WriteString(HTMLToText(h))
				b.WriteString("\n")
				if b.Len() > 8000 {
					break
				}
			}
			it.Summary = b.String()
		default:
			it.Summary = selText(item, spec.Summary, "")
		}
		if spec.Severity != "" {
			it.Severity = selText(item, spec.Severity, "")
		}
		if spec.ID != "" {
			it.ID = selText(item, spec.ID, "")
		}
		if it.Published.IsZero() {
			// Many blogs put the date in the title or first line.
			it.Published = findDate(it.Title + "\n" + Truncate(it.Summary, 300))
		}
		if it.Title != "" {
			out = append(out, it)
		}
	})
	return out, nil
}

var inlineDateLayouts = []string{"2006-01-02", "January 2, 2006", "Jan 2, 2006", "2 January 2006"}

// findDate tries to locate an ISO or English date in free text.
func findDate(text string) time.Time {
	for _, m := range isoDateRe.FindAllString(text, 3) {
		if d := ParseDate(m); !d.IsZero() {
			return d
		}
	}
	for _, m := range longDateRe.FindAllString(text, 3) {
		if d := ParseDate(m, inlineDateLayouts...); !d.IsZero() {
			return d
		}
	}
	return time.Time{}
}

var (
	isoDateRe  = regexp.MustCompile(`\b20\d\d-[01]\d-[0-3]\d\b`)
	longDateRe = regexp.MustCompile(`\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? \d{1,2}, 20\d\d\b|\b\d{1,2} (?:January|February|March|April|May|June|July|August|September|October|November|December) 20\d\d\b`)
)
