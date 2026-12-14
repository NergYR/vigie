package sources

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"strings"

	"golang.org/x/net/html/charset"

	"github.com/NergYR/vigie/internal/model"
)

// RSS ingests RSS 1.0/2.0, Atom and JSON Feed documents.
type RSS struct{}

type rssItem struct {
	Title      string   `xml:"title"`
	Link       string   `xml:"link"`
	GUID       string   `xml:"guid"`
	Desc       string   `xml:"description"`
	Content    string   `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
	PubDate    string   `xml:"pubDate"`
	DCDate     string   `xml:"http://purl.org/dc/elements/1.1/ date"`
	Categories []string `xml:"category"`
}

type atomLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
}

type atomEntry struct {
	ID         string     `xml:"id"`
	Title      string     `xml:"title"`
	Links      []atomLink `xml:"link"`
	Summary    string     `xml:"summary"`
	Content    string     `xml:"content"`
	Updated    string     `xml:"updated"`
	Published  string     `xml:"published"`
	Categories []struct {
		Term string `xml:"term,attr"`
	} `xml:"category"`
}

type xmlFeed struct {
	Channel struct {
		Items []rssItem `xml:"item"`
	} `xml:"channel"`
	Items   []rssItem   `xml:"item"` // RSS 1.0 (RDF) puts items at the root
	Entries []atomEntry `xml:"entry"`
}

type jsonFeed struct {
	Version string `json:"version"`
	Items   []struct {
		ID            string   `json:"id"`
		URL           string   `json:"url"`
		ExternalURL   string   `json:"external_url"`
		Title         string   `json:"title"`
		ContentText   string   `json:"content_text"`
		ContentHTML   string   `json:"content_html"`
		Summary       string   `json:"summary"`
		DatePublished string   `json:"date_published"`
		DateModified  string   `json:"date_modified"`
		Tags          []string `json:"tags"`
	} `json:"items"`
}

// ParseFeed parses any supported feed format into feed items.
func ParseFeed(body []byte) ([]FeedItem, error) {
	trim := bytes.TrimSpace(body)
	if len(trim) > 0 && trim[0] == '{' {
		var jf jsonFeed
		if err := json.Unmarshal(trim, &jf); err != nil {
			return nil, fmt.Errorf("json feed: %w", err)
		}
		var out []FeedItem
		for _, it := range jf.Items {
			link := it.URL
			if link == "" {
				link = it.ExternalURL
			}
			sum := it.ContentText
			if sum == "" {
				sum = firstNonEmpty(it.Summary, it.ContentHTML)
			}
			out = append(out, FeedItem{ID: "", Title: it.Title, Link: link, Summary: sum,
				Published: ParseDate(it.DatePublished), Modified: ParseDate(it.DateModified), Tags: it.Tags,
				CVEs: model.ExtractCVEs(it.ID, it.Title)})
		}
		return out, nil
	}
	var f xmlFeed
	dec := xml.NewDecoder(bytes.NewReader(trim))
	dec.CharsetReader = charset.NewReaderLabel
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("xml feed: %w", err)
	}
	var out []FeedItem
	for _, it := range append(f.Channel.Items, f.Items...) {
		link := strings.TrimSpace(it.Link)
		if link == "" && strings.HasPrefix(it.GUID, "http") {
			link = strings.TrimSpace(it.GUID)
		}
		sum := it.Desc
		if len(it.Content) > len(sum) {
			sum = it.Content
		}
		out = append(out, FeedItem{Title: it.Title, Link: link, Summary: sum,
			Published: ParseDate(firstNonEmpty(it.PubDate, it.DCDate)), Tags: it.Categories})
	}
	for _, e := range f.Entries {
		link := ""
		for _, l := range e.Links {
			if l.Rel == "" || l.Rel == "alternate" {
				link = l.Href
				break
			}
		}
		if link == "" && len(e.Links) > 0 {
			link = e.Links[0].Href
		}
		sum := e.Summary
		if len(e.Content) > len(sum) {
			sum = e.Content
		}
		var tags []string
		for _, c := range e.Categories {
			tags = append(tags, c.Term)
		}
		out = append(out, FeedItem{Title: e.Title, Link: link, Summary: sum,
			Published: ParseDate(firstNonEmpty(e.Published, e.Updated)), Modified: ParseDate(e.Updated), Tags: tags})
	}
	return out, nil
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}

// Fetch implements Source.
func (r *RSS) Fetch(ctx context.Context, env *Env) ([]*model.Vuln, error) {
	resp, err := env.getConditional(ctx, env.Cfg.URL, env.Cfg.Headers)
	if err != nil {
		return nil, err
	}
	if resp.NotModified {
		return nil, nil
	}
	items, err := ParseFeed(resp.Body)
	if err != nil {
		return nil, err
	}
	for i := range items {
		items[i].Link = resolveURL(resp.URL, items[i].Link)
	}
	return env.processItems(ctx, items), nil
}
