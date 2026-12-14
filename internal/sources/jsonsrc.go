package sources

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
)

// JSONSource maps any JSON API to vulnerabilities with dotted paths.
//
// Paths walk objects by key and arrays transparently: with
// {"data":[{"cves":[{"id":"CVE-1"}]}]} the path "cves.id" applied on each
// item returns every id. A numeric segment ("refs.0") indexes an array.
type JSONSource struct{}

// Fetch implements Source.
func (j *JSONSource) Fetch(ctx context.Context, env *Env) ([]*model.Vuln, error) {
	headers := map[string]string{}
	for k, v := range env.Cfg.Headers {
		headers[k] = v
	}
	if env.Cfg.APIKey != "" && headers["Authorization"] == "" {
		headers["Authorization"] = "Bearer " + env.Cfg.APIKey
	}
	resp, err := env.getConditional(ctx, env.Cfg.URL, headers)
	if err != nil {
		return nil, err
	}
	if resp.NotModified {
		return nil, nil
	}
	var doc any
	if err := json.Unmarshal(resp.Body, &doc); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	items := MapJSON(doc, env.Cfg.JSON)
	for i := range items {
		items[i].Link = resolveURL(resp.URL, items[i].Link)
	}
	return env.processItems(ctx, items), nil
}

// MapJSON extracts feed items from a decoded JSON document.
func MapJSON(doc any, m *config.JSONSpec) []FeedItem {
	var list []any
	root := doc
	if m.Items != "" {
		vals := JSONPath(doc, m.Items)
		if len(vals) == 1 {
			root = vals[0]
		} else {
			list = vals
		}
	}
	if list == nil {
		switch r := root.(type) {
		case []any:
			list = r
		case map[string]any:
			list = []any{r}
		}
	}
	var out []FeedItem
	for _, it := range list {
		fi := FeedItem{
			ID:       jstr(it, m.ID),
			Title:    jstr(it, m.Title),
			Summary:  jstr(it, m.Summary),
			Link:     jstr(it, m.Link),
			Severity: jstr(it, m.Severity),
			Vendor:   jstr(it, m.Vendor),
			Product:  jstr(it, m.Product),
		}
		fi.Published = ParseDate(jstr(it, m.Published))
		fi.Modified = ParseDate(jstr(it, m.Modified))
		if m.CVSS != "" {
			fi.CVSS, _ = strconv.ParseFloat(jstr(it, m.CVSS), 64)
		}
		if m.CVEs != "" {
			for _, v := range JSONPath(it, m.CVEs) {
				fi.CVEs = append(fi.CVEs, toString(v))
			}
		}
		fi.CVEs = append(fi.CVEs, model.ExtractCVEs(fi.ID)...)
		if fi.Title == "" {
			fi.Title = fi.ID
		}
		out = append(out, fi)
	}
	return out
}

// JSONPath resolves a dotted path, flattening arrays.
func JSONPath(v any, path string) []any {
	if path == "" || path == "." {
		return []any{v}
	}
	cur := []any{v}
	for _, seg := range strings.Split(path, ".") {
		seg = strings.TrimSuffix(seg, "[]")
		var next []any
		for _, c := range cur {
			next = append(next, step(c, seg)...)
		}
		cur = next
	}
	// Flatten final arrays of scalars.
	var out []any
	for _, c := range cur {
		if arr, ok := c.([]any); ok {
			out = append(out, arr...)
		} else if c != nil {
			out = append(out, c)
		}
	}
	return out
}

func step(c any, seg string) []any {
	switch t := c.(type) {
	case map[string]any:
		if v, ok := t[seg]; ok {
			return []any{v}
		}
	case []any:
		if i, err := strconv.Atoi(seg); err == nil {
			if i >= 0 && i < len(t) {
				return []any{t[i]}
			}
			return nil
		}
		var out []any
		for _, e := range t {
			out = append(out, step(e, seg)...)
		}
		return out
	}
	return nil
}

func jstr(v any, path string) string {
	if path == "" {
		return ""
	}
	var parts []string
	for _, x := range JSONPath(v, path) {
		if s := toString(x); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, ", ")
}

func toString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	case nil:
		return ""
	case map[string]any, []any:
		return ""
	}
	return fmt.Sprint(v)
}

func jfloat(v any, path string) float64 {
	for _, x := range JSONPath(v, path) {
		switch t := x.(type) {
		case float64:
			return t
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(t), 64); err == nil {
				return f
			}
		}
	}
	return 0
}
