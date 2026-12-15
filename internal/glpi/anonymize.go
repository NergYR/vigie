package glpi

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Mapping links anonymous tokens to the real values. Keep it private: it is
// the only way back to customer names.
type Mapping struct {
	Version int               `json:"version"`
	Tokens  map[string]string `json:"tokens"`
}

// Anonymize replaces customer names (entities), device names and locations by
// tokens, and blanks serial numbers, IP addresses and UUIDs. Manufacturer,
// model, type and operating system are kept: they are what the conversion
// needs. It returns the anonymized CSV and the mapping to restore names.
func Anonymize(e *Export) ([]byte, *Mapping, error) {
	m := &Mapping{Version: 1, Tokens: map[string]string{}}
	ents, hosts, locs := map[string]string{}, map[string]string{}, map[string]string{}
	entToken := func(seg string) string {
		if t, ok := ents[seg]; ok {
			return t
		}
		n := len(ents) + 1
		base := fmt.Sprintf("ENT_%05d", n)
		t := base
		if codeRe.MatchString(seg) {
			// Keep the "code_" shape so the conversion strips it the same way.
			t = fmt.Sprintf("%06d_%s", n, base)
			m.Tokens[base] = codeRe.ReplaceAllString(seg, "")
		}
		ents[seg] = t
		m.Tokens[t] = seg
		return t
	}
	tok := func(seen map[string]string, prefix, v string) string {
		if v == "" {
			return ""
		}
		if t, ok := seen[v]; ok {
			return t
		}
		t := fmt.Sprintf("%s_%05d", prefix, len(seen)+1)
		seen[v] = t
		m.Tokens[t] = v
		return t
	}
	blank := map[int]bool{}
	for _, k := range []string{"serial", "ip", "uuid"} {
		if i, ok := e.col[k]; ok {
			blank[i] = true
		}
	}
	out := make([][]string, 0, len(e.Records)+1)
	out = append(out, e.Header)
	for _, rec := range e.Records {
		r := append([]string(nil), rec...)
		for i := range r {
			switch {
			case blank[i]:
				r[i] = ""
			case i == e.col["entity"]:
				segs := strings.Split(r[i], ">")
				for j, s := range segs {
					s = strings.TrimSpace(s)
					if j == 0 && len(segs) > 1 || s == "" {
						segs[j] = s // keep the root entity label
						continue
					}
					segs[j] = entToken(s)
				}
				r[i] = strings.Join(segs, " > ")
			}
		}
		if i, ok := e.col["name"]; ok && i < len(r) {
			r[i] = tok(hosts, "HOST", strings.TrimSpace(r[i]))
		}
		if i, ok := e.col["location"]; ok && i < len(r) {
			r[i] = tok(locs, "LOC", strings.TrimSpace(r[i]))
		}
		out = append(out, r)
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Comma = ';'
	if err := w.WriteAll(out); err != nil {
		return nil, nil, err
	}
	return buf.Bytes(), m, nil
}

// LoadMapping reads a mapping file.
func LoadMapping(b []byte) (*Mapping, error) {
	var m Mapping
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("mapping: %w", err)
	}
	if len(m.Tokens) == 0 {
		return nil, fmt.Errorf("mapping: no tokens")
	}
	return &m, nil
}

// JSON encodes the mapping.
func (m *Mapping) JSON() []byte {
	b, _ := json.MarshalIndent(m, "", "  ")
	return append(b, '\n')
}

func (m *Mapping) replacer() func(string) string {
	keys := make([]string, 0, len(m.Tokens))
	for k := range m.Tokens {
		keys = append(keys, regexp.QuoteMeta(k))
	}
	// Longest first so "000001_ENT_00001" wins over "ENT_00001".
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	re := regexp.MustCompile(`\b(?:` + strings.Join(keys, "|") + `)\b`)
	return func(s string) string {
		return re.ReplaceAllStringFunc(s, func(t string) string { return m.Tokens[t] })
	}
}

// Restore puts the real names back. YAML files are rewritten node by node so
// that names with special characters stay correctly quoted; anything else is
// treated as text.
func (m *Mapping) Restore(b []byte, isYAML bool) ([]byte, error) {
	rep := m.replacer()
	if !isYAML {
		return []byte(rep(string(b))), nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("restore: %w", err)
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		n.HeadComment, n.LineComment, n.FootComment = rep(n.HeadComment), rep(n.LineComment), rep(n.FootComment)
		if n.Kind == yaml.ScalarNode {
			if v := rep(n.Value); v != n.Value {
				n.Value, n.Style, n.Tag = v, 0, "!!str"
			}
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(&doc)
	sortAssets(&doc)
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// sortAssets orders "assets" sequences by restored name, as Build does.
func sortAssets(n *yaml.Node) {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k, v := n.Content[i], n.Content[i+1]; k.Value == "assets" && v.Kind == yaml.SequenceNode {
				name := func(a *yaml.Node) string {
					for j := 0; j+1 < len(a.Content); j += 2 {
						if a.Content[j].Value == "name" {
							return strings.ToLower(a.Content[j+1].Value)
						}
					}
					return ""
				}
				sort.SliceStable(v.Content, func(a, b int) bool { return name(v.Content[a]) < name(v.Content[b]) })
			}
		}
	}
	for _, c := range n.Content {
		sortAssets(c)
	}
}
