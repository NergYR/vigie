// Package glpi turns a GLPI inventory export (CSV) into Vigie perimeters: one
// asset per entity (customer), one component per product and version. It can
// also anonymize an export and restore the real names afterwards, so a file can
// be shared without disclosing customers.
package glpi

import (
	"bytes"
	_ "embed"
	"encoding/csv"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Row is one inventory line.
type Row struct {
	Name, Entity, Type, Manufacturer, Model, OSName, OSVersion string
	Serial, IP, Location, UUID                                 string
}

// Export is a parsed GLPI CSV: header, raw records and typed rows.
type Export struct {
	Header  []string
	Records [][]string
	Rows    []Row
	col     map[string]int
}

// Column names, English and French GLPI labels.
var columns = map[string][]string{
	"name":         {"name", "nom"},
	"entity":       {"entity", "entité", "entite"},
	"type":         {"type"},
	"manufacturer": {"manufacturer", "fabricant"},
	"model":        {"model", "modèle", "modele"},
	"osname":       {"operating system - name", "système d'exploitation - nom", "systeme d'exploitation - nom"},
	"osversion":    {"operating system - version", "système d'exploitation - version", "systeme d'exploitation - version"},
	"serial":       {"serial number", "numéro de série", "numero de serie"},
	"ip":           {"plugins - ip address - ip address", "ip address", "adresse ip"},
	"location":     {"location", "lieu"},
	"uuid":         {"uuid"},
}

// Parse reads a GLPI export: ';'-separated, UTF-8 (with or without BOM) or
// Windows-1252.
func Parse(r io.Reader) (*Export, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(b) {
		b = decode1252(b)
	}
	cr := csv.NewReader(bytes.NewReader(b))
	cr.Comma = ';'
	cr.LazyQuotes = true
	cr.FieldsPerRecord = -1
	all, err := cr.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("read CSV: %w", err)
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("empty file")
	}
	e := &Export{Header: all[0], Records: all[1:], col: map[string]int{}}
	for i, h := range e.Header {
		h = strings.ToLower(strings.TrimSpace(h))
		for key, names := range columns {
			for _, n := range names {
				if h == n {
					if _, dup := e.col[key]; !dup {
						e.col[key] = i
					}
				}
			}
		}
	}
	for _, need := range []string{"entity", "manufacturer"} {
		if _, ok := e.col[need]; !ok {
			return nil, fmt.Errorf("column %q not found in the header (is it a GLPI export with ';' separators?)", columns[need][0])
		}
	}
	for _, rec := range e.Records {
		if len(rec) == 0 || (len(rec) == 1 && strings.TrimSpace(rec[0]) == "") {
			continue
		}
		e.Rows = append(e.Rows, Row{
			Name: e.get(rec, "name"), Entity: e.get(rec, "entity"), Type: e.get(rec, "type"),
			Manufacturer: e.get(rec, "manufacturer"), Model: e.get(rec, "model"),
			OSName: e.get(rec, "osname"), OSVersion: e.get(rec, "osversion"),
			Serial: e.get(rec, "serial"), IP: e.get(rec, "ip"), Location: e.get(rec, "location"), UUID: e.get(rec, "uuid"),
		})
	}
	return e, nil
}

func (e *Export) get(rec []string, key string) string {
	i, ok := e.col[key]
	if !ok || i >= len(rec) {
		return ""
	}
	v := strings.TrimSpace(rec[i])
	if strings.EqualFold(v, "unknown") || strings.EqualFold(v, "inconnu") {
		return ""
	}
	return v
}

// decode1252 converts Windows-1252 bytes to UTF-8.
func decode1252(b []byte) []byte {
	high := []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ")
	var out bytes.Buffer
	for _, c := range b {
		switch {
		case c < 0x80:
			out.WriteByte(c)
		case c < 0xA0:
			out.WriteRune(high[c-0x80])
		default:
			out.WriteRune(rune(c))
		}
	}
	return out.Bytes()
}

// ---------------------------------------------------------------- rules

//go:embed rules.yaml
var defaultRules []byte

// Rule maps inventory rows to a Vigie component.
type Rule struct {
	Name         string            `yaml:"name"`
	Match        map[string]string `yaml:"match"`
	CPE          string            `yaml:"cpe"`
	Product      string            `yaml:"product"`
	Label        string            `yaml:"label"`
	Keywords     []string          `yaml:"keywords"`
	VersionStrip string            `yaml:"versionStrip"`
	NoVersion    bool              `yaml:"noVersion"`

	match map[string]*regexp.Regexp
	strip *regexp.Regexp
}

// LoadRules parses a rules file; extra rules are tried before the built-in ones.
func LoadRules(extra []byte) ([]*Rule, error) {
	var out []*Rule
	for _, src := range [][]byte{extra, defaultRules} {
		if len(src) == 0 {
			continue
		}
		var f struct {
			Rules []*Rule `yaml:"rules"`
		}
		if err := yaml.Unmarshal(src, &f); err != nil {
			return nil, fmt.Errorf("rules: %w", err)
		}
		for _, r := range f.Rules {
			if r.CPE == "" && r.Product == "" {
				return nil, fmt.Errorf("rule %q: cpe or product is required", r.Name)
			}
			r.match = map[string]*regexp.Regexp{}
			for field, expr := range r.Match {
				switch field {
				case "type", "manufacturer", "model", "os", "version":
				default:
					return nil, fmt.Errorf("rule %q: unknown match field %q (type, manufacturer, model, os, version)", r.Name, field)
				}
				re, err := regexp.Compile("(?i)" + expr)
				if err != nil {
					return nil, fmt.Errorf("rule %q: %w", r.Name, err)
				}
				r.match[field] = re
			}
			if r.VersionStrip != "" {
				re, err := regexp.Compile(r.VersionStrip)
				if err != nil {
					return nil, fmt.Errorf("rule %q: versionStrip: %w", r.Name, err)
				}
				r.strip = re
			}
			out = append(out, r)
		}
	}
	return out, nil
}

func (r *Rule) matches(row Row) bool {
	for field, re := range r.match {
		v := map[string]string{"type": row.Type, "manufacturer": row.Manufacturer, "model": row.Model, "os": row.OSName, "version": row.OSVersion}[field]
		if !re.MatchString(v) {
			return false
		}
	}
	return true
}

var versionRe = regexp.MustCompile(`\d+(?:\.\d+)+(?:\([0-9A-Za-z]+\))?[0-9A-Za-z-]*`)

func (r *Rule) version(row Row) string {
	if r.NoVersion {
		return ""
	}
	v := strings.TrimSpace(row.OSVersion)
	if r.strip != nil {
		v = r.strip.ReplaceAllString(v, "")
	}
	if m := versionRe.FindString(v); m != "" {
		return m
	}
	return ""
}

// ---------------------------------------------------------------- build

// Options drive the conversion.
type Options struct {
	Level       int    // entity depth below the root that defines a perimeter (1 = customer)
	KeepCode    bool   // keep the "026686_" prefix of entity names
	Criticality string // criticality given to every perimeter
	Helm        bool   // wrap in "config:" for Helm values
	Source      string // file name, for the header comment
}

// Unmatched counts rows no rule recognized.
type Unmatched struct {
	Key   string
	Count int
}

// Result is the generated perimeter file and a summary.
type Result struct {
	YAML       []byte
	Assets     int
	Components int
	Rows       int
	Matched    int
	Unmatched  []Unmatched
	Empty      []string // entities without any recognized device
}

var codeRe = regexp.MustCompile(`^\d+[_\s-]+`)

// EntityKey returns the entity segment defining the perimeter and its display name.
func EntityKey(entity string, level int, keepCode bool) (segment, name string) {
	var segs []string
	for _, s := range strings.Split(entity, ">") {
		if s = strings.TrimSpace(s); s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		return "", ""
	}
	if len(segs) > 1 {
		segs = segs[1:] // drop "Root entity" / "Entité racine"
	}
	if level < 1 {
		level = 1
	}
	if level > len(segs) {
		level = len(segs)
	}
	segment = segs[level-1]
	name = segment
	if !keepCode {
		if n := codeRe.ReplaceAllString(segment, ""); n != "" {
			name = n
		}
	}
	return segment, name
}

type compAgg struct {
	rule      *Rule
	version   string
	model     string
	maker     string
	devices   []string
	locations []string // in order of appearance
}

type assetAgg struct {
	segment, name string
	path          string
	comps         map[string]*compAgg
	unmatched     map[string]int
}

// shortModel keeps the product number and family ("JL677A 6100 24G CL4 4SFP+
// Swch" -> "JL677A 6100").
func shortModel(m string) string {
	f := strings.Fields(m)
	if len(f) > 2 {
		f = f[:2]
	}
	return strings.Join(f, " ")
}

// Build converts rows to a perimeter file.
func Build(rows []Row, rules []*Rule, o Options) (*Result, error) {
	res := &Result{Rows: len(rows)}
	assets := map[string]*assetAgg{}
	var order []string
	unmatchedAll := map[string]int{}
	for _, row := range rows {
		seg, name := EntityKey(row.Entity, o.Level, o.KeepCode)
		if seg == "" {
			seg, name = "(no entity)", "(no entity)"
		}
		a := assets[seg]
		if a == nil {
			path := row.Entity
			a = &assetAgg{segment: seg, name: name, path: path, comps: map[string]*compAgg{}, unmatched: map[string]int{}}
			assets[seg] = a
			order = append(order, seg)
		}
		var rule *Rule
		for _, r := range rules {
			if r.matches(row) {
				rule = r
				break
			}
		}
		if rule == nil {
			k := strings.TrimSpace(strings.Join(nonEmpty(row.Manufacturer, shortModel(row.Model), row.OSName, row.OSVersion), " · "))
			if k == "" {
				k = "(empty)"
			}
			a.unmatched[k]++
			unmatchedAll[k]++
			continue
		}
		res.Matched++
		ver := rule.version(row)
		model := shortModel(row.Model)
		key := rule.Name + "|" + ver + "|" + strings.ToLower(model)
		c := a.comps[key]
		if c == nil {
			c = &compAgg{rule: rule, version: ver, model: model, maker: row.Manufacturer}
			a.comps[key] = c
		}
		if row.Name != "" {
			c.devices = append(c.devices, row.Name)
		}
		if row.Location != "" && !contains(c.locations, row.Location) {
			c.locations = append(c.locations, row.Location)
		}
	}

	// Two entities with the same display name keep their full segment.
	names := map[string]int{}
	for _, a := range assets {
		names[strings.ToLower(a.name)]++
	}
	for _, a := range assets {
		if names[strings.ToLower(a.name)] > 1 {
			a.name = a.segment
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		return strings.ToLower(assets[order[i]].name) < strings.ToLower(assets[order[j]].name)
	})

	seq := &yaml.Node{Kind: yaml.SequenceNode}
	for _, seg := range order {
		a := assets[seg]
		if len(a.comps) == 0 {
			res.Empty = append(res.Empty, a.name)
			continue
		}
		res.Assets++
		am := mapping()
		addKV(am, "name", a.name)
		addKV(am, "description", "GLPI: "+a.path)
		if o.Criticality != "" {
			addKV(am, "criticality", o.Criticality)
		}
		comps := &yaml.Node{Kind: yaml.SequenceNode}
		keys := make([]string, 0, len(a.comps))
		for k := range a.comps {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			c := a.comps[k]
			res.Components++
			cm := mapping()
			label := strings.TrimSpace(c.maker + " " + c.model)
			if label == "" {
				label = c.rule.Label
			}
			label += " · " + c.rule.Label
			if c.version != "" {
				label += " " + c.version
			}
			if n := len(c.devices); n > 1 {
				label += fmt.Sprintf(" (×%d)", n)
			}
			addKV(cm, "name", label)
			if c.rule.CPE != "" {
				addKV(cm, "cpe", "cpe:2.3:o:"+c.rule.CPE)
			} else {
				addKV(cm, "product", c.rule.Product)
			}
			if c.version != "" {
				addKV(cm, "version", c.version)
			}
			if len(c.rule.Keywords) > 0 {
				kw := &yaml.Node{Kind: yaml.SequenceNode, Style: yaml.FlowStyle}
				for _, w := range c.rule.Keywords {
					kw.Content = append(kw.Content, str(w))
				}
				cm.Content = append(cm.Content, str("keywords"), kw)
			}
			cm.HeadComment = devicesComment(c)
			comps.Content = append(comps.Content, cm)
		}
		am.Content = append(am.Content, str("components"), comps)
		if len(a.unmatched) > 0 {
			am.HeadComment = "Not recognized (add a rule or a component by hand):\n" + unmatchedLines(a.unmatched, "  ")
		}
		seq.Content = append(seq.Content, am)
	}
	for k, n := range unmatchedAll {
		res.Unmatched = append(res.Unmatched, Unmatched{k, n})
	}
	sort.Slice(res.Unmatched, func(i, j int) bool {
		if res.Unmatched[i].Count == res.Unmatched[j].Count {
			return res.Unmatched[i].Key < res.Unmatched[j].Key
		}
		return res.Unmatched[i].Count > res.Unmatched[j].Count
	})

	root := mapping()
	assetsKey := str("assets")
	var top *yaml.Node
	if o.Helm {
		cfg := mapping()
		cfg.Content = append(cfg.Content, assetsKey, seq)
		root.Content = append(root.Content, str("config"), cfg)
		top = root.Content[0]
	} else {
		root.Content = append(root.Content, assetsKey, seq)
		top = assetsKey
	}
	head := fmt.Sprintf("Vigie perimeters generated from the GLPI export %s by `vigie glpi assets`.\n%d rows, %d recognized; %d perimeters, %d components.",
		o.Source, res.Rows, res.Matched, res.Assets, res.Components)
	if len(res.Empty) > 0 {
		head += "\nEntities without any recognized device (not included): " + strings.Join(res.Empty, ", ")
	}
	top.HeadComment = head
	if len(seq.Content) == 0 {
		seq.Style = yaml.FlowStyle
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}); err != nil {
		return nil, err
	}
	res.YAML = buf.Bytes()
	return res, nil
}

func devicesComment(c *compAgg) string {
	devs := c.devices
	more := ""
	if len(devs) > 8 {
		more = fmt.Sprintf(" +%d", len(devs)-8)
		devs = devs[:8]
	}
	s := strings.Join(devs, ", ") + more
	if len(c.locations) > 0 {
		s += " (" + strings.Join(c.locations, ", ") + ")"
	}
	return strings.TrimSpace(s)
}

func unmatchedLines(m map[string]int, indent string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%s%s (%d)", indent, k, m[k])
	}
	return b.String()
}

func nonEmpty(v ...string) []string {
	var out []string
	for _, s := range v {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func mapping() *yaml.Node { return &yaml.Node{Kind: yaml.MappingNode} }

func str(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }

func addKV(m *yaml.Node, k, v string) { m.Content = append(m.Content, str(k), str(v)) }

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
