package glpi

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/match"
	"github.com/NergYR/vigie/internal/model"
)

const sample = `"Name";"Entity";"Type";"Manufacturer";"Model";"Operating System - Name";"Operating System - Version";"Serial number";"Plugins - IP Address - IP Address";"Location";"UUID";
"19C-SW-R3-1";"Root entity > 026686_Client1";"Switch";"Aruba";"JL677A 6100 24G CL4 4SFP+ Swch";"Unknown";"PL.10.10.1040";"CN34KNJ0Z7";"";"Paris";"";
"19C-SW-R3-2";"Root entity > 026686_Client1 > Lyon";"Switch";"Aruba";"JL677A 6100 24G CL4 4SFP+ Swch";"Unknown";"PL.10.10.1040";"CN34KNJ0Z8";"10.0.0.2";"Lyon";"";
"19C-FW-1";"Root entity > 026686_Client1";"Firewall";"Fortinet";"FG-120G";"FortiOS";"v7.6.8,build3401 (GA.M)";"FG1";"";"Paris";"";
"C2-CAT-1";"Root entity > 031337_Client: Deux #2";"Switch";"Cisco";"C9200L-24P-4G";"Unknown";"17.18.4";"FOC1";"";"Nantes";"";
"C2-PRN";"Root entity > 031337_Client: Deux #2";"Printer";"HP";"LaserJet M404";"Unknown";"";"P1";"";"Nantes";"";
`

func build(t *testing.T, csv string, o Options) (*Result, []config.Asset) {
	t.Helper()
	e, err := Parse(strings.NewReader(csv))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := LoadRules(nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Build(e.Rows, rules, o)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Assets []config.Asset `yaml:"assets"`
	}
	if err := yaml.Unmarshal(res.YAML, &cfg); err != nil {
		t.Fatalf("generated YAML does not parse: %v\n%s", err, res.YAML)
	}
	return res, cfg.Assets
}

func TestEntityKey(t *testing.T) {
	for _, c := range []struct {
		in    string
		level int
		keep  bool
		want  string
	}{
		{"Root entity > 026686_Client1", 1, false, "Client1"},
		{"Root entity > 026686_Client1", 1, true, "026686_Client1"},
		{"Root entity > 026686_Client1 > Lyon", 1, false, "Client1"},
		{"Root entity > 026686_Client1 > Lyon", 2, false, "Lyon"},
		{"Entité racine > Client sans code", 1, false, "Client sans code"},
		{"Root entity", 1, false, "Root entity"},
	} {
		if _, got := EntityKey(c.in, c.level, c.keep); got != c.want {
			t.Errorf("EntityKey(%q, %d, %v) = %q, want %q", c.in, c.level, c.keep, got, c.want)
		}
	}
}

func TestBuild(t *testing.T) {
	res, assets := build(t, sample, Options{Level: 1, Criticality: "high"})
	if res.Rows != 5 || res.Matched != 4 || len(assets) != 2 {
		t.Fatalf("rows=%d matched=%d assets=%d\n%s", res.Rows, res.Matched, len(assets), res.YAML)
	}
	byName := map[string]config.Asset{}
	for _, a := range assets {
		byName[a.Name] = a
	}
	c1, ok := byName["Client1"]
	if !ok || c1.Criticality != "high" {
		t.Fatalf("Client1 missing or without criticality: %+v", assets)
	}
	var aruba, forti *config.Component
	for i, c := range c1.Components {
		switch {
		case c.Product == "arubaos-cx":
			aruba = &c1.Components[i]
		case strings.Contains(c.CPE, "fortios"):
			forti = &c1.Components[i]
		}
	}
	// Two switches, one in a sub-entity, same model and version: one component.
	if aruba == nil || aruba.Version != "10.10.1040" || !strings.Contains(aruba.Name, "JL677A 6100") || !strings.Contains(aruba.Name, "×2") {
		t.Errorf("aruba component: %+v", aruba)
	}
	if forti == nil || forti.Version != "7.6.8" {
		t.Errorf("fortigate component: %+v", forti)
	}
	if _, ok := byName["Client: Deux #2"]; !ok {
		t.Errorf("special characters in entity names must survive: %v", byName)
	}
	if len(res.Unmatched) != 1 || !strings.Contains(res.Unmatched[0].Key, "LaserJet") {
		t.Errorf("unmatched: %+v", res.Unmatched)
	}
	if !strings.Contains(string(res.YAML), "19C-SW-R3-1, 19C-SW-R3-2") {
		t.Errorf("device names should be listed as comments:\n%s", res.YAML)
	}
}

// The generated perimeter must light up on the right advisories.
func TestGeneratedAssetsMatch(t *testing.T) {
	_, assets := build(t, sample, Options{Level: 1})
	m := match.New(assets)
	hit := func(v *model.Vuln) []string {
		var out []string
		for _, x := range m.Match(v) {
			out = append(out, x.Asset)
		}
		return out
	}
	affected := &model.Vuln{Title: "AOS-CX flaw", Products: []model.Product{{Vendor: "hpe", Product: "arubaos-cx", Versions: ">=10.10.0000, <10.10.1100"}}}
	if got := hit(affected); len(got) != 1 || got[0] != "Client1" {
		t.Errorf("AOS-CX 10.10.1040 should be affected: %v", got)
	}
	fixed := &model.Vuln{Title: "AOS-CX flaw", Products: []model.Product{{Vendor: "hpe", Product: "arubaos-cx", Versions: ">=10.10.0000, <10.10.1000"}}}
	if got := hit(fixed); len(got) != 0 {
		t.Errorf("AOS-CX 10.10.1040 is fixed, got %v", got)
	}
	early := &model.Vuln{Title: "Cisco IOS XE Software Web UI Privilege Escalation", Products: []model.Product{{Vendor: "cisco"}}}
	if got := hit(early); len(got) != 1 || got[0] != "Client: Deux #2" {
		t.Errorf("PSIRT post on IOS XE should light up the Cisco customer: %v", got)
	}
}

func TestWindows1252(t *testing.T) {
	csv := "\"Name\";\"Entity\";\"Manufacturer\";\"Model\";\"Operating System - Version\"\n\"sw\";\"Root entity > Soci\xe9t\xe9\";\"Aruba\";\"JL677A 6100\";\"PL.10.10.1040\"\n"
	_, assets := build(t, csv, Options{Level: 1})
	if len(assets) != 1 || assets[0].Name != "Société" {
		t.Fatalf("Windows-1252 entity not decoded: %+v", assets)
	}
}

func TestAnonymizeRoundTrip(t *testing.T) {
	e, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	anon, m, err := Anonymize(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"Client1", "Deux", "19C-SW", "CN34KNJ0Z7", "10.0.0.2", "Paris", "026686"} {
		if strings.Contains(string(anon), secret) {
			t.Errorf("anonymized export still contains %q", secret)
		}
	}
	direct, _ := build(t, sample, Options{Level: 1})
	viaAnon, _ := build(t, string(anon), Options{Level: 1})
	restored, err := m.Restore(viaAnon.YAML, true)
	if err != nil {
		t.Fatal(err)
	}
	strip := func(b []byte) string { // the header names the source file
		lines := strings.Split(string(b), "\n")
		return strings.Join(lines[1:], "\n")
	}
	if strip(restored) != strip(direct.YAML) {
		t.Errorf("restored output differs from the direct conversion:\n--- direct\n%s\n--- restored\n%s", direct.YAML, restored)
	}
	// Mapping survives JSON.
	m2, err := LoadMapping(m.JSON())
	if err != nil || len(m2.Tokens) != len(m.Tokens) {
		t.Fatalf("mapping round trip: %v", err)
	}
}

func TestRulesValidation(t *testing.T) {
	if _, err := LoadRules([]byte("rules:\n  - name: x\n    match: {colour: red}\n    product: y\n")); err == nil {
		t.Error("unknown match field must be rejected")
	}
	if _, err := LoadRules([]byte("rules:\n  - name: x\n    match: {manufacturer: acme}\n")); err == nil {
		t.Error("rule without cpe or product must be rejected")
	}
	rules, err := LoadRules([]byte("rules:\n  - name: acme\n    match: {manufacturer: acme}\n    product: acme_os\n"))
	if err != nil || rules[0].Name != "acme" {
		t.Fatalf("user rules must come first: %v", err)
	}
}
