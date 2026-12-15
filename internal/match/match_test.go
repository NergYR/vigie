package match

import (
	"strings"
	"testing"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.2.10", "1.2.9", 1},
		{"v1.0.0", "1.0.0", 0},
		{"1.0.0-rc1", "1.0.0", -1},
		{"2.0", "2.0.0", 0},
		{"27.3.1", "27.10.0", -1},
	}
	for _, c := range cases {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestAffected(t *testing.T) {
	cases := []struct {
		ver, rng, cpe string
		want          Tri
	}{
		{"1.1.0", ">= 1.0, < 1.2.3", "", Yes},
		{"1.2.3", ">= 1.0, < 1.2.3", "", No},
		{"0.9", ">= 1.0, < 1.2.3", "", No},
		{"1.4", "= 1.4", "", Yes},
		{"1.0", "", "cpe:2.3:a:nginx:nginx:1.0:*:*:*:*:*:*:*", Yes},
		{"1.1", "", "cpe:2.3:a:nginx:nginx:1.0:*:*:*:*:*:*:*", No},
		{"1.1", "", "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*", Unknown},
		{"1.1", "all versions", "", Unknown},
	}
	for _, c := range cases {
		if got := Affected(c.ver, c.rng, c.cpe); got != c.want {
			t.Errorf("Affected(%q,%q,%q)=%v want %v", c.ver, c.rng, c.cpe, got, c.want)
		}
	}
}

func TestParsePackage(t *testing.T) {
	cases := []struct{ in, eco, name, ver string }{
		{"pkg:npm/%40angular/core@17.0.0", "npm", "@angular/core", "17.0.0"},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "maven", "org.apache.logging.log4j:log4j-core", "2.14.1"},
		{"pkg:golang/github.com/docker/docker@v27.0.0", "go", "github.com/docker/docker", "v27.0.0"},
		{"npm:react", "npm", "react", ""},
		{"pypi:django@4.2", "pip", "django", "4.2"},
		{"github.com/moby/moby", "", "github.com/moby/moby", ""},
	}
	for _, c := range cases {
		eco, name, ver := ParsePackage(c.in)
		if eco != c.eco || name != c.name || ver != c.ver {
			t.Errorf("ParsePackage(%q)=(%q,%q,%q) want (%q,%q,%q)", c.in, eco, name, ver, c.eco, c.name, c.ver)
		}
	}
}

func endorium() []config.Asset {
	return []config.Asset{{
		Name: "EndoriumFort", Criticality: "critical",
		Components: []config.Component{
			{Vendor: "docker", Product: "docker"},
			{Product: "nginx", Version: "1.25.3"},
			{Package: "pkg:golang/golang.org/x/crypto@v0.20.0"},
			{Keywords: []string{"OpenSSH"}},
		},
	}}
}

func TestMatch(t *testing.T) {
	m := New(endorium())
	cases := []struct {
		name string
		v    model.Vuln
		want bool
	}{
		{"vendor/product", model.Vuln{Products: []model.Product{{Vendor: "Docker", Product: "Docker Desktop"}}}, true},
		{"cpe product with version range affected", model.Vuln{Products: []model.Product{{Vendor: "f5", Product: "nginx", Versions: "< 1.25.4"}}}, true},
		{"product version not affected", model.Vuln{Products: []model.Product{{Vendor: "f5", Product: "nginx", Versions: "< 1.20"}}}, false},
		{"go package affected", model.Vuln{Products: []model.Product{{Ecosystem: "go", Package: "golang.org/x/crypto", Versions: "< 0.31.0"}}}, true},
		{"keyword", model.Vuln{Title: "Critical flaw in OpenSSH server"}, true},
		{"free text mention without structured data", model.Vuln{Title: "New docker escape disclosed"}, true},
		{"structured data present: no free-text fallback", model.Vuln{Title: "docker mentioned", Products: []model.Product{{Vendor: "acme", Product: "thing"}}}, false},
		{"unrelated", model.Vuln{Title: "Bug in Foo", Products: []model.Product{{Vendor: "acme", Product: "foo"}}}, false},
		{"no substring false positive", model.Vuln{Title: "nginxfoo is vulnerable"}, false},
	}
	for _, c := range cases {
		got := len(m.Match(&c.v)) > 0
		if got != c.want {
			t.Errorf("%s: match=%v want %v (%v)", c.name, got, c.want, m.Match(&c.v))
		}
	}
}

func TestScore(t *testing.T) {
	w := config.Scoring{CVSS: 35, EPSS: 20, KEV: 20, Exploited: 10, Perimeter: 30, Freshness: 5, AssetCriticality: true}
	now := time.Now()
	low := &model.Vuln{CVSS: 4, FirstSeen: now.Add(-30 * 24 * time.Hour)}
	hot := &model.Vuln{CVSS: 9.8, EPSS: 0.9, EPSSPct: 0.99, KEV: true, Exploited: true, FirstSeen: now,
		Matches: []model.Match{{Asset: "EndoriumFort"}}}
	crit := func(string) string { return "critical" }
	sl, sh := Score(low, w, crit, now), Score(hot, w, crit, now)
	if !(sl < 20 && sh > 95 && sh <= 100) {
		t.Fatalf("unexpected scores low=%v hot=%v", sl, sh)
	}
}

func TestParseSBOM(t *testing.T) {
	cdx := `{"bomFormat":"CycloneDX","specVersion":"1.5","components":[
	  {"name":"log4j-core","version":"2.14.1","purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
	  {"name":"openssl","version":"3.0.1","components":[{"name":"zlib","version":"1.2.11"}]}]}`
	comps, err := ParseSBOM([]byte(cdx))
	if err != nil || len(comps) != 3 {
		t.Fatalf("cdx: %v %v", comps, err)
	}
	m := New([]config.Asset{{Name: "app", Components: comps}})
	v := &model.Vuln{Products: []model.Product{{Ecosystem: "maven", Package: "org.apache.logging.log4j:log4j-core", Versions: ">= 2.0-beta9, < 2.15.0"}}}
	if len(m.Match(v)) != 1 {
		t.Fatal("log4shell should match the SBOM")
	}
	// SBOM components are strict: free text must not match.
	if len(m.Match(&model.Vuln{Title: "zlib overflow in something"})) != 0 {
		t.Fatal("strict SBOM component matched free text")
	}
	spdx := `{"spdxVersion":"SPDX-2.3","packages":[{"name":"django","versionInfo":"4.2","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/django@4.2"}]}]}`
	comps, err = ParseSBOM([]byte(spdx))
	if err != nil || len(comps) != 1 || comps[0].Package != "pkg:pypi/django@4.2" {
		t.Fatalf("spdx: %v %v", comps, err)
	}
}

func TestPasses(t *testing.T) {
	v := &model.Vuln{Severity: model.SevHigh, Score: 70, Products: []model.Product{{Vendor: "Palo Alto Networks"}}}
	if !Passes(v, config.Filter{MinSeverity: "high", Vendors: []string{"paloaltonetworks"}}) {
		t.Fatal("should pass")
	}
	if Passes(v, config.Filter{MinSeverity: "critical"}) || Passes(v, config.Filter{MatchedOnly: true}) {
		t.Fatal("should not pass")
	}
}

// A structured "not affected" verdict must win over keywords: a firmware
// asset with keyword "IOS XE" must stay dark when NVD lists only other
// versions, but light up on a PSIRT post that carries no version data.
func TestNotAffectedBeatsKeywords(t *testing.T) {
	m := New([]config.Asset{{Name: "net", Components: []config.Component{
		{Name: "Cisco IOS XE", CPE: "cpe:2.3:o:cisco:ios_xe:17.18.4", Keywords: []string{"IOS XE"}},
		{Name: "FortiOS", CPE: "cpe:2.3:o:fortinet:fortios:7.6.8", Keywords: []string{"FortiOS"}},
	}}})
	cases := []struct {
		name string
		v    *model.Vuln
		want bool
	}{
		{"psirt post", &model.Vuln{Title: "Cisco IOS XE Software Web UI Privilege Escalation", Products: []model.Product{{Vendor: "cisco"}}}, true},
		{"nvd other version", &model.Vuln{Title: "Cisco IOS XE flaw", Products: []model.Product{{Vendor: "cisco", Product: "ios_xe", CPE: "cpe:2.3:o:cisco:ios_xe:17.9.1:*:*:*:*:*:*:*"}}}, false},
		{"nvd same version", &model.Vuln{Title: "Cisco IOS XE flaw", Products: []model.Product{{Vendor: "cisco", Product: "ios_xe", CPE: "cpe:2.3:o:cisco:ios_xe:17.18.4:*:*:*:*:*:*:*"}}}, true},
		{"range fixed", &model.Vuln{Title: "FortiOS heap overflow", Products: []model.Product{{Vendor: "fortinet", Product: "fortios", Versions: ">=7.6.0, <7.6.4", CPE: "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"}}}, false},
		{"range open", &model.Vuln{Title: "FortiOS heap overflow", Products: []model.Product{{Vendor: "fortinet", Product: "fortios", Versions: ">=7.6.0, <7.6.10", CPE: "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"}}}, true},
	}
	for _, c := range cases {
		if got := len(m.Match(c.v)) > 0; got != c.want {
			t.Errorf("%s: matched=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseSBOMRejectsAssetYAML(t *testing.T) {
	_, err := ParseSBOM([]byte("assets:\n  - name: net\n"))
	if err == nil || !strings.Contains(err.Error(), "configuration file") {
		t.Fatalf("want a hint about the configuration file, got %v", err)
	}
	if _, err := ParseSBOM([]byte("<bom/>")); err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Fatalf("want a JSON hint, got %v", err)
	}
}
