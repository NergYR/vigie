// Package demo seeds fictional data to try the UI without network access.
// Every identifier uses the reserved CVE-0000-xxxx space and every title is
// prefixed "[DEMO]" so that demo data can never be mistaken for real advisories.
package demo

import (
	"context"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/engine"
	"github.com/NergYR/vigie/internal/model"
)

// Config returns a configuration with all sources disabled and demo assets.
func Config(base *config.Config) *config.Config {
	cfg := *base
	srcs := make([]config.Source, len(base.Sources))
	off := false
	for i, s := range base.Sources {
		s.Enabled = &off
		srcs[i] = s
	}
	cfg.Sources = srcs
	cfg.Enrich.EPSS = false
	cfg.UI.Subtitle = "DEMO — fictional data"
	if len(cfg.Assets) == 0 {
		cfg.Assets = []config.Asset{
			{Name: "EndoriumFort", Criticality: "critical", Owner: "platform team", Description: "PAM bastion",
				Components: []config.Component{{Vendor: "docker", Product: "docker"}, {Product: "nginx"}, {Product: "openssh"}, {Package: "pkg:golang/golang.org/x/crypto"}}},
			{Name: "Corporate VPN", Criticality: "high", Components: []config.Component{{Vendor: "fortinet", Product: "fortios"}}},
			{Name: "Website", Criticality: "medium", Components: []config.Component{{Product: "wordpress"}, {Product: "php"}}},
			{Name: "Kubernetes", Criticality: "high", Components: []config.Component{{Vendor: "kubernetes", Product: "kubernetes"}, {Keywords: []string{"ingress-nginx"}}}},
		}
	}
	return &cfg
}

type sample struct {
	vendor, product, title, source string
	cvss                           float64
	kev, exploited                 bool
}

var samples = []sample{
	{"docker", "docker", "Container escape through crafted image layer", "docker-security", 9.3, false, false},
	{"fortinet", "fortios", "SSL-VPN heap overflow allows unauthenticated RCE", "fortinet-psirt", 9.8, true, true},
	{"microsoft", "windows", "Kernel elevation of privilege", "microsoft-msrc", 7.8, true, true},
	{"cisco", "ios_xe", "Web UI command injection", "cisco-psirt", 10, false, true},
	{"paloaltonetworks", "pan-os", "GlobalProtect authentication bypass", "paloalto-psirt", 9.1, false, false},
	{"f5", "nginx", "HTTP/3 module memory corruption", "nvd", 8.2, false, false},
	{"openbsd", "openssh", "Race condition in signal handler", "cert-fr-alertes", 8.1, false, true},
	{"google", "chrome", "Type confusion in V8", "chrome-releases", 8.8, true, true},
	{"kubernetes", "kubernetes", "ingress-nginx annotation injection", "kubernetes-cve", 9.8, false, false},
	{"wordpress", "wordpress", "Stored XSS in block editor", "github-advisories", 6.1, false, false},
	{"apache", "tomcat", "Partial PUT deserialization", "euvd", 9.8, true, true},
	{"vmware", "vcenter_server", "DCERPC heap overflow", "cert-eu", 9.8, false, false},
	{"ivanti", "connect_secure", "Stack buffer overflow", "bleepingcomputer", 9.0, true, true},
	{"citrix", "netscaler", "Memory overread (session leak)", "cisa-kev", 9.3, true, true},
	{"php", "php", "CGI argument injection", "nvd", 9.8, false, false},
	{"linux", "linux_kernel", "nf_tables use-after-free", "ubuntu-usn", 7.8, false, false},
	{"atlassian", "confluence", "Template injection", "zdi-published", 10, false, false},
	{"gitlab", "gitlab", "Account takeover via password reset", "gitlab-releases", 10, false, false},
	{"golang", "x/crypto", "SSH public key auth bypass", "github-advisories", 9.1, false, false},
	{"sonicwall", "sonicos", "Improper access control", "bleepingcomputer", 9.3, false, true},
	{"zyxel", "nas", "OS command injection", "cert-fr-avis", 9.8, false, false},
	{"veeam", "backup_replication", "Deserialization RCE", "cert-fr-avis", 9.8, false, false},
	{"jenkins", "jenkins", "Arbitrary file read via CLI", "nvd", 7.5, false, false},
	{"redis", "redis", "Lua sandbox escape", "nvd", 8.8, false, false},
	{"mozilla", "firefox", "Use-after-free in animation timeline", "cert-eu", 7.5, false, false},
	{"juniper", "junos", "J-Web PHP variable manipulation", "cisa-advisories", 5.3, false, false},
	{"siemens", "simatic", "Hardcoded credentials", "cisa-advisories", 6.5, false, false},
	{"samba", "samba", "Information disclosure", "nvd", 4.3, false, false},
	{"openssl", "openssl", "Low severity timing side channel", "nvd", 3.7, false, false},
	{"node.js", "node.js", "Path traversal on Windows", "github-advisories", 7.5, false, false},
}

// Seed inserts fictional vulnerabilities spread over the last few days.
func Seed(ctx context.Context, e *engine.Engine) error {
	now := time.Now().UTC()
	r := rand.New(rand.NewPCG(42, 7))
	var items []*model.Vuln
	for i, s := range samples {
		age := time.Duration(r.Float64()*float64(96*time.Hour)) + time.Duration(i)*time.Minute
		if i < 6 {
			age = time.Duration(r.Float64() * float64(6*time.Hour))
		}
		seen := now.Add(-age)
		v := &model.Vuln{
			ID:        fmt.Sprintf("CVE-0000-%04d", 1000+i),
			Title:     "[DEMO] " + s.title,
			Summary:   "Fictional demonstration entry. A vulnerability in " + s.product + " lets an attacker compromise the affected system under specific conditions.",
			CVSS:      s.cvss,
			KEV:       s.kev,
			Exploited: s.exploited,
			EPSS:      r.Float64() * map[bool]float64{true: 0.9, false: 0.15}[s.exploited],
			Products:  []model.Product{{Vendor: s.vendor, Product: s.product}},
			Published: seen.Add(time.Duration(r.IntN(8)) * time.Hour),
			FirstSeen: seen,
			Sources:   []model.SourceRef{{Source: s.source, SeenAt: seen, URL: "https://example.org/demo/" + s.product, Title: "[DEMO] " + s.title}},
		}
		v.EPSSPct = v.EPSS
		if later := seen.Add(time.Duration(2+r.IntN(30)) * time.Hour); r.IntN(2) == 0 && later.Before(now) {
			v.Sources = append(v.Sources, model.SourceRef{Source: "nvd", SeenAt: later, URL: "https://example.org/demo/nvd"})
		}
		if v.Published.After(now) {
			v.Published = now
		}
		items = append(items, v)
	}
	_, _, err := e.Ingest(ctx, "demo", items, true)
	return err
}
