package config

import (
	"testing"
	"time"
)

func TestDefaultsAreValid(t *testing.T) {
	cfg, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sources) < 15 {
		t.Fatalf("expected the built-in catalog, got %d sources", len(cfg.Sources))
	}
	names := map[string]bool{}
	for _, s := range cfg.Sources {
		names[s.Name] = true
	}
	for _, want := range []string{"nvd", "cisa-kev", "cert-fr-alertes", "euvd", "github-advisories", "docker-security"} {
		if !names[want] {
			t.Errorf("missing built-in source %q", want)
		}
	}
}

func TestLayering(t *testing.T) {
	t.Setenv("MY_HOOK", "https://hooks.example/abc")
	cfg, err := Parse([]byte(`
ui:
  title: SOC Hotline
sources:
  - name: nvd
    interval: 2h
  - name: bleepingcomputer
    enabled: false
  - name: my-vendor
    type: scrape
    url: https://vendor.example/psirt
    scrape: {item: "article"}
notifiers:
  - {name: chat, type: slack, url: "${MY_HOOK}", filter: {minSeverity: critical}}
`))
	if err != nil {
		t.Fatal(err)
	}
	var nvd, bc, mine *Source
	for i := range cfg.Sources {
		switch cfg.Sources[i].Name {
		case "nvd":
			nvd = &cfg.Sources[i]
		case "bleepingcomputer":
			bc = &cfg.Sources[i]
		case "my-vendor":
			mine = &cfg.Sources[i]
		}
	}
	if nvd == nil || nvd.Interval != 2*time.Hour || nvd.Type != "nvd" {
		t.Fatalf("override of nvd failed: %+v", nvd)
	}
	if bc == nil || bc.IsEnabled() || len(bc.Include) == 0 {
		t.Fatalf("disabling must keep other fields: %+v", bc)
	}
	if mine == nil || mine.Scrape.Item != "article" {
		t.Fatalf("custom source missing: %+v", mine)
	}
	if cfg.UI.Title != "SOC Hotline" || cfg.UI.Wall.RotateSeconds == 0 {
		t.Fatalf("ui layering: %+v", cfg.UI)
	}
	if cfg.Notifiers[0].URL != "https://hooks.example/abc" {
		t.Fatalf("env expansion: %q", cfg.Notifiers[0].URL)
	}
}

func TestNoDefaults(t *testing.T) {
	cfg, err := Parse([]byte("includeDefaultSources: false\nsources:\n  - {name: nvd}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Sources) != 1 || cfg.Sources[0].Type != "nvd" {
		t.Fatalf("re-enabling a built-in by name should inherit it: %+v", cfg.Sources)
	}
}

func TestValidation(t *testing.T) {
	for _, bad := range []string{
		"sources:\n  - {name: x, type: nope}\n",
		"sources:\n  - {name: x, type: scrape, url: http://a}\n",
		"sources:\n  - {name: x, type: rss}\n",
		"notifiers:\n  - {name: x, type: fax}\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("expected an error for %q", bad)
		}
	}
}
