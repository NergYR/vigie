package match

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/NergYR/vigie/internal/config"
)

type cdxComponent struct {
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	CPE        string         `json:"cpe"`
	Type       string         `json:"type"`
	Components []cdxComponent `json:"components"`
}

type sbomDoc struct {
	// CycloneDX
	BOMFormat string `json:"bomFormat"`
	Metadata  struct {
		Component *cdxComponent `json:"component"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
	// SPDX
	SPDXVersion string `json:"spdxVersion"`
	Packages    []struct {
		Name         string `json:"name"`
		VersionInfo  string `json:"versionInfo"`
		ExternalRefs []struct {
			Type    string `json:"referenceType"`
			Locator string `json:"referenceLocator"`
		} `json:"externalRefs"`
	} `json:"packages"`
}

// ParseSBOM turns a CycloneDX or SPDX JSON document into components. The
// components are "strict": they only match structured product/package data,
// never free text, to keep large SBOMs from producing noise.
func ParseSBOM(b []byte) ([]config.Component, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(b), "\ufeff"))
	if !strings.HasPrefix(trimmed, "{") {
		if strings.HasPrefix(trimmed, "assets:") || strings.HasPrefix(trimmed, "- name:") {
			return nil, errors.New("this is a Vigie asset definition (YAML), not an SBOM: put it under assets: in the configuration file (vigie.yaml, or config.assets in the Helm values)")
		}
		return nil, errors.New("not an SBOM: expected a CycloneDX or SPDX document in JSON format (XML and tag-value are not supported)")
	}
	var d sbomDoc
	if err := json.Unmarshal([]byte(trimmed), &d); err != nil {
		return nil, fmt.Errorf("invalid SBOM JSON: %w", err)
	}
	var out []config.Component
	seen := map[string]bool{}
	add := func(c config.Component) {
		k := strings.ToLower(c.Package + "|" + c.CPE + "|" + c.Product + "|" + c.Version)
		if c.Package == "" && c.CPE == "" && c.Product == "" || seen[k] {
			return
		}
		seen[k] = true
		c.Strict = true
		out = append(out, c)
	}
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			comp := config.Component{Name: c.Name, Version: c.Version, CPE: c.CPE}
			if c.PURL != "" {
				comp.Package = c.PURL
			} else if c.CPE == "" {
				comp.Product = c.Name
			}
			add(comp)
			walk(c.Components)
		}
	}
	switch {
	case strings.EqualFold(d.BOMFormat, "CycloneDX"):
		walk(d.Components)
	case d.SPDXVersion != "":
		for _, p := range d.Packages {
			comp := config.Component{Name: p.Name, Version: p.VersionInfo}
			for _, r := range p.ExternalRefs {
				switch strings.ToLower(r.Type) {
				case "purl":
					comp.Package = r.Locator
				case "cpe23type", "cpe22type":
					comp.CPE = r.Locator
				}
			}
			if comp.Package == "" && comp.CPE == "" {
				comp.Product = p.Name
			}
			add(comp)
		}
	default:
		return nil, errors.New("unsupported SBOM: expected CycloneDX or SPDX JSON")
	}
	return out, nil
}
