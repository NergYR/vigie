package match

import (
	"strings"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
)

// Passes reports whether v satisfies the filter f.
func Passes(v *model.Vuln, f config.Filter) bool {
	if min := model.ParseSeverity(f.MinSeverity); min != model.SevUnknown && v.Severity.Rank() < min.Rank() {
		return false
	}
	if f.MinScore > 0 && v.Score < f.MinScore {
		return false
	}
	if f.MinEPSS > 0 && v.EPSS < f.MinEPSS {
		return false
	}
	if f.MatchedOnly && len(v.Matches) == 0 {
		return false
	}
	if f.KEVOnly && !v.KEV {
		return false
	}
	if f.Exploited && !v.Exploited {
		return false
	}
	if len(f.Vendors) > 0 && !anyVendor(v, f.Vendors) {
		return false
	}
	if len(f.Keywords) > 0 {
		text := strings.ToLower(v.ID + " " + v.Title + " " + v.Summary)
		found := false
		for _, k := range f.Keywords {
			if strings.Contains(text, strings.ToLower(k)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(f.Sources) > 0 {
		found := false
		for _, s := range v.Sources {
			for _, want := range f.Sources {
				if s.Source == want {
					found = true
				}
			}
		}
		if !found {
			return false
		}
	}
	if len(f.Assets) > 0 {
		found := false
		for _, m := range v.Matches {
			for _, a := range f.Assets {
				if strings.EqualFold(m.Asset, a) {
					found = true
				}
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func anyVendor(v *model.Vuln, vendors []string) bool {
	for _, p := range v.Products {
		for _, w := range vendors {
			nw := norm(w)
			if norm(p.Vendor) == nw || norm(p.Product) == nw {
				return true
			}
		}
	}
	return false
}
