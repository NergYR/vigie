package match

import (
	"math"
	"strings"
	"time"

	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/model"
)

func criticalityFactor(c string) float64 {
	switch strings.ToLower(c) {
	case "critical", "critique":
		return 1
	case "high", "haute", "élevée":
		return 0.85
	case "medium", "moyenne":
		return 0.6
	case "low", "faible":
		return 0.4
	}
	return 0.8
}

// Score computes a 0..100 priority from the configured weights. It is a
// transparent, explainable alternative to sorting by CVSS only.
func Score(v *model.Vuln, w config.Scoring, crit func(string) string, now time.Time) float64 {
	total := w.CVSS + w.EPSS + w.KEV + w.Exploited + w.Perimeter + w.Freshness
	if total <= 0 {
		return 0
	}
	cvss := v.CVSS
	if cvss == 0 {
		switch v.Severity {
		case model.SevCritical:
			cvss = 9.5
		case model.SevHigh:
			cvss = 7.5
		case model.SevMedium:
			cvss = 5
		case model.SevLow:
			cvss = 2.5
		default:
			cvss = 4
		}
	}
	s := w.CVSS * cvss / 10
	if v.EPSSPct > 0 {
		s += w.EPSS * v.EPSSPct * v.EPSSPct // emphasise the top percentiles
	} else if v.EPSS > 0 {
		s += w.EPSS * math.Min(1, v.EPSS*5)
	}
	if v.KEV {
		s += w.KEV
	}
	if v.Exploited {
		s += w.Exploited
	}
	if len(v.Matches) > 0 {
		f := 1.0
		if w.AssetCriticality && crit != nil {
			f = 0
			for _, m := range v.Matches {
				f = math.Max(f, criticalityFactor(crit(m.Asset)))
			}
		}
		s += w.Perimeter * f
	}
	ref := v.Published
	if ref.IsZero() || v.FirstSeen.Before(ref) {
		ref = v.FirstSeen
	}
	if age := now.Sub(ref); age < 48*time.Hour {
		s += w.Freshness
	} else if age < 7*24*time.Hour {
		s += w.Freshness * (1 - float64(age-48*time.Hour)/float64(5*24*time.Hour))
	}
	return math.Round(s/total*1000) / 10
}
