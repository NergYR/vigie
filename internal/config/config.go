// Package config loads and validates the Vigie YAML configuration.
//
// The configuration is layered: a built-in catalog of public sources
// (default.yaml) is always loaded first, then the user file is applied on top.
// A user source whose name matches a built-in one only overrides the fields it
// sets, so tuning a preconfigured feed is a two-line change.
package config

import (
	_ "embed"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

//go:embed default.yaml
var defaultYAML []byte

// DefaultYAML returns the built-in configuration, used as base layer.
func DefaultYAML() []byte { return defaultYAML }

type Config struct {
	Server    Server     `yaml:"server" json:"-"`
	Storage   Storage    `yaml:"storage" json:"-"`
	HTTP      HTTP       `yaml:"http" json:"-"`
	Scoring   Scoring    `yaml:"scoring" json:"scoring"`
	Enrich    Enrich     `yaml:"enrichment" json:"enrichment"`
	Sources   []Source   `yaml:"sources" json:"-"`
	Assets    []Asset    `yaml:"assets" json:"assets"`
	Notifiers []Notifier `yaml:"notifiers" json:"-"`
	UI        UI         `yaml:"ui" json:"ui"`
}

type Server struct {
	Listen  string `yaml:"listen"`
	BaseURL string `yaml:"baseURL"`
	Auth    Auth   `yaml:"auth"`
	// CORSOrigins allowed to call the API from a browser ("*" for any).
	CORSOrigins []string `yaml:"corsOrigins"`
}

type Auth struct {
	// AdminToken protects mutating endpoints (ack, run source, SBOM upload).
	AdminToken string `yaml:"adminToken"`
	// ReadToken, when set, is required for every API call and the UI.
	ReadToken string `yaml:"readToken"`
}

type Storage struct {
	Path          string `yaml:"path"`
	RetentionDays int    `yaml:"retentionDays"`
}

type HTTP struct {
	UserAgent   string        `yaml:"userAgent"`
	Timeout     time.Duration `yaml:"timeout"`
	Proxy       string        `yaml:"proxy"`
	Concurrency int           `yaml:"concurrency"`
	// MaxBodyBytes caps the size of any fetched document.
	MaxBodyBytes int64 `yaml:"maxBodyBytes"`
}

type Scoring struct {
	// Weights of each signal in the 0..100 priority score.
	CVSS      float64 `yaml:"cvss" json:"cvss"`
	EPSS      float64 `yaml:"epss" json:"epss"`
	KEV       float64 `yaml:"kev" json:"kev"`
	Exploited float64 `yaml:"exploited" json:"exploited"`
	Perimeter float64 `yaml:"perimeter" json:"perimeter"`
	Freshness float64 `yaml:"freshness" json:"freshness"`
	// AssetCriticality multiplies the perimeter weight by asset criticality.
	AssetCriticality bool `yaml:"assetCriticality" json:"assetCriticality"`
}

type Enrich struct {
	EPSS     bool          `yaml:"epss" json:"epss"`
	EPSSURL  string        `yaml:"epssURL" json:"-"`
	Interval time.Duration `yaml:"interval" json:"-"`
}

// Source describes one feed. Fields are shared between types; each type
// documents the ones it uses (see docs/sources.md).
type Source struct {
	Name     string            `yaml:"name" json:"name"`
	Type     string            `yaml:"type" json:"type"`
	Enabled  *bool             `yaml:"enabled,omitempty" json:"enabled"`
	Category string            `yaml:"category,omitempty" json:"category,omitempty"` // official, vendor, community, news
	URL      string            `yaml:"url,omitempty" json:"url,omitempty"`
	Interval time.Duration     `yaml:"interval,omitempty" json:"interval"`
	APIKey   string            `yaml:"apiKey,omitempty" json:"-"`
	Headers  map[string]string `yaml:"headers,omitempty" json:"-"`

	// Defaults applied to items that do not carry the information.
	Vendor   string `yaml:"vendor,omitempty" json:"vendor,omitempty"`
	Product  string `yaml:"product,omitempty" json:"product,omitempty"`
	Severity string `yaml:"severity,omitempty" json:"severity,omitempty"`

	// Filtering: an item is kept if it matches any Include (when set) and no Exclude.
	Include []string `yaml:"include,omitempty" json:"-"`
	Exclude []string `yaml:"exclude,omitempty" json:"-"`
	// RequireCVE drops items without any CVE identifier.
	RequireCVE bool `yaml:"requireCVE,omitempty" json:"-"`
	// MaxItems caps how many items are processed per run.
	MaxItems int `yaml:"maxItems,omitempty" json:"-"`
	// FollowLinks fetches each item page to extract CVEs/severity from the full text.
	FollowLinks bool `yaml:"followLinks,omitempty" json:"-"`
	// SeverityKeywords maps a severity to words that reveal it in titles/bodies.
	SeverityKeywords map[string][]string `yaml:"severityKeywords,omitempty" json:"-"`

	// Scrape (type: scrape) uses CSS selectors on an HTML page.
	Scrape *ScrapeSpec `yaml:"scrape,omitempty" json:"-"`
	// JSON (type: json) maps fields of an arbitrary JSON API.
	JSON *JSONSpec `yaml:"json,omitempty" json:"-"`
	// Lookback bounds the first fetch window of API sources.
	Lookback time.Duration `yaml:"lookback,omitempty" json:"-"`
	// MinSeverity drops lower severity items at ingestion (NVD is noisy).
	MinSeverity string `yaml:"minSeverity,omitempty" json:"-"`
}

// IsEnabled defaults to true.
func (s Source) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

type ScrapeSpec struct {
	Item     string `yaml:"item"`
	Title    string `yaml:"title"`
	Link     string `yaml:"link"`
	LinkAttr string `yaml:"linkAttr,omitempty"`
	Date     string `yaml:"date,omitempty"`
	DateAttr string `yaml:"dateAttr,omitempty"`
	DateFmt  string `yaml:"dateFormat,omitempty"`
	Summary  string `yaml:"summary,omitempty"`
	Severity string `yaml:"severity,omitempty"`
	ID       string `yaml:"id,omitempty"`
	// Detail selector applied on the followed page (defaults to "body").
	Detail string `yaml:"detail,omitempty"`
}

type JSONSpec struct {
	// Items is a dotted path to the array of items ("" = root array).
	Items     string `yaml:"items"`
	ID        string `yaml:"id"`
	Title     string `yaml:"title"`
	Summary   string `yaml:"summary,omitempty"`
	Link      string `yaml:"link,omitempty"`
	Published string `yaml:"published,omitempty"`
	Modified  string `yaml:"modified,omitempty"`
	Severity  string `yaml:"severity,omitempty"`
	CVSS      string `yaml:"cvss,omitempty"`
	CVEs      string `yaml:"cves,omitempty"`
	Vendor    string `yaml:"vendor,omitempty"`
	Product   string `yaml:"product,omitempty"`
}

// Asset is something you own and want to protect: an application, a product,
// a platform. Vulnerabilities matching one of its components light up the board.
type Asset struct {
	Name        string      `yaml:"name" json:"name"`
	Description string      `yaml:"description,omitempty" json:"description,omitempty"`
	Owner       string      `yaml:"owner,omitempty" json:"owner,omitempty"`
	Criticality string      `yaml:"criticality,omitempty" json:"criticality,omitempty"`
	Components  []Component `yaml:"components" json:"components"`
	// SBOM files (CycloneDX or SPDX JSON) whose components are added to the asset.
	SBOM []string `yaml:"sbom,omitempty" json:"sbom,omitempty"`
}

// Component matches vulnerabilities. Every non-empty field must match.
type Component struct {
	Name     string   `yaml:"name,omitempty" json:"name,omitempty"`
	Vendor   string   `yaml:"vendor,omitempty" json:"vendor,omitempty"`
	Product  string   `yaml:"product,omitempty" json:"product,omitempty"`
	Version  string   `yaml:"version,omitempty" json:"version,omitempty"`
	CPE      string   `yaml:"cpe,omitempty" json:"cpe,omitempty"`
	Package  string   `yaml:"package,omitempty" json:"package,omitempty"` // "ecosystem:name" or "name", or a purl
	Keywords []string `yaml:"keywords,omitempty" json:"keywords,omitempty"`
	Aliases  []string `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	// Strict disables the free-text fallback (set for SBOM-derived components).
	Strict bool `yaml:"strict,omitempty" json:"strict,omitempty"`
}

type Notifier struct {
	Name     string            `yaml:"name"`
	Type     string            `yaml:"type"` // webhook, slack, discord, teams, ntfy, gotify, mattermost
	URL      string            `yaml:"url"`
	Token    string            `yaml:"token,omitempty"`
	Headers  map[string]string `yaml:"headers,omitempty"`
	Template string            `yaml:"template,omitempty"`
	Filter   Filter            `yaml:"filter"`
	Enabled  *bool             `yaml:"enabled,omitempty"`
}

func (n Notifier) IsEnabled() bool { return n.Enabled == nil || *n.Enabled }

// Filter selects vulnerabilities, used by notifiers and saved views.
type Filter struct {
	MinSeverity string   `yaml:"minSeverity,omitempty" json:"minSeverity,omitempty"`
	MinScore    float64  `yaml:"minScore,omitempty" json:"minScore,omitempty"`
	MinEPSS     float64  `yaml:"minEPSS,omitempty" json:"minEPSS,omitempty"`
	MatchedOnly bool     `yaml:"matchedOnly,omitempty" json:"matchedOnly,omitempty"`
	KEVOnly     bool     `yaml:"kevOnly,omitempty" json:"kevOnly,omitempty"`
	Exploited   bool     `yaml:"exploitedOnly,omitempty" json:"exploitedOnly,omitempty"`
	Vendors     []string `yaml:"vendors,omitempty" json:"vendors,omitempty"`
	Keywords    []string `yaml:"keywords,omitempty" json:"keywords,omitempty"`
	Sources     []string `yaml:"sources,omitempty" json:"sources,omitempty"`
	Assets      []string `yaml:"assets,omitempty" json:"assets,omitempty"`
}

type UI struct {
	Title     string            `yaml:"title" json:"title"`
	Subtitle  string            `yaml:"subtitle" json:"subtitle"`
	Logo      string            `yaml:"logo" json:"logo"`
	Language  string            `yaml:"language" json:"language"`
	Theme     string            `yaml:"theme" json:"theme"`
	Colors    map[string]string `yaml:"colors" json:"colors"`
	Font      string            `yaml:"font" json:"font"`
	CustomCSS string            `yaml:"customCSS" json:"customCSS"`
	Timezone  string            `yaml:"timezone" json:"timezone"`
	Wall      Wall              `yaml:"wall" json:"wall"`
	Views     []View            `yaml:"views" json:"views"`
	Links     []Link            `yaml:"links" json:"links"`
	Sound     bool              `yaml:"sound" json:"sound"`
}

type Wall struct {
	RotateSeconds int      `yaml:"rotateSeconds" json:"rotateSeconds"`
	HoursWindow   int      `yaml:"hoursWindow" json:"hoursWindow"`
	MinSeverity   string   `yaml:"minSeverity" json:"minSeverity"`
	Widgets       []string `yaml:"widgets" json:"widgets"`
	Ticker        bool     `yaml:"ticker" json:"ticker"`
	FlashOnNew    bool     `yaml:"flashOnNew" json:"flashOnNew"`
	Columns       int      `yaml:"columns" json:"columns"`
	// PerimeterWindow is the time window of the perimeter widget ("30d",
	// "72h", "2w"), the same as the Perimeter page by default.
	PerimeterWindow string `yaml:"perimeterWindow" json:"perimeterWindow"`
	// PerimeterTicker shows a full-width perimeter news ticker above the
	// widgets (on by default).
	PerimeterTicker *bool `yaml:"perimeterTicker,omitempty" json:"perimeterTicker,omitempty"`
}

// View is a named, saved filter shown as a tab in the dashboard.
type View struct {
	Name   string `yaml:"name" json:"name"`
	Filter Filter `yaml:"filter" json:"filter"`
}

type Link struct {
	Name string `yaml:"name" json:"name"`
	URL  string `yaml:"url" json:"url"`
}

var envRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(:-([^}]*))?\}`)

// ExpandEnv replaces ${VAR} and ${VAR:-default} with environment values, so
// secrets (API keys, webhooks) can come from Kubernetes Secrets.
func ExpandEnv(b []byte) []byte {
	return envRe.ReplaceAllFunc(b, func(m []byte) []byte {
		sub := envRe.FindSubmatch(m)
		if v, ok := os.LookupEnv(string(sub[1])); ok && v != "" {
			return []byte(v)
		}
		return sub[3]
	})
}

// Load reads the user configuration at path ("" means built-in only) and
// layers it over the defaults.
func Load(path string) (*Config, error) {
	var user []byte
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		user = b
	}
	return Parse(user)
}

// Parse layers user YAML over the built-in defaults.
func Parse(user []byte) (*Config, error) {
	cfg := &Config{}
	if err := yaml.Unmarshal(ExpandEnv(defaultYAML), cfg); err != nil {
		return nil, fmt.Errorf("default config: %w", err)
	}
	defaults := cfg.Sources
	cfg.Sources = nil

	var raw struct {
		IncludeDefaultSources *bool            `yaml:"includeDefaultSources"`
		Sources               []map[string]any `yaml:"sources"`
	}
	user = ExpandEnv(user)
	if len(strings.TrimSpace(string(user))) > 0 {
		if err := yaml.Unmarshal(user, cfg); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		if err := yaml.Unmarshal(user, &raw); err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
	}
	sources, err := mergeSources(defaults, raw.Sources, raw.IncludeDefaultSources == nil || *raw.IncludeDefaultSources)
	if err != nil {
		return nil, err
	}
	cfg.Sources = sources
	cfg.applyDefaults()
	return cfg, cfg.Validate()
}

func mergeSources(defaults []Source, user []map[string]any, includeDefaults bool) ([]Source, error) {
	var out []Source
	byName := map[string]int{}
	if includeDefaults {
		for _, s := range defaults {
			byName[s.Name] = len(out)
			out = append(out, s)
		}
	}
	for _, u := range user {
		name, _ := u["name"].(string)
		if name == "" {
			return nil, fmt.Errorf("source without name: %v", u)
		}
		base := map[string]any{}
		if i, ok := byName[name]; ok {
			b, _ := yaml.Marshal(out[i])
			_ = yaml.Unmarshal(b, &base)
		} else {
			for _, d := range defaults { // allow re-enabling a default even when includeDefaults=false
				if d.Name == name {
					b, _ := yaml.Marshal(d)
					_ = yaml.Unmarshal(b, &base)
				}
			}
		}
		for k, v := range u {
			base[k] = v
		}
		b, _ := yaml.Marshal(base)
		var s Source
		if err := yaml.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("source %q: %w", name, err)
		}
		if i, ok := byName[name]; ok {
			out[i] = s
		} else {
			byName[name] = len(out)
			out = append(out, s)
		}
	}
	return out, nil
}

func (c *Config) applyDefaults() {
	if c.Server.Listen == "" {
		c.Server.Listen = ":8080"
	}
	if c.Storage.Path == "" {
		c.Storage.Path = "vigie.db"
	}
	if c.HTTP.Timeout == 0 {
		c.HTTP.Timeout = 30 * time.Second
	}
	if c.HTTP.Concurrency <= 0 {
		c.HTTP.Concurrency = 4
	}
	if c.HTTP.MaxBodyBytes <= 0 {
		c.HTTP.MaxBodyBytes = 32 << 20
	}
	if c.HTTP.UserAgent == "" {
		c.HTTP.UserAgent = "Vigie/1 (+https://github.com/NergYR/vigie)"
	}
	if c.Enrich.Interval == 0 {
		c.Enrich.Interval = 6 * time.Hour
	}
	if c.Enrich.EPSSURL == "" {
		c.Enrich.EPSSURL = "https://api.first.org/data/v1/epss"
	}
	for i := range c.Sources {
		if c.Sources[i].Interval <= 0 {
			c.Sources[i].Interval = 30 * time.Minute
		}
		if c.Sources[i].Interval < time.Minute {
			c.Sources[i].Interval = time.Minute
		}
	}
	if c.UI.Wall.RotateSeconds <= 0 {
		c.UI.Wall.RotateSeconds = 15
	}
	if c.UI.Wall.HoursWindow <= 0 {
		c.UI.Wall.HoursWindow = 72
	}
	if c.UI.Wall.PerimeterWindow == "" {
		c.UI.Wall.PerimeterWindow = "30d"
	}
	if len(c.UI.Wall.Widgets) == 0 {
		c.UI.Wall.Widgets = []string{"counters", "perimeter", "critical", "kev", "vendors", "timeline", "sources", "firstreport"}
	}
}

var validTypes = map[string]bool{"nvd": true, "kev": true, "rss": true, "scrape": true, "json": true, "ghsa": true, "euvd": true}

// Validate checks the configuration for obvious mistakes.
var windowRe = regexp.MustCompile(`^[1-9][0-9]*[hdw]$`)

func (c *Config) Validate() error {
	if !windowRe.MatchString(c.UI.Wall.PerimeterWindow) {
		return fmt.Errorf("ui.wall.perimeterWindow: %q is not a window like 72h, 30d or 2w", c.UI.Wall.PerimeterWindow)
	}
	seen := map[string]bool{}
	for _, s := range c.Sources {
		if seen[s.Name] {
			return fmt.Errorf("duplicate source name %q", s.Name)
		}
		seen[s.Name] = true
		if !validTypes[s.Type] {
			return fmt.Errorf("source %q: unknown type %q", s.Name, s.Type)
		}
		if s.Type == "scrape" && (s.Scrape == nil || s.Scrape.Item == "") {
			return fmt.Errorf("source %q: scrape.item selector is required", s.Name)
		}
		if s.Type == "json" && s.JSON == nil {
			return fmt.Errorf("source %q: json mapping is required", s.Name)
		}
		if (s.Type == "rss" || s.Type == "scrape" || s.Type == "json") && s.URL == "" {
			return fmt.Errorf("source %q: url is required", s.Name)
		}
	}
	for _, a := range c.Assets {
		if a.Name == "" {
			return fmt.Errorf("asset without name")
		}
	}
	for _, n := range c.Notifiers {
		switch n.Type {
		case "webhook", "slack", "discord", "teams", "ntfy", "gotify", "mattermost":
		default:
			return fmt.Errorf("notifier %q: unknown type %q", n.Name, n.Type)
		}
	}
	return nil
}
