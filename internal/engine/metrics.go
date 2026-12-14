package engine

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
)

// Metrics is a tiny Prometheus text-format registry (no dependency).
type Metrics struct {
	mu       sync.Mutex
	counters map[string]float64
	gauges   map[string]float64
	help     map[string]string
}

func NewMetrics() *Metrics {
	return &Metrics{counters: map[string]float64{}, gauges: map[string]float64{}, help: map[string]string{
		"vigie_source_runs_total":           "Source runs by status.",
		"vigie_source_items_total":          "Items ingested per source.",
		"vigie_source_new_total":            "New vulnerabilities first reported by a source.",
		"vigie_source_last_success_seconds": "Unix time of the last successful run.",
		"vigie_source_duration_seconds":     "Duration of the last run.",
		"vigie_vulnerabilities":             "Stored vulnerabilities.",
		"vigie_notifications_total":         "Notifications sent by status.",
		"vigie_sse_clients":                 "Connected live clients.",
	}}
}

func key(name string, labels ...string) string {
	if len(labels) == 0 {
		return name
	}
	var parts []string
	for i := 0; i+1 < len(labels); i += 2 {
		parts = append(parts, fmt.Sprintf(`%s=%q`, labels[i], labels[i+1]))
	}
	return name + "{" + strings.Join(parts, ",") + "}"
}

func (m *Metrics) Add(name string, v float64, labels ...string) {
	m.mu.Lock()
	m.counters[key(name, labels...)] += v
	m.mu.Unlock()
}

func (m *Metrics) Set(name string, v float64, labels ...string) {
	m.mu.Lock()
	m.gauges[key(name, labels...)] = v
	m.mu.Unlock()
}

// Write renders the registry in Prometheus exposition format.
func (m *Metrics) Write(w io.Writer) {
	m.mu.Lock()
	defer m.mu.Unlock()
	emit := func(kind string, vals map[string]float64) {
		byName := map[string][]string{}
		for k := range vals {
			n := k
			if i := strings.IndexByte(k, '{'); i >= 0 {
				n = k[:i]
			}
			byName[n] = append(byName[n], k)
		}
		names := make([]string, 0, len(byName))
		for n := range byName {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if h := m.help[n]; h != "" {
				fmt.Fprintf(w, "# HELP %s %s\n", n, h)
			}
			fmt.Fprintf(w, "# TYPE %s %s\n", n, kind)
			ks := byName[n]
			sort.Strings(ks)
			for _, k := range ks {
				fmt.Fprintf(w, "%s %g\n", k, vals[k])
			}
		}
	}
	emit("counter", m.counters)
	emit("gauge", m.gauges)
}
