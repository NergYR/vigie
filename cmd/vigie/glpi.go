package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/NergYR/vigie/internal/glpi"
)

const glpiUsage = `vigie glpi - build perimeters from a GLPI inventory export

Usage:
  vigie glpi assets EXPORT.csv [-o perimeters.yaml] [flags]
      One perimeter per entity (customer), one component per product and
      version. Output: Helm values (config.assets) by default.
        -o FILE           output file (default: stdout)
        -format helm|config
                          helm: "config: assets:" for helm -f (default)
                          config: "assets:" to paste into vigie.yaml
        -level N          entity depth defining a perimeter, 1 = first level
                          under the root entity (default 1)
        -keep-code        keep the numeric prefix of entity names (026686_Client1)
        -criticality C    criticality of every perimeter (critical|high|medium|low)
        -rules FILE       extra mapping rules, tried before the built-in ones

  vigie glpi anonymize EXPORT.csv -o anon.csv -map mapping.json
      Replace customers, device names and locations by tokens and blank serial
      numbers, IP addresses and UUIDs. Keep mapping.json private.

  vigie glpi restore FILE -map mapping.json [-o restored.yaml]
      Put the real names back in a file produced from an anonymized export.

  vigie glpi rules
      Print the built-in mapping rules.
`

func runGLPI(args []string) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(os.Stderr, glpiUsage)
		os.Exit(2)
	}
	sub, args := args[0], args[1:]
	fl := flag.NewFlagSet("vigie glpi "+sub, flag.ExitOnError)
	fl.Usage = func() { fmt.Fprint(os.Stderr, glpiUsage) }
	out := fl.String("o", "", "output file")
	format := fl.String("format", "helm", "helm or config")
	level := fl.Int("level", 1, "entity level")
	keepCode := fl.Bool("keep-code", false, "keep entity code")
	crit := fl.String("criticality", "", "criticality")
	rulesFile := fl.String("rules", "", "extra rules")
	mapFile := fl.String("map", "", "mapping file")
	var pos []string
	for {
		_ = fl.Parse(args)
		args = fl.Args()
		if len(args) == 0 {
			break
		}
		pos, args = append(pos, args[0]), args[1:]
	}
	fail := func(format string, a ...any) {
		fmt.Fprintf(os.Stderr, "vigie glpi %s: %s\n", sub, fmt.Sprintf(format, a...))
		os.Exit(1)
	}
	write := func(b []byte, perm os.FileMode) {
		if *out == "" {
			_, _ = os.Stdout.Write(b)
			return
		}
		if err := os.WriteFile(*out, b, perm); err != nil {
			fail("%v", err)
		}
	}
	readExport := func() *glpi.Export {
		if len(pos) != 1 {
			fail("expected one GLPI export file")
		}
		f, err := os.Open(pos[0])
		if err != nil {
			fail("%v", err)
		}
		defer f.Close()
		e, err := glpi.Parse(f)
		if err != nil {
			fail("%s: %v", pos[0], err)
		}
		return e
	}

	switch sub {
	case "rules":
		rules, _ := glpi.LoadRules(nil)
		for _, r := range rules {
			id := r.CPE
			if id == "" {
				id = "product " + r.Product
			}
			fmt.Printf("%-22s %-45s %v\n", r.Name, id, r.Match)
		}
	case "assets":
		e := readExport()
		var extra []byte
		if *rulesFile != "" {
			b, err := os.ReadFile(*rulesFile)
			if err != nil {
				fail("%v", err)
			}
			extra = b
		}
		rules, err := glpi.LoadRules(extra)
		if err != nil {
			fail("%v", err)
		}
		if *format != "helm" && *format != "config" {
			fail("-format must be helm or config")
		}
		switch *crit {
		case "", "critical", "high", "medium", "low":
		default:
			fail("-criticality must be critical, high, medium or low")
		}
		res, err := glpi.Build(e.Rows, rules, glpi.Options{Level: *level, KeepCode: *keepCode, Criticality: *crit,
			Helm: *format == "helm", Source: filepath.Base(pos[0])})
		if err != nil {
			fail("%v", err)
		}
		write(res.YAML, 0o644)
		fmt.Fprintf(os.Stderr, "%d rows: %d recognized -> %d perimeters, %d components\n", res.Rows, res.Matched, res.Assets, res.Components)
		if len(res.Empty) > 0 {
			fmt.Fprintf(os.Stderr, "entities without any recognized device (skipped): %s\n", strings.Join(res.Empty, ", "))
		}
		if n := len(res.Unmatched); n > 0 {
			fmt.Fprintf(os.Stderr, "%d kind(s) of devices not recognized (listed as comments in the output):\n", n)
			for i, u := range res.Unmatched {
				if i == 15 {
					fmt.Fprintf(os.Stderr, "  ... and %d more\n", n-15)
					break
				}
				fmt.Fprintf(os.Stderr, "  %4d  %s\n", u.Count, u.Key)
			}
		}
	case "anonymize":
		if *mapFile == "" || *out == "" {
			fail("-o and -map are required")
		}
		e := readExport()
		csvb, m, err := glpi.Anonymize(e)
		if err != nil {
			fail("%v", err)
		}
		if err := os.WriteFile(*mapFile, m.JSON(), 0o600); err != nil {
			fail("%v", err)
		}
		write(csvb, 0o644)
		fmt.Fprintf(os.Stderr, "%d rows anonymized -> %s\nmapping -> %s (keep it private: it holds the real names)\n", len(e.Rows), *out, *mapFile)
	case "restore":
		if *mapFile == "" || len(pos) != 1 {
			fail("usage: vigie glpi restore FILE -map mapping.json [-o out]")
		}
		mb, err := os.ReadFile(*mapFile)
		if err != nil {
			fail("%v", err)
		}
		m, err := glpi.LoadMapping(mb)
		if err != nil {
			fail("%v", err)
		}
		b, err := os.ReadFile(pos[0])
		if err != nil {
			fail("%v", err)
		}
		ext := strings.ToLower(filepath.Ext(pos[0]))
		res, err := m.Restore(b, ext == ".yaml" || ext == ".yml")
		if err != nil {
			fail("%v", err)
		}
		write(res, 0o644)
	default:
		fail("unknown subcommand (assets, anonymize, restore, rules)")
	}
}
