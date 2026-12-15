// Command vigie is a lightweight, real-time vulnerability watch board.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/NergYR/vigie/internal/api"
	"github.com/NergYR/vigie/internal/config"
	"github.com/NergYR/vigie/internal/demo"
	"github.com/NergYR/vigie/internal/engine"
	"github.com/NergYR/vigie/internal/model"
	"github.com/NergYR/vigie/internal/sources"
	"github.com/NergYR/vigie/internal/store"
	"github.com/NergYR/vigie/web"
)

// version is set at build time with -ldflags "-X main.version=..."
var version = "dev"

const usage = `Vigie - real-time vulnerability watch board

Usage:
  vigie [serve]              start the server (default)
  vigie demo                 start with fictional data and no network access (try the UI)
  vigie test-source NAME     fetch one source and print what it extracts (nothing is stored)
  vigie run-source NAME      fetch one source into the database and exit
  vigie config check         validate the configuration
  vigie config default       print the built-in configuration (sources catalog)
  vigie config sources       list configured sources
  vigie glpi ...             build perimeters from a GLPI export (vigie glpi help)
  vigie version

Flags (also as environment variables):
  -config  VIGIE_CONFIG   path to the YAML configuration (optional)
  -listen  VIGIE_LISTEN   listen address, overrides server.listen
  -db      VIGIE_DB       SQLite database path, overrides storage.path

Environment: VIGIE_LOG_LEVEL (debug|info|warn|error), VIGIE_LOG_FORMAT (text|json)
`

func main() {
	fl := flag.NewFlagSet("vigie", flag.ExitOnError)
	fl.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	cfgPath := fl.String("config", os.Getenv("VIGIE_CONFIG"), "configuration file")
	listen := fl.String("listen", os.Getenv("VIGIE_LISTEN"), "listen address")
	dbPath := fl.String("db", "", "database path")

	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	if cmd == "glpi" {
		runGLPI(args)
		return
	}
	// Accept flags anywhere: "vigie config check -config x.yaml".
	var rest []string
	for {
		_ = fl.Parse(args)
		args = fl.Args()
		if len(args) == 0 {
			break
		}
		rest = append(rest, args[0])
		args = args[1:]
	}

	log := newLogger()
	slog.SetDefault(log)

	if cmd == "version" {
		fmt.Println("vigie", version)
		return
	}
	if cmd == "config" && len(rest) > 0 && rest[0] == "default" {
		os.Stdout.Write(config.DefaultYAML())
		return
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal(log, "configuration", err)
	}
	if *listen != "" {
		cfg.Server.Listen = *listen
	}
	if *dbPath != "" {
		cfg.Storage.Path = *dbPath
	}

	switch cmd {
	case "serve":
		serve(log, *cfgPath, cfg, nil)
	case "demo":
		cfg = demo.Config(cfg)
		if *dbPath == "" {
			cfg.Storage.Path = ":memory:"
		}
		serve(log, "", cfg, func(ctx context.Context, e *engine.Engine) {
			if err := demo.Seed(ctx, e); err != nil {
				log.Error("demo seed", "err", err)
			}
		})
	case "config":
		sub := ""
		if len(rest) > 0 {
			sub = rest[0]
		}
		switch sub {
		case "check", "":
			fmt.Printf("configuration OK: %d sources (%d enabled), %d assets, %d notifiers\n",
				len(cfg.Sources), countEnabled(cfg), len(cfg.Assets), len(cfg.Notifiers))
		case "sources":
			for _, s := range cfg.Sources {
				state := "on "
				if !s.IsEnabled() {
					state = "off"
				}
				fmt.Printf("%s  %-22s %-7s %-9s every %-6s %s\n", state, s.Name, s.Type, s.Category, s.Interval, s.URL)
			}
		default:
			fmt.Fprint(os.Stderr, usage)
			os.Exit(2)
		}
	case "test-source", "run-source":
		if len(rest) == 0 {
			fatal(log, cmd, errors.New("source name required"))
		}
		runOne(log, *cfgPath, cfg, rest[0], cmd == "test-source")
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

func countEnabled(cfg *config.Config) int {
	n := 0
	for _, s := range cfg.Sources {
		if s.IsEnabled() {
			n++
		}
	}
	return n
}

func newLogger() *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(os.Getenv("VIGIE_LOG_LEVEL")) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if strings.ToLower(os.Getenv("VIGIE_LOG_FORMAT")) == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func fatal(log *slog.Logger, what string, err error) {
	log.Error(what, "err", err)
	os.Exit(1)
}

func serve(log *slog.Logger, cfgPath string, cfg *config.Config, init func(context.Context, *engine.Engine)) {
	st, err := store.Open(cfg.Storage.Path)
	if err != nil {
		fatal(log, "open database", err)
	}
	defer st.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	eng := engine.New(cfgPath, cfg, st, log)
	if init != nil {
		init(ctx, eng)
	}
	eng.Start(ctx)

	// SIGHUP reloads the configuration.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := eng.Reload(ctx); err != nil {
				log.Error("reload", "err", err)
			}
		}
	}()

	static, _ := fs.Sub(web.FS, "static")
	srv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           (&api.Server{E: eng, Static: static, Version: version, Log: log}).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	enabled := countEnabled(cfg)
	log.Info("vigie started", "version", version, "listen", cfg.Server.Listen, "db", cfg.Storage.Path,
		"sources", enabled, "assets", len(cfg.Assets), "notifiers", len(cfg.Notifiers))
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fatal(log, "http server", err)
	}
	log.Info("vigie stopped")
}

// runOne fetches a single source. In test mode, nothing is persisted and the
// extracted items are printed: the fastest way to tune a scraper.
func runOne(log *slog.Logger, cfgPath string, cfg *config.Config, name string, dry bool) {
	var sc *config.Source
	for i := range cfg.Sources {
		if cfg.Sources[i].Name == name {
			sc = &cfg.Sources[i]
		}
	}
	if sc == nil {
		fatal(log, "source", fmt.Errorf("unknown source %q (see: vigie config sources)", name))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if !dry {
		st, err := store.Open(cfg.Storage.Path)
		if err != nil {
			fatal(log, "open database", err)
		}
		defer st.Close()
		eng := engine.New(cfgPath, cfg, st, log)
		if err := eng.RunSource(ctx, name); err != nil {
			fatal(log, "run", err)
		}
		return
	}
	src, err := sources.New(*sc)
	if err != nil {
		fatal(log, "source", err)
	}
	state := store.SourceState{Name: name}
	env := &sources.Env{Cfg: *sc, HTTP: sources.NewFetcher(cfg.HTTP), State: &state, Now: time.Now().UTC(), Log: log, FirstRun: true}
	items, err := src.Fetch(ctx, env)
	if items == nil {
		items = []*model.Vuln{}
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(items)
	fmt.Fprintf(os.Stderr, "\n%d item(s) extracted from %s\n", len(items), name)
	if err != nil {
		fatal(log, "fetch", err)
	}
}
