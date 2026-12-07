package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sebdraven/gjallarhorn/internal/api"
	"github.com/sebdraven/gjallarhorn/internal/config"
	"github.com/sebdraven/gjallarhorn/internal/loglist"
	"github.com/sebdraven/gjallarhorn/internal/match"
	"github.com/sebdraven/gjallarhorn/internal/store"
	"github.com/sebdraven/gjallarhorn/internal/tail"
)

var version = "dev"

func main() {
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	cfg, err := config.Load(os.LookupEnv)
	if err != nil {
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("fatal", "err", fmt.Errorf("configuration: %w", err))
		os.Exit(1)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel}))
	slog.SetDefault(logger)
	if err := run(cfg, logger); err != nil {
		logger.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(cfg *config.Config, logger *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger.Info("starting", "version", version, "http_addr", cfg.HTTPAddr, "log_list", cfg.LogListURL,
		"log_level", cfg.LogLevel)

	st, err := store.Open(ctx, cfg.PGDSN)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		return err
	}

	watch := match.NewLive()
	srv := api.New(st, watch, cfg.Token, logger)
	if err := srv.ReloadWatch(ctx); err != nil {
		return err
	}
	logger.Info("watchlist loaded", "size", watch.Load().Len())

	httpSrv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	httpErr := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErr <- err
		}
	}()

	userAgent := cfg.UserAgent(version)
	tailOpts := tail.DefaultOptions()
	factory := func(l loglist.Log) (tail.Tailer, error) {
		lg := logger.With("log_id", l.ID, "log_url", l.URL)
		switch l.Kind {
		case loglist.KindStaticCT:
			src, err := tail.NewSunlightSource(l, userAgent, cfg.Concurrency, lg)
			if err != nil {
				return nil, err
			}
			return tail.NewStaticCT(l, src, st, watch, lg, tailOpts), nil
		default:
			return nil, fmt.Errorf("unsupported log kind %q", l.Kind)
		}
	}
	mgr := tail.NewManager(ctx, factory, logger)

	fetcher := &loglist.Fetcher{
		Client:    &http.Client{Timeout: time.Minute},
		URL:       cfg.LogListURL,
		UserAgent: userAgent,
		Logger:    logger,
	}
	pollDone := make(chan struct{})
	go func() {
		defer close(pollDone)
		loglist.Poll(ctx, cfg.LogListRefresh, fetcher.Fetch, mgr.Sync, logger)
	}()

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("shutting down")
	case err := <-httpErr:
		runErr = fmt.Errorf("http server: %w", err)
		stop()
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("http shutdown", "err", err)
	}
	<-pollDone
	mgr.Stop()
	logger.Info("stopped")
	return runErr
}
