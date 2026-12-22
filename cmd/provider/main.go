// Command provider is a Secrets Store CSI driver provider for Selectel Secrets Manager.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/auth"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/secrets"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/server"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/version"
)

func main() {
	os.Exit(realMain())
}

func realMain() int {
	endpoint := flag.String("endpoint", "/var/run/secrets-store-csi-providers/selectel.sock", "unix socket path of the provider")
	healthAddr := flag.String("health-addr", ":8080", "address of the HTTP health endpoint")
	logLevel := flag.String("log-level", "info", "log level: debug, info, warn, error")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.RuntimeName, version.Version)
		return 0
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintf(os.Stderr, "invalid --log-level %q: %v\n", *logLevel, err)
		return 2
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	err := run(ctx, options{
		endpoint:   strings.TrimPrefix(*endpoint, "unix://"),
		healthAddr: *healthAddr,
		provider:   server.New(secrets.NewFetcher(auth.NewTokenCache()), log),
		log:        log,
	})
	if err != nil {
		log.Error("provider failed", "error", err)
		return 1
	}
	return 0
}
