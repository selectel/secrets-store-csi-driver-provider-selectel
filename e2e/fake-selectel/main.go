// Command fake-selectel runs the in-memory Keystone and Secrets Manager fake for kind e2e.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/fakeselectel"
)

type seeds []string

func (s *seeds) String() string     { return strings.Join(*s, ",") }
func (s *seeds) Set(v string) error { *s = append(*s, v); return nil }

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	var seed seeds
	listen := flag.String("listen", ":8080", "API listen address")
	adminListen := flag.String("admin-listen", ":8081", "admin listen address")
	username := flag.String("username", "", "accepted service user name")
	password := flag.String("password", "", "accepted service user password")
	accountID := flag.String("account-id", "", "accepted account id")
	projectID := flag.String("project-id", "", "accepted project id")
	flag.Var(&seed, "seed", "initial secret as key=value (repeatable)")
	flag.Parse()

	fake := fakeselectel.New(fakeselectel.Options{
		Username: *username, Password: *password, AccountID: *accountID, ProjectID: *projectID,
	})
	for _, kv := range seed {
		key, value, ok := strings.Cut(kv, "=")
		if !ok || key == "" {
			return fmt.Errorf("invalid --seed %q, want key=value", kv)
		}
		fake.SetSecret(key, []byte(value))
	}

	servers := []*http.Server{
		{Addr: *listen, Handler: fake, ReadHeaderTimeout: 10 * time.Second},
		{Addr: *adminListen, Handler: fake.AdminHandler(), ReadHeaderTimeout: 10 * time.Second},
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()

	errs := make(chan error, len(servers))
	for _, srv := range servers {
		go func() {
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errs <- err
			}
		}()
	}

	select {
	case err := <-errs:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return err
		}
	}
	return nil
}
