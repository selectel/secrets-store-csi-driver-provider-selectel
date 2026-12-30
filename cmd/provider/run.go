package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"
)

const (
	gracefulStopTimeout = 10 * time.Second
	readHeaderTimeout   = 5 * time.Second
)

type options struct {
	endpoint   string
	healthAddr string
	provider   v1alpha1.CSIDriverProviderServer
	log        *slog.Logger
}

func run(ctx context.Context, o options) error {
	if err := os.Remove(o.endpoint); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	lis, err := net.Listen("unix", o.endpoint)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", o.endpoint, err)
	}
	defer func() { _ = os.Remove(o.endpoint) }()

	healthLis, err := net.Listen("tcp", o.healthAddr)
	if err != nil {
		_ = lis.Close()
		return fmt.Errorf("listen on %s: %w", o.healthAddr, err)
	}

	grpcServer := grpc.NewServer()
	v1alpha1.RegisterCSIDriverProviderServer(grpcServer, o.provider)
	healthServer := health.NewServer()
	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcServer, healthServer)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		resp, err := healthServer.Check(r.Context(), &healthpb.HealthCheckRequest{})
		if err != nil || resp.GetStatus() != healthpb.HealthCheckResponse_SERVING {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	httpServer := &http.Server{Handler: mux, ReadHeaderTimeout: readHeaderTimeout}

	errCh := make(chan error, 2)
	go func() {
		if err := grpcServer.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			errCh <- fmt.Errorf("grpc serve: %w", err)
		}
	}()
	go func() {
		if err := httpServer.Serve(healthLis); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("health serve: %w", err)
		}
	}()
	o.log.Info("provider started", "endpoint", o.endpoint, "healthAddr", o.healthAddr)

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errCh:
	}

	healthServer.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	stopped := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(gracefulStopTimeout):
		grpcServer.Stop()
		<-stopped
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gracefulStopTimeout)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil && runErr == nil {
		runErr = fmt.Errorf("health shutdown: %w", err)
	}
	o.log.Info("provider stopped")
	return runErr
}
