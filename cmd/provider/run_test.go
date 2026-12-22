package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/server"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/version"
)

func startRun(t *testing.T, prepare func(endpoint string)) (cancel context.CancelFunc, done <-chan error, endpoint, healthURL string) {
	t.Helper()

	dir, err := os.MkdirTemp("/tmp", "sscp")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	endpoint = filepath.Join(dir, "p.sock")
	if prepare != nil {
		prepare(endpoint)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())

	log := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan error, 1)
	go func() {
		defer close(ch)
		ch <- run(ctx, options{endpoint: endpoint, healthAddr: addr, provider: server.New(nil, log), log: log})
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-ch:
			assert.NoError(t, err)
		case <-time.After(15 * time.Second):
		}
	})

	healthURL = "http://" + addr
	require.Eventually(t, func() bool {
		resp, err := http.Get(healthURL + "/healthz") //nolint:noctx // test
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 5*time.Second, 20*time.Millisecond)
	return cancel, ch, endpoint, healthURL
}

func dial(t *testing.T, endpoint string) *grpc.ClientConn {
	t.Helper()
	conn, err := grpc.NewClient("unix://"+endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestRunServesVersionAndHealth(t *testing.T) {
	_, _, endpoint, healthURL := startRun(t, nil)
	conn := dial(t, endpoint)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := v1alpha1.NewCSIDriverProviderClient(conn).Version(ctx, &v1alpha1.VersionRequest{Version: "v1alpha1"})
	require.NoError(t, err)
	assert.Equal(t, version.RuntimeName, resp.RuntimeName)

	h, err := healthpb.NewHealthClient(conn).Check(ctx, &healthpb.HealthCheckRequest{})
	require.NoError(t, err)
	assert.Equal(t, healthpb.HealthCheckResponse_SERVING, h.Status)

	r, err := http.Get(healthURL + "/healthz") //nolint:noctx // test
	require.NoError(t, err)
	_ = r.Body.Close()
	assert.Equal(t, http.StatusOK, r.StatusCode)
}

func TestRunReplacesStaleSocket(t *testing.T) {
	_, _, endpoint, _ := startRun(t, func(endpoint string) {
		require.NoError(t, os.WriteFile(endpoint, []byte("stale"), 0o600))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resp, err := v1alpha1.NewCSIDriverProviderClient(dial(t, endpoint)).Version(ctx, &v1alpha1.VersionRequest{Version: "v1alpha1"})
	require.NoError(t, err)
	assert.Equal(t, version.RuntimeName, resp.RuntimeName)
}

func TestRunStopsOnCancelAndRemovesSocket(t *testing.T) {
	cancel, done, endpoint, healthURL := startRun(t, nil)

	cancel()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("run did not stop in 5s")
	}

	_, err := os.Stat(endpoint)
	assert.True(t, errors.Is(err, os.ErrNotExist))
	resp, err := http.Get(healthURL + "/healthz") //nolint:noctx // test
	if err == nil {
		_ = resp.Body.Close()
	}
	assert.Error(t, err)
}
