package secrets

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	smsecrets "github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/config"
)

type stubAPI struct {
	get func() (smsecrets.Secret, error)
}

func (a *stubAPI) Get(context.Context, string) (smsecrets.Secret, error) {
	return a.get()
}

func (a *stubAPI) GetVersion(context.Context, string, uint64) (smsecrets.SecretVersion, error) {
	return smsecrets.SecretVersion{}, errors.New("unexpected GetVersion")
}

func stubFetcher(api API) *Fetcher {
	f := NewFetcher()
	f.newAPI = func(clientKey, *http.Client) (API, error) { return api, nil }
	return f
}

func stubConfig() config.Config {
	return config.Config{
		AuthURL: "http://keystone.invalid/v3", AccountID: "acc", ProjectID: "proj",
		Username: "user", Password: "pw",
		Objects: []config.Object{{Key: "db", Latest: true, FileName: "db"}},
	}
}

func TestFetchRejectedTokenIsUnauthenticated(t *testing.T) {
	for _, sentinel := range []error{
		secretsmanagererrors.ErrAuthTokenUnathorized,
		secretsmanagererrors.ErrUnauthorizedStatusText,
		secretsmanagererrors.ErrInvalidCredentials,
	} {
		t.Run(sentinel.Error(), func(t *testing.T) {
			api := &stubAPI{get: func() (smsecrets.Secret, error) {
				return smsecrets.Secret{}, secretsmanagererrors.Error{Err: sentinel, Desc: "rejected"}
			}}

			_, err := stubFetcher(api).Fetch(context.Background(), stubConfig())

			assert.ErrorIs(t, err, ErrUnauthenticated)
		})
	}
}

func TestFetchInvalidBase64IsInternal(t *testing.T) {
	api := &stubAPI{get: func() (smsecrets.Secret, error) {
		return smsecrets.Secret{Version: smsecrets.SecretVersion{Value: "%%%", VersionID: 1}}, nil
	}}

	_, err := stubFetcher(api).Fetch(context.Background(), stubConfig())

	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
	assert.NotErrorIs(t, err, ErrUnauthenticated)
	assert.NotErrorIs(t, err, ErrInvalidConfig)
	assert.NotContains(t, err.Error(), "%%%")
}

// countClients counts the SDK clients the fetcher builds.
func countClients(f *Fetcher) *atomic.Int32 {
	var built atomic.Int32
	newAPI := f.newAPI
	f.newAPI = func(key clientKey, httpClient *http.Client) (API, error) {
		built.Add(1)
		return newAPI(key, httpClient)
	}
	return &built
}

func TestFetchReusesClientAndToken(t *testing.T) {
	fake, srv := newFake(t)
	fake.SetSecret("db", []byte("v1"))
	fetcher := NewFetcher()
	built := countClients(fetcher)

	for range 3 {
		_, err := fetcher.Fetch(context.Background(), configFor(srv, latest("db")))
		require.NoError(t, err)
	}

	assert.Equal(t, int32(1), built.Load())
	assert.Equal(t, 1, fake.KeystoneCalls())
}

func TestFetchBuildsNewClientWhenConfigChanges(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	changes := map[string]func(*config.Config){
		"authURL":   func(c *config.Config) { c.AuthURL = "http://other.invalid/v3" },
		"accountID": func(c *config.Config) { c.AccountID = "other" },
		"projectID": func(c *config.Config) { c.ProjectID = "other" },
		"username":  func(c *config.Config) { c.Username = "other" },
		"password":  func(c *config.Config) { c.Password = "rotated" },
		"caBundle":  func(c *config.Config) { c.CABundle = ca },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			fetcher := stubFetcher(&stubAPI{get: func() (smsecrets.Secret, error) {
				return smsecrets.Secret{}, nil
			}})
			built := countClients(fetcher)
			cfg := stubConfig()
			_, err := fetcher.Fetch(context.Background(), cfg)
			require.NoError(t, err)

			change(&cfg)
			for range 2 {
				_, err = fetcher.Fetch(context.Background(), cfg)
				require.NoError(t, err)
			}

			assert.Equal(t, int32(2), built.Load())
		})
	}
}

func TestClientCacheEvictsLeastRecentlyUsed(t *testing.T) {
	fetcher := newFetcher(2)
	built := countClients(fetcher)
	client := func(password string) {
		t.Helper()
		cfg := stubConfig()
		cfg.Password = password
		_, err := fetcher.client(cfg)
		require.NoError(t, err)
	}

	client("a")
	client("b")
	client("a")
	client("c") // evicts b
	client("a")
	assert.Equal(t, int32(3), built.Load())
	client("b")
	assert.Equal(t, int32(4), built.Load())
}

func TestClientIsBuiltOnceForConcurrentMounts(t *testing.T) {
	fetcher := NewFetcher()
	built := countClients(fetcher)

	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			_, err := fetcher.client(stubConfig())
			assert.NoError(t, err)
		})
	}
	wg.Wait()

	assert.Equal(t, int32(1), built.Load())
}

func TestInvalidCABundleIsNotCached(t *testing.T) {
	fetcher := NewFetcher()
	cfg := stubConfig()
	cfg.CABundle = []byte("x")

	for range 2 {
		_, err := fetcher.client(cfg)
		require.ErrorIs(t, err, ErrInvalidConfig)
	}
	assert.Zero(t, fetcher.clients.Len())
}

// failingAPI is a Keystone that works and a Secrets Manager that answers 503.
func failingAPI(t *testing.T) (*atomic.Int32, config.Config) {
	t.Helper()
	fake, _ := newFake(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/secrets-manager/") {
			calls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		fake.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return &calls, configFor(srv, latest("db"))
}

func TestFetchRetriesTransientErrorTwice(t *testing.T) {
	calls, cfg := failingAPI(t)
	start := time.Now()

	_, err := NewFetcher().Fetch(context.Background(), cfg)

	require.Error(t, err)
	assert.Equal(t, int32(3), calls.Load())
	assert.GreaterOrEqual(t, time.Since(start), 2*time.Second)
}

func TestFetchStopsRetryingWhenContextIsDone(t *testing.T) {
	calls, cfg := failingAPI(t)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()

	_, err := NewFetcher().Fetch(ctx, cfg)

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 900*time.Millisecond)
	assert.Equal(t, int32(1), calls.Load())
}
