package secrets

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/auth"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/config"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/fakeselectel"
)

const (
	testPassword = "s3cret-password"
	testAccount  = "acc"
	testProject  = "proj"
	testUser     = "user"
)

func newFake(t *testing.T) (*fakeselectel.Server, *httptest.Server) {
	t.Helper()
	fake := fakeselectel.New(fakeselectel.Options{
		Username: testUser, Password: testPassword, AccountID: testAccount, ProjectID: testProject,
	})
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	return fake, srv
}

func configFor(srv *httptest.Server, objects ...config.Object) config.Config {
	return config.Config{
		AccountID: testAccount,
		ProjectID: testProject,
		AuthURL:   srv.URL + "/identity/v3",
		APIURL:    srv.URL + "/secrets-manager/",
		Username:  testUser,
		Password:  testPassword,
		FileMode:  0o644,
		Objects:   objects,
	}
}

func latest(key string) config.Object {
	return config.Object{Key: key, Latest: true, FileName: key}
}

func TestFetchLatest(t *testing.T) {
	fake, srv := newFake(t)
	fake.SetSecret("db", []byte("v1"))
	fake.SetSecret("db", []byte("v2"))

	got, err := NewFetcher(auth.NewTokenCache()).Fetch(context.Background(), configFor(srv, latest("db")))

	require.NoError(t, err)
	assert.Equal(t, []Result{{FileName: "db", Contents: []byte("v2"), Version: "2"}}, got)
}

func TestFetchVersion(t *testing.T) {
	fake, srv := newFake(t)
	fake.SetSecret("db", []byte("v1"))
	fake.SetSecret("db", []byte("v2"))
	obj := config.Object{Key: "db", Version: 1, FileName: "db"}

	got, err := NewFetcher(auth.NewTokenCache()).Fetch(context.Background(), configFor(srv, obj))

	require.NoError(t, err)
	assert.Equal(t, []Result{{FileName: "db", Contents: []byte("v1"), Version: "1"}}, got)
}

func TestFetchProperty(t *testing.T) {
	fake, srv := newFake(t)
	fake.SetSecret("db", []byte(`{"user":"app","password":"pw","a":{"b":"nested"}}`))
	password := config.Object{Key: "db", Latest: true, Property: "password", FileName: "db-password"}
	nested := config.Object{Key: "db", Latest: true, Property: "a.b", FileName: "db-nested"}

	got, err := NewFetcher(auth.NewTokenCache()).Fetch(context.Background(), configFor(srv, password, nested))

	require.NoError(t, err)
	assert.Equal(t, []Result{
		{FileName: "db-password", Contents: []byte("pw"), Version: "1"},
		{FileName: "db-nested", Contents: []byte("nested"), Version: "1"},
	}, got)
}

func TestFetchPropertyErrors(t *testing.T) {
	tests := map[string]struct {
		value    string
		property string
	}{
		"missing property": {value: `{"user":"app-user-value"}`, property: "password"},
		"not JSON":         {value: "plain-text-value", property: "password"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			fake, srv := newFake(t)
			fake.SetSecret("db", []byte(tt.value))
			obj := config.Object{Key: "db", Latest: true, Property: tt.property, FileName: "db"}

			_, err := NewFetcher(auth.NewTokenCache()).Fetch(context.Background(), configFor(srv, obj))

			require.ErrorIs(t, err, ErrNotFound)
			assert.Contains(t, err.Error(), `"db"`)
			assert.Contains(t, err.Error(), `"password"`)
			assert.NotContains(t, err.Error(), tt.value)
			assert.NotContains(t, err.Error(), "app-user-value")
		})
	}
}

func TestFetchNotFound(t *testing.T) {
	fake, srv := newFake(t)
	fake.SetSecret("db", []byte("v1"))
	tests := map[string]config.Object{
		"unknown key":     latest("missing"),
		"unknown version": {Key: "db", Version: 7, FileName: "db"},
	}
	for name, obj := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := NewFetcher(auth.NewTokenCache()).Fetch(context.Background(), configFor(srv, obj))

			require.ErrorIs(t, err, ErrNotFound)
			assert.Contains(t, err.Error(), obj.Key)
		})
	}
}

func TestFetchRetriesOnceAfterRevokedToken(t *testing.T) {
	fake, srv := newFake(t)
	fake.SetSecret("db", []byte("v1"))
	fetcher := NewFetcher(auth.NewTokenCache())
	cfg := configFor(srv, latest("db"))
	_, err := fetcher.Fetch(context.Background(), cfg)
	require.NoError(t, err)

	fake.RevokeTokens()
	got, err := fetcher.Fetch(context.Background(), cfg)

	require.NoError(t, err)
	assert.Equal(t, []byte("v1"), got[0].Contents)
	assert.Equal(t, 2, fake.KeystoneCalls())
}

func TestFetchWrongPasswordIsUnauthenticated(t *testing.T) {
	fake, srv := newFake(t)
	fake.SetSecret("db", []byte("v1"))
	cfg := configFor(srv, latest("db"))
	cfg.Password = "wrong-password-value"

	_, err := NewFetcher(auth.NewTokenCache()).Fetch(context.Background(), cfg)

	require.ErrorIs(t, err, ErrUnauthenticated)
	assert.NotContains(t, err.Error(), "wrong-password-value")
	assert.NotContains(t, err.Error(), testPassword)
}

func TestFetchInvalidCABundle(t *testing.T) {
	_, srv := newFake(t)
	cfg := configFor(srv, latest("db"))
	cfg.CABundle = []byte("x")

	_, err := NewFetcher(auth.NewTokenCache()).Fetch(context.Background(), cfg)

	assert.ErrorIs(t, err, ErrInvalidConfig)
}

func TestNewFetcherReusesHTTPClient(t *testing.T) {
	fetcher := NewFetcher(auth.NewTokenCache())

	first, err := fetcher.newHTTP(nil)
	require.NoError(t, err)
	second, err := fetcher.newHTTP(nil)
	require.NoError(t, err)

	assert.Same(t, first, second)
}
