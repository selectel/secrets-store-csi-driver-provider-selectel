package secrets

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	smsecrets "github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/auth"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/config"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/httpclient"
)

// stubTokens issues tokens "token-1", "token-2", ... and records invalidations.
type stubTokens struct {
	issued      atomic.Int32
	invalidated []string
}

func (s *stubTokens) Token(context.Context, auth.Credentials, *http.Client) (string, error) {
	return "token-" + strconv.Itoa(int(s.issued.Add(1))), nil
}

func (s *stubTokens) Invalidate(_ auth.Credentials, rejected string) {
	s.invalidated = append(s.invalidated, rejected)
}

type stubAPI struct {
	get   func(call int) (smsecrets.Secret, error)
	calls int
}

func (a *stubAPI) Get(context.Context, string) (smsecrets.Secret, error) {
	a.calls++
	return a.get(a.calls)
}

func (a *stubAPI) GetVersion(context.Context, string, uint64) (smsecrets.SecretVersion, error) {
	return smsecrets.SecretVersion{}, errors.New("unexpected GetVersion")
}

func stubFetcher(tokens auth.TokenSource, api API) *Fetcher {
	return &Fetcher{
		tokens:  tokens,
		newAPI:  func(string, string, *http.Client) (API, error) { return api, nil },
		newHTTP: httpclient.New,
	}
}

func unauthorized() error {
	return secretsmanagererrors.Error{Err: secretsmanagererrors.ErrUnauthorizedStatusText, Desc: "expired"}
}

func stubConfig() config.Config {
	return config.Config{
		AuthURL: "http://keystone.invalid/v3", AccountID: "acc", ProjectID: "proj",
		Username: "user", Password: "pw",
		Objects: []config.Object{{Key: "db", Latest: true, FileName: "db"}},
	}
}

func TestFetchUnauthorizedStatusTextRetries(t *testing.T) {
	tokens := &stubTokens{}
	api := &stubAPI{get: func(call int) (smsecrets.Secret, error) {
		if call == 1 {
			return smsecrets.Secret{}, unauthorized()
		}
		return smsecrets.Secret{Version: smsecrets.SecretVersion{Value: "djE=", VersionID: 3}}, nil
	}}

	got, err := stubFetcher(tokens, api).Fetch(context.Background(), stubConfig())

	require.NoError(t, err)
	assert.Equal(t, []Result{{FileName: "db", Contents: []byte("v1"), Version: "3"}}, got)
	assert.Equal(t, []string{"token-1"}, tokens.invalidated)
}

func TestFetchPersistent401IsUnauthenticated(t *testing.T) {
	api := &stubAPI{get: func(int) (smsecrets.Secret, error) {
		return smsecrets.Secret{}, secretsmanagererrors.Error{
			Err: secretsmanagererrors.ErrAuthTokenUnathorized, Desc: secretsmanagererrors.AuthErrorCode,
		}
	}}

	_, err := stubFetcher(&stubTokens{}, api).Fetch(context.Background(), stubConfig())

	require.ErrorIs(t, err, ErrUnauthenticated)
	assert.Equal(t, 2, api.calls)
}

func TestFetchInvalidBase64IsInternal(t *testing.T) {
	api := &stubAPI{get: func(int) (smsecrets.Secret, error) {
		return smsecrets.Secret{Version: smsecrets.SecretVersion{Value: "%%%", VersionID: 1}}, nil
	}}

	_, err := stubFetcher(&stubTokens{}, api).Fetch(context.Background(), stubConfig())

	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotFound)
	assert.NotErrorIs(t, err, ErrUnauthenticated)
	assert.NotErrorIs(t, err, ErrInvalidConfig)
	assert.NotContains(t, err.Error(), "%%%")
}
