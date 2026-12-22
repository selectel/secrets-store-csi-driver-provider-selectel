// Package secrets reads secrets from Selectel Secrets Manager for a Mount request.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	secretsmanager "github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	smsecrets "github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/tidwall/gjson"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/auth"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/config"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/httpclient"
)

var (
	// ErrInvalidConfig marks a configuration the user has to fix, e.g. a bad caBundle.
	ErrInvalidConfig = errors.New("invalid configuration")
	// ErrUnauthenticated marks rejected credentials: Keystone 401, or Secrets Manager 401 after a retry.
	ErrUnauthenticated = errors.New("authentication failed")
	// ErrNotFound marks a missing secret, version or property.
	ErrNotFound = errors.New("not found")
)

// API is the part of the Secrets Manager SDK service the fetcher uses.
type API interface {
	Get(ctx context.Context, key string) (smsecrets.Secret, error)
	GetVersion(ctx context.Context, key string, version uint64) (smsecrets.SecretVersion, error)
}

// APIFactory builds an API client for a token. An empty apiURL means the SDK default.
type APIFactory func(token, apiURL string, httpClient *http.Client) (API, error)

// Result is one file to write into the pod volume.
type Result struct {
	FileName string
	Contents []byte
	Version  string // decimal version id of the secret
}

// Fetcher reads the objects of a Mount request.
type Fetcher struct {
	tokens  auth.TokenSource
	newAPI  APIFactory
	newHTTP func(caBundle []byte) (*http.Client, error)
}

// NewFetcher creates a Fetcher that takes Keystone tokens from tokens.
func NewFetcher(tokens auth.TokenSource) *Fetcher {
	return &Fetcher{tokens: tokens, newAPI: newSDKAPI, newHTTP: httpclient.NewCache().Client}
}

func newSDKAPI(token, apiURL string, httpClient *http.Client) (API, error) {
	opts := []secretsmanager.ClientOption{
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{KeystoneToken: token}),
		secretsmanager.WithCustomHTTPClient(httpClient),
	}
	if apiURL != "" {
		opts = append(opts, secretsmanager.WithCustomURLSecrets(apiURL))
	}
	client, err := secretsmanager.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("secrets manager client: %w", err)
	}
	return client.Secrets, nil
}

// session is the token and API client the objects of one Fetch share.
type session struct {
	f          *Fetcher
	cfg        config.Config
	creds      auth.Credentials
	httpClient *http.Client
	token      string
	api        API
}

// open requests a token (cached unless dropped by Invalidate) and builds the API client.
func (s *session) open(ctx context.Context) error {
	token, err := s.f.tokens.Token(ctx, s.creds, s.httpClient)
	if err != nil {
		if auth.IsUnauthorized(err) {
			return fmt.Errorf("%w: Keystone rejected the credentials", ErrUnauthenticated)
		}
		return fmt.Errorf("get Keystone token: %w", err)
	}
	api, err := s.f.newAPI(token, s.cfg.APIURL, s.httpClient)
	if err != nil {
		return err
	}
	s.token, s.api = token, api
	return nil
}

// Fetch reads every object of cfg in order.
func (f *Fetcher) Fetch(ctx context.Context, cfg config.Config) ([]Result, error) {
	httpClient, err := f.newHTTP(cfg.CABundle)
	if err != nil {
		if errors.Is(err, httpclient.ErrInvalidCABundle) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
		return nil, fmt.Errorf("build HTTP client: %w", err)
	}

	s := &session{
		f:   f,
		cfg: cfg,
		creds: auth.Credentials{
			AuthURL: cfg.AuthURL, AccountID: cfg.AccountID, ProjectID: cfg.ProjectID,
			Username: cfg.Username, Password: cfg.Password,
		},
		httpClient: httpClient,
	}
	if err := s.open(ctx); err != nil {
		return nil, err
	}

	results := make([]Result, 0, len(cfg.Objects))
	for _, obj := range cfg.Objects {
		result, err := s.fetchObject(ctx, obj)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, nil
}

func isUnauthorized(err error) bool {
	return errors.Is(err, secretsmanagererrors.ErrAuthTokenUnathorized) ||
		errors.Is(err, secretsmanagererrors.ErrUnauthorizedStatusText)
}

// fetchObject reads one object. A token rejected by Secrets Manager is dropped and the object
// is read once more with a new token.
func (s *session) fetchObject(ctx context.Context, obj config.Object) (Result, error) {
	version, err := s.read(ctx, obj)
	if isUnauthorized(err) {
		s.f.tokens.Invalidate(s.creds, s.token)
		if err := s.open(ctx); err != nil {
			return Result{}, err
		}
		version, err = s.read(ctx, obj)
		if isUnauthorized(err) {
			return Result{}, fmt.Errorf("%w: Secrets Manager rejected a new token", ErrUnauthenticated)
		}
	}
	if err != nil {
		return Result{}, mapReadError(err, obj)
	}

	value, err := version.DecodedValue()
	if err != nil {
		return Result{}, fmt.Errorf("decode value of secret %q: %w", obj.Key, err)
	}
	if obj.Property != "" {
		property := gjson.GetBytes(value, obj.Property)
		if !property.Exists() {
			return Result{}, fmt.Errorf("property %q not found in secret %q: %w", obj.Property, obj.Key, ErrNotFound)
		}
		value = []byte(property.String())
	}
	return Result{
		FileName: obj.FileName,
		Contents: value,
		Version:  strconv.FormatUint(uint64(version.VersionID), 10),
	}, nil
}

func (s *session) read(ctx context.Context, obj config.Object) (smsecrets.SecretVersion, error) {
	if obj.Latest {
		secret, err := s.api.Get(ctx, obj.Key)
		return secret.Version, err //nolint:wrapcheck // classified by mapReadError
	}
	return s.api.GetVersion(ctx, obj.Key, obj.Version) //nolint:wrapcheck // classified by mapReadError
}

func mapReadError(err error, obj config.Object) error {
	if errors.Is(err, secretsmanagererrors.ErrNotFoundStatusText) {
		if obj.Latest {
			return fmt.Errorf("secret %q not found: %w", obj.Key, ErrNotFound)
		}
		return fmt.Errorf("version %d of secret %q not found: %w", obj.Version, obj.Key, ErrNotFound)
	}
	return fmt.Errorf("read secret %q: %w", obj.Key, err)
}
