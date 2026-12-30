// Package secrets reads secrets from Selectel Secrets Manager for a Mount request.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	secretsmanager "github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	smsecrets "github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/tidwall/gjson"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/config"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/httpclient"
)

const (
	// maxRetries and retryInterval are the retries of the SDK after transient errors.
	maxRetries    = 2
	retryInterval = time.Second

	// clientCacheSize bounds the SDK clients, one for each distinct set of credentials, project, Keystone
	// and caBundle used on the node. Above it the least recently used client is dropped and only has to
	// request a new token. Every client holds its own copy of the caBundle, so the size is kept low for
	// the memory limit of the DaemonSet.
	clientCacheSize = 64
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

// clientKey is everything an SDK client is built from: a change of any of it gets a new client.
type clientKey struct {
	authURL  string // empty means the default Keystone of the SDK
	user     secretsmanager.ServiceUserCredentials
	caBundle string
}

// apiFactory builds the API client of a key. It sends no requests.
type apiFactory func(key clientKey, httpClient *http.Client) (API, error)

// Result is one file to write into the pod volume.
type Result struct {
	FileName string
	Contents []byte
	Version  string // decimal version id of the secret
}

// Fetcher reads the objects of a Mount request. It is safe for concurrent use.
type Fetcher struct {
	newAPI apiFactory

	// clients keeps the SDK clients, which hold the Keystone token, so that it is reused across
	// Mount requests.
	clients *lru.Cache[clientKey, API]
	mu      sync.Mutex // makes the lookup and the creation of a client one step
}

// NewFetcher creates a Fetcher. Create one per process so that tokens are reused.
func NewFetcher() *Fetcher {
	return newFetcher(clientCacheSize)
}

func newFetcher(cacheSize int) *Fetcher {
	clients, err := lru.New[clientKey, API](cacheSize)
	if err != nil {
		panic(fmt.Sprintf("client cache: %v", err)) // only a non-positive size
	}
	return &Fetcher{newAPI: newSDKAPI, clients: clients}
}

func newSDKAPI(key clientKey, httpClient *http.Client) (API, error) {
	client, err := secretsmanager.New(
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{ServiceUserCredentials: &key.user}),
		secretsmanager.WithAuthURL(key.authURL),
		secretsmanager.WithCustomHTTPClient(httpClient),
		secretsmanager.WithRetryPolicy(secretsmanager.RetryPolicy{MaxRetries: maxRetries, Interval: retryInterval}),
	)
	if err != nil {
		return nil, fmt.Errorf("secrets manager client: %w", err)
	}
	return client.Secrets, nil
}

// client returns the cached SDK client of cfg or builds it.
func (f *Fetcher) client(cfg config.Config) (API, error) {
	key := clientKey{
		authURL: cfg.AuthURL,
		user: secretsmanager.ServiceUserCredentials{
			AccountID: cfg.AccountID, ProjectID: cfg.ProjectID, Username: cfg.Username, Password: cfg.Password,
		},
		caBundle: string(cfg.CABundle),
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if api, ok := f.clients.Get(key); ok {
		return api, nil
	}
	httpClient, err := httpclient.New(cfg.CABundle)
	if err != nil {
		if errors.Is(err, httpclient.ErrInvalidCABundle) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
		}
		return nil, fmt.Errorf("build HTTP client: %w", err)
	}
	api, err := f.newAPI(key, httpClient)
	if err != nil {
		return nil, err
	}
	f.clients.Add(key, api)
	return api, nil
}

// Fetch reads every object of cfg in order.
func (f *Fetcher) Fetch(ctx context.Context, cfg config.Config) ([]Result, error) {
	api, err := f.client(cfg)
	if err != nil {
		return nil, err
	}

	results := make([]Result, 0, len(cfg.Objects))
	for _, obj := range cfg.Objects {
		result, err := fetchObject(ctx, api, obj)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	return results, nil
}

func fetchObject(ctx context.Context, api API, obj config.Object) (Result, error) {
	version, err := read(ctx, api, obj)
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

func read(ctx context.Context, api API, obj config.Object) (smsecrets.SecretVersion, error) {
	if obj.Latest {
		secret, err := api.Get(ctx, obj.Key)
		return secret.Version, err //nolint:wrapcheck // classified by mapReadError
	}
	return api.GetVersion(ctx, obj.Key, obj.Version) //nolint:wrapcheck // classified by mapReadError
}

func mapReadError(err error, obj config.Object) error {
	if errors.Is(err, secretsmanagererrors.ErrInvalidCredentials) {
		return fmt.Errorf("%w: Keystone rejected the credentials", ErrUnauthenticated)
	}
	// The SDK has already repeated the request with a new token.
	if errors.Is(err, secretsmanagererrors.ErrAuthTokenUnathorized) ||
		errors.Is(err, secretsmanagererrors.ErrUnauthorizedStatusText) {
		return fmt.Errorf("%w: Secrets Manager rejected a new token", ErrUnauthenticated)
	}
	// A 404 of a gateway or of a wrong address is not an answer about the secret.
	if errors.Is(err, secretsmanagererrors.ErrNotFoundStatusText) &&
		!errors.Is(err, secretsmanagererrors.ErrUnexpectedResponse) {
		if obj.Latest {
			return fmt.Errorf("secret %q not found: %w", obj.Key, ErrNotFound)
		}
		return fmt.Errorf("version %d of secret %q not found: %w", obj.Version, obj.Key, ErrNotFound)
	}
	return fmt.Errorf("read secret %q: %w", obj.Key, withoutResponseBody(err))
}

// redactedError replaces the text of an error and keeps it for errors.Is and errors.As.
type redactedError struct {
	text string
	err  error
}

func (e redactedError) Error() string { return e.text }

func (e redactedError) Unwrap() error { return e.err }

// withoutResponseBody drops the body of a response that is not from the Secrets Manager API: the SDK
// puts it into the error text, and a gateway may echo the token there.
func withoutResponseBody(err error) error {
	var sdkErr secretsmanagererrors.Error
	if !errors.As(err, &sdkErr) || !errors.Is(sdkErr.Cause, secretsmanagererrors.ErrUnexpectedResponse) {
		return err
	}
	status, _, _ := strings.Cut(sdkErr.Desc, ": ") // "HTTP status 502: <body>"
	return redactedError{text: strings.ReplaceAll(err.Error(), sdkErr.Desc, status), err: err}
}
