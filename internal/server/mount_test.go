package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/fakeselectel"
	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/secrets"
)

const (
	testPassword    = "s3cret-password"
	testSecretValue = "top-secret-value"
	twoObjects      = "- key: db\n- key: db\n  property: password\n  fileName: db-password\n"
)

// tokenRecorder remembers every X-Subject-Token the fake Keystone issued.
type tokenRecorder struct {
	http.Handler
	mu     sync.Mutex
	tokens []string
}

type recordingWriter struct {
	http.ResponseWriter
	rec *tokenRecorder
}

func (w recordingWriter) WriteHeader(code int) {
	if token := w.Header().Get("X-Subject-Token"); token != "" {
		w.rec.mu.Lock()
		w.rec.tokens = append(w.rec.tokens, token)
		w.rec.mu.Unlock()
	}
	w.ResponseWriter.WriteHeader(code)
}

func (r *tokenRecorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.Handler.ServeHTTP(recordingWriter{ResponseWriter: w, rec: r}, req)
}

type env struct {
	fake   *fakeselectel.Server
	srv    *httptest.Server
	tokens *tokenRecorder
	logs   *bytes.Buffer
	server *Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	fake := fakeselectel.New(fakeselectel.Options{Username: "user", Password: testPassword, AccountID: "acc", ProjectID: "proj"})
	rec := &tokenRecorder{Handler: fake}
	srv := httptest.NewServer(rec)
	t.Cleanup(srv.Close)
	logs := &bytes.Buffer{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return &env{
		fake: fake, srv: srv, tokens: rec, logs: logs,
		server: New(secrets.NewFetcher(), log),
	}
}

func (e *env) params(base string, objects string) map[string]string {
	return map[string]string{
		"accountID": "acc",
		"projectID": "proj",
		"authURL":   base + "/identity/v3",
		"objects":   objects,
	}
}

func goodSecrets() map[string]string {
	return map[string]string{"username": "user", "password": testPassword}
}

func mountReq(params, secretsMap map[string]string) *v1alpha1.MountRequest {
	attrs, _ := json.Marshal(params)
	creds, _ := json.Marshal(secretsMap)
	return &v1alpha1.MountRequest{Attributes: string(attrs), Secrets: string(creds), TargetPath: "/target", Permission: "420"}
}

func TestMountReturnsFilesAndVersions(t *testing.T) {
	e := newEnv(t)
	e.fake.SetSecret("db", []byte(`{"password":"old"}`))
	e.fake.SetSecret("db", []byte(`{"password":"pw"}`))

	resp, err := e.server.Mount(context.Background(), mountReq(e.params(e.srv.URL, twoObjects), goodSecrets()))

	require.NoError(t, err)
	require.Len(t, resp.Files, 2)
	assert.Equal(t, &v1alpha1.File{Path: "db", Mode: 420, Contents: []byte(`{"password":"pw"}`)}, resp.Files[0])
	assert.Equal(t, &v1alpha1.File{Path: "db-password", Mode: 420, Contents: []byte("pw")}, resp.Files[1])
	assert.Equal(t, []*v1alpha1.ObjectVersion{{Id: "db", Version: "2"}, {Id: "db-password", Version: "2"}}, resp.ObjectVersion)
}

func TestMountRotationReportsNewVersion(t *testing.T) {
	e := newEnv(t)
	e.fake.SetSecret("db", []byte("v1"))
	req := mountReq(e.params(e.srv.URL, "- key: db\n"), goodSecrets())
	first, err := e.server.Mount(context.Background(), req)
	require.NoError(t, err)

	e.fake.SetSecret("db", []byte("v2"))
	req.CurrentObjectVersion = first.ObjectVersion
	second, err := e.server.Mount(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, []byte("v2"), second.Files[0].Contents)
	assert.Equal(t, []*v1alpha1.ObjectVersion{{Id: "db", Version: "2"}}, second.ObjectVersion)
}

func TestMountFileMode(t *testing.T) {
	e := newEnv(t)
	e.fake.SetSecret("db", []byte("v1"))
	req := mountReq(e.params(e.srv.URL, "- key: db\n"), goodSecrets())
	req.Permission = "256"

	resp, err := e.server.Mount(context.Background(), req)

	require.NoError(t, err)
	assert.Equal(t, int32(256), resp.Files[0].Mode)
}

func TestMountStatusCodes(t *testing.T) {
	for _, tt := range mountCases() {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			e.fake.SetSecret("db", []byte(`{"password":"`+testSecretValue+`"}`))
			base := e.srv.URL
			if tt.broken {
				broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
				}))
				t.Cleanup(broken.Close)
				base = broken.URL
			}

			_, err := e.server.Mount(context.Background(), tt.request(e, base))

			require.Error(t, err)
			assert.Equal(t, tt.code, status.Code(err))
			if tt.message != "" {
				assert.Contains(t, status.Convert(err).Message(), tt.message)
			}
		})
	}
}

func TestMountErrorsDoNotLeakSecrets(t *testing.T) {
	for _, tt := range mountCases() {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			e.fake.SetSecret("db", []byte(`{"password":"`+testSecretValue+`"}`))
			base := e.srv.URL
			if tt.broken {
				broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusInternalServerError)
				}))
				t.Cleanup(broken.Close)
				base = broken.URL
			}
			// A successful mount first, so that a real token exists to be looked for in the output.
			_, err := e.server.Mount(context.Background(), mountReq(e.params(e.srv.URL, "- key: db\n"), goodSecrets()))
			require.NoError(t, err)
			e.logs.Reset()

			_, err = e.server.Mount(context.Background(), tt.request(e, base))

			require.Error(t, err)
			e.tokens.mu.Lock()
			forbidden := append([]string{testPassword, testSecretValue}, e.tokens.tokens...)
			e.tokens.mu.Unlock()
			require.NotEmpty(t, forbidden[2:])
			output := status.Convert(err).Message() + "\n" + e.logs.String()
			for _, value := range forbidden {
				assert.NotContains(t, output, value)
			}
			assert.Contains(t, e.logs.String(), `"level":"WARN"`)
		})
	}
}

type mountCase struct {
	name    string
	request func(e *env, base string) *v1alpha1.MountRequest
	code    codes.Code
	message string
	broken  bool // base points to a server that answers 500 to everything
}

func mountCases() []mountCase {
	withParam := func(key, value string) func(e *env, base string) *v1alpha1.MountRequest {
		return func(e *env, base string) *v1alpha1.MountRequest {
			p := e.params(base, "- key: db\n")
			if value == "" {
				delete(p, key)
			} else {
				p[key] = value
			}
			return mountReq(p, goodSecrets())
		}
	}
	return []mountCase{
		{name: "no accountID", request: withParam("accountID", ""), code: codes.InvalidArgument},
		{
			name: "null secrets",
			request: func(e *env, base string) *v1alpha1.MountRequest {
				return mountReq(e.params(base, "- key: db\n"), nil)
			},
			code:    codes.InvalidArgument,
			message: "nodePublishSecretRef must contain username and password",
		},
		{name: "invalid caBundle", request: withParam("caBundle", "x"), code: codes.InvalidArgument},
		{
			name: "wrong password",
			request: func(e *env, base string) *v1alpha1.MountRequest {
				return mountReq(e.params(base, "- key: db\n"), map[string]string{"username": "user", "password": "wrong-pw-value"}) //nolint:gosec // test data
			},
			code: codes.Unauthenticated,
		},
		{
			name: "unknown key",
			request: func(e *env, base string) *v1alpha1.MountRequest {
				return mountReq(e.params(base, "- key: missing\n"), goodSecrets())
			},
			code:    codes.NotFound,
			message: "missing",
		},
		{
			name: "unknown property",
			request: func(e *env, base string) *v1alpha1.MountRequest {
				return mountReq(e.params(base, "- key: db\n  property: nope\n"), goodSecrets())
			},
			code:    codes.NotFound,
			message: "nope",
		},
		{
			name: "backend 500",
			request: func(e *env, base string) *v1alpha1.MountRequest {
				return mountReq(e.params(base, "- key: db\n"), goodSecrets())
			},
			code:   codes.Internal,
			broken: true,
		},
	}
}

func TestMountLogsRequestWithoutValues(t *testing.T) {
	e := newEnv(t)
	e.fake.SetSecret("db", []byte("v1"))
	req := mountReq(e.params(e.srv.URL, "- key: db\n"), goodSecrets())

	_, err := e.server.Mount(context.Background(), req)

	require.NoError(t, err)
	assert.Contains(t, e.logs.String(), `"keys":["db"],"versions":["1"]`)
	assert.False(t, strings.Contains(e.logs.String(), testPassword))
}

// A gateway may echo the request in its answer: its body must not reach the error or the log, and its
// 404 does not mean that the secret is missing.
func TestMountGatewayResponseIsInternal(t *testing.T) {
	for _, code := range []int{http.StatusNotFound, http.StatusForbidden} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			testGatewayResponse(t, code)
		})
	}
}

func testGatewayResponse(t *testing.T, code int) {
	t.Helper()
	e := newEnv(t)
	var echoed string
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/secrets-manager/") {
			echoed = r.Header.Get("X-Auth-Token")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, "no route, token "+echoed+" password "+testPassword+" value "+testSecretValue)
			return
		}
		e.fake.ServeHTTP(w, r)
	}))
	t.Cleanup(gateway.Close)

	_, err := e.server.Mount(context.Background(), mountReq(e.params(gateway.URL, "- key: db\n"), goodSecrets()))

	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, status.Convert(err).Message(), "HTTP status "+strconv.Itoa(code))
	require.NotEmpty(t, echoed)
	output := status.Convert(err).Message() + "\n" + e.logs.String()
	for _, value := range []string{echoed, testPassword, testSecretValue} {
		assert.NotContains(t, output, value)
	}
}

// The driver sends no current versions, so a rotation poll looks like a first mount: a success is
// never worth an info line.
func TestMountSuccessIsLoggedAtDebugOnly(t *testing.T) {
	e := newEnv(t)
	e.fake.SetSecret("db", []byte("v1"))
	req := mountReq(e.params(e.srv.URL, "- key: db\n"), goodSecrets())

	for range 2 {
		_, err := e.server.Mount(context.Background(), req)
		require.NoError(t, err)
	}

	assert.NotContains(t, e.logs.String(), `"level":"INFO"`)
	assert.Equal(t, 2, strings.Count(e.logs.String(), `"level":"DEBUG","msg":"mounted secrets"`))
}
