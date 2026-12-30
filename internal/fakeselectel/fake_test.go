package fakeselectel

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testOptions = Options{Username: "user", Password: "pass", AccountID: "acc", ProjectID: "proj"}

func keystoneBody(user, password, account, project string) string {
	return `{"auth":{"identity":{"methods":["password"],"password":{"user":{"name":"` + user +
		`","password":"` + password + `","domain":{"name":"` + account +
		`"}}}},"scope":{"project":{"id":"` + project + `"}}}}`
}

func newTestServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	fake := New(testOptions)
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	return fake, srv
}

func issueToken(t *testing.T, base, body string) (status int, token string) {
	t.Helper()
	resp, err := http.Post(base+"/identity/v3/auth/tokens", "application/json", strings.NewReader(body)) //nolint:noctx // test
	require.NoError(t, err)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("X-Subject-Token")
}

func get(t *testing.T, url, token string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil) //nolint:noctx // test
	require.NoError(t, err)
	if token != "" {
		req.Header.Set("X-Auth-Token", token)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, body
}

func validToken(t *testing.T, base string) string {
	t.Helper()
	statusCode, token := issueToken(t, base, keystoneBody("user", "pass", "acc", "proj"))
	require.Equal(t, http.StatusCreated, statusCode)
	return token
}

func TestKeystoneIssuesTokenForValidCreds(t *testing.T) {
	fake, srv := newTestServer(t)

	statusCode, token := issueToken(t, srv.URL, keystoneBody("user", "pass", "acc", "proj"))

	assert.Equal(t, http.StatusCreated, statusCode)
	assert.NotEmpty(t, token)
	assert.Equal(t, 1, fake.KeystoneCalls())
}

func TestKeystoneRejectsWrongPassword(t *testing.T) {
	_, srv := newTestServer(t)

	statusCode, token := issueToken(t, srv.URL, keystoneBody("user", "wrong", "acc", "proj"))

	assert.Equal(t, http.StatusUnauthorized, statusCode)
	assert.Empty(t, token)
}

func TestSecretsRequireToken(t *testing.T) {
	fake, srv := newTestServer(t)
	fake.SetSecret("db", []byte("v1"))

	status, _ := get(t, srv.URL+"/secrets-manager/v1/db", "")
	assert.Equal(t, http.StatusUnauthorized, status)

	status, _ = get(t, srv.URL+"/secrets-manager/v1/db", "unknown")
	assert.Equal(t, http.StatusUnauthorized, status)
}

func TestSetSecretAddsVersion(t *testing.T) {
	fake, srv := newTestServer(t)
	token := validToken(t, srv.URL)

	assert.Equal(t, uint(1), fake.SetSecret("db", []byte("v1")))
	assert.Equal(t, uint(2), fake.SetSecret("db", []byte("v2")))

	status, body := get(t, srv.URL+"/secrets-manager/v1/db", token)
	require.Equal(t, http.StatusOK, status)
	var current struct {
		Name    string `json:"name"`
		Version struct {
			Value     string `json:"value"`
			VersionID uint   `json:"version_id"`
			IsCurrent bool   `json:"is_current"`
		} `json:"version"`
	}
	require.NoError(t, json.Unmarshal(body, &current))
	assert.Equal(t, "db", current.Name)
	assert.Equal(t, uint(2), current.Version.VersionID)
	assert.True(t, current.Version.IsCurrent)
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("v2")), current.Version.Value)

	status, body = get(t, srv.URL+"/secrets-manager/v1/db/versions/1", token)
	require.Equal(t, http.StatusOK, status)
	var first struct {
		Value     string `json:"value"`
		VersionID uint   `json:"version_id"`
		IsCurrent bool   `json:"is_current"`
	}
	require.NoError(t, json.Unmarshal(body, &first))
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("v1")), first.Value)
	assert.Equal(t, uint(1), first.VersionID)
	assert.False(t, first.IsCurrent)
}

func TestRevokeTokens(t *testing.T) {
	fake, srv := newTestServer(t)
	fake.SetSecret("db", []byte("v1"))
	oldToken := validToken(t, srv.URL)

	fake.RevokeTokens()

	status, _ := get(t, srv.URL+"/secrets-manager/v1/db", oldToken)
	assert.Equal(t, http.StatusUnauthorized, status)
	newToken := validToken(t, srv.URL)
	status, _ = get(t, srv.URL+"/secrets-manager/v1/db", newToken)
	assert.Equal(t, http.StatusOK, status)
}

func TestUnknownKeyIsNotFound(t *testing.T) {
	_, srv := newTestServer(t)
	token := validToken(t, srv.URL)

	status, body := get(t, srv.URL+"/secrets-manager/v1/missing", token)

	assert.Equal(t, http.StatusNotFound, status)
	var er struct {
		StatusText string `json:"status_text"`
	}
	require.NoError(t, json.Unmarshal(body, &er))
	assert.Equal(t, "NOT_FOUND", er.StatusText)
}

func TestUnknownVersionIsNotFound(t *testing.T) {
	fake, srv := newTestServer(t)
	fake.SetSecret("db", []byte("v1"))
	token := validToken(t, srv.URL)

	status, _ := get(t, srv.URL+"/secrets-manager/v1/db/versions/5", token)

	assert.Equal(t, http.StatusNotFound, status)
}
