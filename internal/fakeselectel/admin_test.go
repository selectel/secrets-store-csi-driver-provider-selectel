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

func newAdminServer(t *testing.T) (*Server, *httptest.Server, *httptest.Server) {
	t.Helper()
	fake, api := newTestServer(t)
	admin := httptest.NewServer(fake.AdminHandler())
	t.Cleanup(admin.Close)
	return fake, api, admin
}

func adminDo(t *testing.T, method, url, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body)) //nolint:noctx // test
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, data
}

func TestAdminPutSecretCreatesVersion(t *testing.T) {
	_, api, admin := newAdminServer(t)
	token := validToken(t, api.URL)

	for want, value := range []string{"one", "two"} {
		statusCode, body := adminDo(t, http.MethodPut, admin.URL+"/admin/secrets/app-db", value)
		require.Equal(t, http.StatusOK, statusCode)
		var resp struct {
			VersionID uint `json:"version_id"`
		}
		require.NoError(t, json.Unmarshal(body, &resp))
		assert.Equal(t, uint(want+1), resp.VersionID)
	}

	statusCode, body := get(t, api.URL+"/secrets-manager/v1/app-db", token)
	require.Equal(t, http.StatusOK, statusCode)
	var got struct {
		Version struct {
			Value string `json:"value"`
		} `json:"version"`
	}
	require.NoError(t, json.Unmarshal(body, &got))
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte("two")), got.Version.Value)
}

func TestAdminRevoke(t *testing.T) {
	fake, api, admin := newAdminServer(t)
	fake.SetSecret("k", []byte("v"))
	token := validToken(t, api.URL)

	statusCode, _ := adminDo(t, http.MethodPost, admin.URL+"/admin/revoke", "")
	require.Equal(t, http.StatusNoContent, statusCode)

	statusCode, _ = get(t, api.URL+"/secrets-manager/v1/k", token)
	assert.Equal(t, http.StatusUnauthorized, statusCode)
}

func TestAdminRejectsOtherMethods(t *testing.T) {
	_, _, admin := newAdminServer(t)

	for _, path := range []string{"/admin/secrets/app-db", "/admin/revoke"} {
		statusCode, _ := adminDo(t, http.MethodGet, admin.URL+path, "")
		assert.Equal(t, http.StatusMethodNotAllowed, statusCode, path)
	}
}
