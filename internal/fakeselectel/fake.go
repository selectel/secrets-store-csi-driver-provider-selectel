// Package fakeselectel is an in-memory fake of Keystone and Selectel Secrets Manager for tests.
package fakeselectel

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultTokenTTL = time.Hour
	keystonePath    = "/identity/v3/auth/tokens"
	secretsPrefix   = "/secrets-manager/v1/"
)

// Options sets the credentials the fake accepts.
type Options struct {
	Username, Password, AccountID, ProjectID string
	TokenTTL                                 time.Duration // 0 means 1h
}

type version struct {
	value     []byte
	createdAt time.Time
}

// Server is the fake. Use it as an http.Handler.
type Server struct {
	opts Options

	mu             sync.Mutex
	secrets        map[string][]version
	tokens         map[string]struct{}
	keystoneCalled int
}

// New creates a fake accepting the given credentials.
func New(o Options) *Server {
	if o.TokenTTL == 0 {
		o.TokenTTL = defaultTokenTTL
	}
	return &Server{opts: o, secrets: map[string][]version{}, tokens: map[string]struct{}{}}
}

// SetSecret adds a version of the secret and makes it current. Versions are numbered from 1.
func (s *Server) SetSecret(key string, value []byte) uint {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.secrets[key] = append(s.secrets[key], version{value: append([]byte(nil), value...), createdAt: time.Now().UTC()})
	return uint(len(s.secrets[key]))
}

// RevokeTokens makes every issued token unauthorized for Secrets Manager.
func (s *Server) RevokeTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = map[string]struct{}{}
}

// KeystoneCalls returns how many token requests (accepted or not) Keystone received.
func (s *Server) KeystoneCalls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keystoneCalled
}

// ServeHTTP routes Keystone and Secrets Manager requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == keystonePath:
		s.serveKeystone(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, secretsPrefix):
		s.serveSecret(w, r, strings.TrimPrefix(r.URL.Path, secretsPrefix))
	default:
		writeError(w, http.StatusNotFound, "NOT_FOUND", "route not found")
	}
}

type keystoneRequest struct {
	Auth struct {
		Identity struct {
			Password struct {
				User struct {
					Name     string `json:"name"`
					Password string `json:"password"`
					Domain   struct {
						Name string `json:"name"`
					} `json:"domain"`
				} `json:"user"`
			} `json:"password"`
		} `json:"identity"`
		Scope struct {
			Project struct {
				ID string `json:"id"`
			} `json:"project"`
		} `json:"scope"`
	} `json:"auth"`
}

func (s *Server) serveKeystone(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.keystoneCalled++
	s.mu.Unlock()

	var req keystoneRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	user := req.Auth.Identity.Password.User
	if user.Name != s.opts.Username || user.Password != s.opts.Password ||
		user.Domain.Name != s.opts.AccountID || req.Auth.Scope.Project.ID != s.opts.ProjectID {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	token := hex.EncodeToString(raw)
	s.mu.Lock()
	s.tokens[token] = struct{}{}
	s.mu.Unlock()

	now := time.Now().UTC()
	w.Header().Set("X-Subject-Token", token)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{
		"issued_at":  now.Format(time.RFC3339),
		"expires_at": now.Add(s.opts.TokenTTL).Format(time.RFC3339),
		"catalog":    catalog(r),
	}})
}

// catalog points to the Secrets Manager API of the fake under the address the client used.
func catalog(r *http.Request) []map[string]any {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return []map[string]any{{
		"type": "secrets-manager",
		"endpoints": []map[string]string{
			{"interface": "public", "url": scheme + "://" + r.Host + "/secrets-manager/"},
		},
	}}
}

func (s *Server) authorized(r *http.Request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.tokens[r.Header.Get("X-Auth-Token")]
	return ok
}

type versionBody struct {
	Value     string `json:"value"`
	VersionID uint   `json:"version_id"`
	IsCurrent bool   `json:"is_current"`
	CreatedAt string `json:"created_at"`
}

func (s *Server) serveSecret(w http.ResponseWriter, r *http.Request, rest string) {
	if !s.authorized(r) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	key, versionPart, hasVersion := strings.Cut(rest, "/versions/")
	s.mu.Lock()
	versions, ok := s.secrets[key]
	s.mu.Unlock()
	if !ok {
		writeError(w, http.StatusNotFound, "NOT_FOUND", "secret not found")
		return
	}

	number := uint64(len(versions))
	if hasVersion {
		n, err := strconv.ParseUint(versionPart, 10, 64)
		if err != nil || n == 0 || n > uint64(len(versions)) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "version not found")
			return
		}
		number = n
	}
	v := versions[number-1]
	body := versionBody{
		Value:     base64.StdEncoding.EncodeToString(v.value),
		VersionID: uint(number),
		IsCurrent: number == uint64(len(versions)),
		CreatedAt: v.createdAt.Format(time.RFC3339),
	}
	if hasVersion {
		writeJSON(w, http.StatusOK, body)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": key, "version": body})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, statusText, text string) {
	writeJSON(w, status, map[string]string{"status_text": statusText, "error_text": text})
}
