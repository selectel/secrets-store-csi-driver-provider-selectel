package fakeselectel

import (
	"io"
	"net/http"
)

// AdminHandler returns the control API for e2e tests. Serve it on a port separate from the API.
//
//	PUT  /admin/secrets/{key}  body is the raw value; replies {"version_id":N}
//	POST /admin/revoke         makes every issued token unauthorized
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /admin/secrets/{key}", func(w http.ResponseWriter, r *http.Request) {
		value, err := io.ReadAll(r.Body)
		if err != nil {
			writeError(w, http.StatusBadRequest, "BAD_REQUEST", "cannot read body")
			return
		}
		writeJSON(w, http.StatusOK, map[string]uint{"version_id": s.SetSecret(r.PathValue("key"), value)})
	})
	mux.HandleFunc("POST /admin/revoke", func(w http.ResponseWriter, _ *http.Request) {
		s.RevokeTokens()
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
