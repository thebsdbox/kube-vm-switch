// Package control provides the local HTTP JSON control service.
package control

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"kube-vm-switch/api"
	"kube-vm-switch/internal/switcher"
)

const maxRequestBytes = 4 * 1024

// NewHandler exposes a manager without performing any network configuration
// itself. Register returns 200 for both new and already registered ports.
func NewHandler(manager *switcher.Manager) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz":
			if r.Method != http.MethodGet {
				methodNotAllowed(w, http.MethodGet)
				return
			}
			writeJSON(w, http.StatusOK, struct {
				Status string `json:"status"`
			}{Status: "ok"})
		case r.URL.Path == "/v1/ports":
			switch r.Method {
			case http.MethodGet:
				writeJSON(w, http.StatusOK, manager.List())
			case http.MethodPost:
				// Read the entire bounded body before decoding, so even trailing
				// whitespace counts toward the limit. A pointer rejects JSON null.
				body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBytes))
				if err != nil {
					writeError(w, http.StatusBadRequest, "request body exceeds 4 KiB or cannot be read")
					return
				}
				decoder := json.NewDecoder(strings.NewReader(string(body)))
				decoder.DisallowUnknownFields()
				var port *api.Port
				if err := decoder.Decode(&port); err != nil || port == nil {
					writeError(w, http.StatusBadRequest, "expected one port JSON object with no unknown fields")
					return
				}
				if err := decoder.Decode(new(any)); err != io.EOF {
					writeError(w, http.StatusBadRequest, "expected exactly one JSON object")
					return
				}
				registered, err := manager.Register(*port)
				if err != nil {
					managerError(w, err)
					return
				}
				writeJSON(w, http.StatusOK, registered)
			default:
				methodNotAllowed(w, "GET, POST")
			}
		case strings.HasPrefix(r.URL.Path, "/v1/ports/"):
			if r.Method != http.MethodDelete {
				methodNotAllowed(w, http.MethodDelete)
				return
			}
			if err := manager.Remove(strings.TrimPrefix(r.URL.Path, "/v1/ports/")); err != nil {
				managerError(w, err)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			writeError(w, http.StatusNotFound, "not found")
		}
	})
}

func managerError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, switcher.ErrInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, switcher.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	default:
		// Backend errors may include implementation details, not protocol data.
		writeError(w, http.StatusInternalServerError, "backend operation failed")
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, api.Error{Error: message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
