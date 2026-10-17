package control

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"kube-vm-switch/api"
	"kube-vm-switch/internal/switcher"
)

type fakeBackend struct {
	adds, deletes int
	addErr        error
	deleteErr     error
}

func (b *fakeBackend) Add(p api.Port) (api.Port, error) {
	b.adds++
	p.IfIndex = 42
	return p, b.addErr
}

func (b *fakeBackend) Delete(api.Port) error {
	b.deletes++
	return b.deleteErr
}

const validJSON = `{"id":"vm.eth0","interface":"tap0","mac":"02:00:00:00:00:01","ifindex":999}`

func call(handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(method, path, strings.NewReader(body)))
	return response
}

func TestHandlerLifecycle(t *testing.T) {
	backend := &fakeBackend{}
	handler := NewHandler(switcher.New(backend))
	if response := call(handler, "GET", "/healthz", ""); response.Code != 200 {
		t.Fatalf("health: %d %s", response.Code, response.Body)
	}
	if response := call(handler, "GET", "/v1/ports", ""); strings.TrimSpace(response.Body.String()) != "[]" {
		t.Fatalf("empty list: %s", response.Body)
	}
	for i := 0; i < 2; i++ {
		response := call(handler, "POST", "/v1/ports", validJSON)
		var port api.Port
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &port) != nil || port.IfIndex != 42 {
			t.Fatalf("register: %d %s", response.Code, response.Body)
		}
	}
	if backend.adds != 1 {
		t.Fatalf("idempotent registration called Add %d times", backend.adds)
	}
	response := call(handler, "GET", "/v1/ports", "")
	var ports []api.Port
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &ports) != nil || len(ports) != 1 {
		t.Fatalf("list: %d %s", response.Code, response.Body)
	}
	for i := 0; i < 2; i++ {
		response = call(handler, "DELETE", "/v1/ports/vm.eth0", "")
		if response.Code != 204 || response.Body.Len() != 0 {
			t.Fatalf("remove: %d %s", response.Code, response.Body)
		}
	}
	if backend.deletes != 1 {
		t.Fatalf("idempotent removal called Delete %d times", backend.deletes)
	}
}

func TestStrictJSON(t *testing.T) {
	tests := []struct {
		name, body string
		status     int
	}{
		{"empty", "", 400},
		{"null", "null", 400},
		{"array", "[]", 400},
		{"string", `"port"`, 400},
		{"malformed", `{"id":`, 400},
		{"unknown", strings.TrimSuffix(validJSON, "}") + `,"extra":true}`, 400},
		{"multiple", validJSON + validJSON, 400},
		{"trailing null", validJSON + " null", 400},
		{"trailing garbage", validJSON + " x", 400},
		{"wrong field type", `{"id":123}`, 400},
		{"invalid port", `{}`, 400},
		{"oversized", validJSON + strings.Repeat(" ", maxRequestBytes), 400},
		{"exact limit", validJSON + strings.Repeat(" ", maxRequestBytes-len(validJSON)), 200},
		{"over limit by one", validJSON + strings.Repeat(" ", maxRequestBytes-len(validJSON)+1), 400},
		{"trailing whitespace", validJSON + " \n\t", 200},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			backend := &fakeBackend{}
			response := call(NewHandler(switcher.New(backend)), "POST", "/v1/ports", test.body)
			if response.Code != test.status {
				t.Fatalf("got %d, want %d: %s", response.Code, test.status, response.Body)
			}
			if test.status == 400 && backend.adds != 0 {
				t.Fatal("invalid request reached backend")
			}
			if response.Header().Get("Content-Type") != "application/json" {
				t.Fatal("missing JSON content type")
			}
		})
	}
}

func TestHandlerErrors(t *testing.T) {
	backend := &fakeBackend{}
	handler := NewHandler(switcher.New(backend))
	if response := call(handler, "POST", "/v1/ports", validJSON); response.Code != 200 {
		t.Fatal(response.Body)
	}
	for _, body := range []string{
		strings.Replace(validJSON, "tap0", "tap1", 1),
		strings.Replace(validJSON, "vm.eth0", "other", 1),
	} {
		if response := call(handler, "POST", "/v1/ports", body); response.Code != 409 {
			t.Fatalf("conflict: %d %s", response.Code, response.Body)
		}
	}
	backend.deleteErr = errors.New("private backend detail")
	response := call(handler, "DELETE", "/v1/ports/vm.eth0", "")
	if response.Code != 500 || strings.Contains(response.Body.String(), "private") {
		t.Fatalf("delete backend failure: %d %s", response.Code, response.Body)
	}
	backend.deleteErr = nil
	if response := call(handler, "DELETE", "/v1/ports/vm.eth0", ""); response.Code != 204 {
		t.Fatal("delete retry failed")
	}
	backend.addErr = errors.New("private backend detail")
	if response := call(handler, "POST", "/v1/ports", validJSON); response.Code != 500 {
		t.Fatalf("add backend failure: %d", response.Code)
	}
	for _, test := range []struct {
		method, path, allow string
		status              int
	}{
		{"DELETE", "/v1/ports/", "", 400},
		{"DELETE", "/v1/ports/bad/id", "", 400},
		{"PUT", "/v1/ports", "GET, POST", 405},
		{"POST", "/healthz", "GET", 405},
		{"GET", "/v1/ports/id", "DELETE", 405},
		{"GET", "/missing", "", 404},
	} {
		response := call(handler, test.method, test.path, "")
		if response.Code != test.status || response.Header().Get("Allow") != test.allow {
			t.Errorf("%s %s: %d %v", test.method, test.path, response.Code, response.Header())
		}
		var failure api.Error
		if json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error == "" {
			t.Errorf("expected JSON error: %s", response.Body)
		}
	}
}
