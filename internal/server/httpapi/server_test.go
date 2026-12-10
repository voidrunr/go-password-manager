package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gopkg.in/yaml.v2"

	"github.com/voidrunr/gophkeeper/api/openapi"
	"github.com/voidrunr/gophkeeper/internal/auth"
	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/repository/memory"
	"github.com/voidrunr/gophkeeper/internal/service"
)

func testServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	store := memory.New()
	authSvc := auth.New(store.Users(), store.Tokens(), auth.NewJWTManager("0123456789abcdef0123456789abcdef", time.Hour))
	srv := httptest.NewServer(New(authSvc, service.NewSecrets(store.Secrets())).Handler())
	t.Cleanup(srv.Close)
	return srv, "http://" + srv.Listener.Addr().String()
}

func request(t *testing.T, method, url, token string, body any) (int, map[string]any) {
	t.Helper()
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequest(method, url, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var decoded map[string]any
	_ = json.NewDecoder(response.Body).Decode(&decoded)
	return response.StatusCode, decoded
}

func registerBody(t *testing.T) (map[string]any, string) {
	t.Helper()
	hash, err := crypto.HashPassword("password")
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"login": "alice", "password_hash": hash,
		"kdf_salt":    base64.StdEncoding.EncodeToString([]byte("salt")),
		"wrapped_key": base64.StdEncoding.EncodeToString([]byte("key")),
		"wrap_nonce":  base64.StdEncoding.EncodeToString([]byte("nonce")),
	}, hash
}

func TestHTTPAuthAndSync(t *testing.T) {
	_, base := testServer(t)
	body, hash := registerBody(t)
	status, response := request(t, http.MethodPost, base+"/api/v1/auth/register", "", body)
	if status != http.StatusOK || response["access_token"] == "" {
		t.Fatalf("register: %d %#v", status, response)
	}
	token := response["access_token"].(string)
	refresh := response["refresh_token"].(string)

	status, _ = request(t, http.MethodPost, base+"/api/v1/auth/register", "", body)
	if status != http.StatusConflict {
		t.Fatalf("duplicate register status = %d", status)
	}
	status, response = request(t, http.MethodPost, base+"/api/v1/auth/login", "", map[string]any{"login": "alice", "password_hash": hash})
	if status != http.StatusOK || response["wrapped_key"] == "" || response["password_hash"] == "" {
		t.Fatalf("login: %d %#v", status, response)
	}
	recomputed, err := crypto.RecomputePasswordHash(response["password_hash"].(string), "password")
	if err != nil {
		t.Fatal(err)
	}
	status, _ = request(t, http.MethodPost, base+"/api/v1/auth/login", "", map[string]any{"login": "alice", "password_hash": recomputed})
	if status != http.StatusOK {
		t.Fatalf("login with recomputed verifier status = %d", status)
	}
	status, response = request(t, http.MethodPost, base+"/api/v1/auth/refresh", "", map[string]any{"refresh_token": refresh})
	if status != http.StatusOK || response["access_token"] == "" {
		t.Fatalf("refresh: %d %#v", status, response)
	}
	status, _ = request(t, http.MethodPost, base+"/api/v1/auth/login", "", map[string]any{"login": "alice", "password_hash": "bad"})
	if status != http.StatusUnauthorized {
		t.Fatalf("bad login status = %d", status)
	}

	item := map[string]any{
		"id": "s1", "ciphertext": base64.StdEncoding.EncodeToString([]byte("ct")),
		"nonce":                  base64.StdEncoding.EncodeToString([]byte("n")),
		"client_updated_unix_ms": time.Now().UnixMilli(), "client_id": "client-1",
	}
	status, _ = request(t, http.MethodPost, base+"/api/v1/secrets/push", "", map[string]any{"items": []any{item}})
	if status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated push status = %d", status)
	}
	status, response = request(t, http.MethodPost, base+"/api/v1/secrets/push", token, map[string]any{"items": []any{item}})
	if status != http.StatusOK || response["cursor"].(float64) != 1 {
		t.Fatalf("push: %d %#v", status, response)
	}
	status, response = request(t, http.MethodGet, base+"/api/v1/secrets/pull?since=0&limit=10", token, nil)
	if status != http.StatusOK || len(response["items"].([]any)) != 1 {
		t.Fatalf("pull: %d %#v", status, response)
	}
	badItem := map[string]any{"id": "s2", "ciphertext": "!!!", "nonce": "n"}
	status, _ = request(t, http.MethodPost, base+"/api/v1/secrets/push", token, map[string]any{"items": []any{badItem}})
	if status != http.StatusBadRequest {
		t.Fatalf("bad base64 status = %d", status)
	}
}

func TestHTTPDocsAndHealth(t *testing.T) {
	srv, base := testServer(t)
	response, err := http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", response.StatusCode)
	}
	response, err = http.Get(base + "/api/v1/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("openapi status = %d", response.StatusCode)
	}
	response, err = http.Get(base + "/swagger/index.html")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("swagger status = %d", response.StatusCode)
	}
	_ = srv
}

func TestOpenAPIDocument(t *testing.T) {
	var document map[string]any
	if err := yaml.Unmarshal(openapi.Document, &document); err != nil {
		t.Fatalf("invalid OpenAPI YAML: %v", err)
	}
	if document["openapi"] != "3.0.3" {
		t.Fatalf("unexpected OpenAPI version: %v", document["openapi"])
	}
	paths, ok := document["paths"].(map[any]any)
	if !ok || len(paths) < 6 {
		t.Fatal(fmt.Sprintf("expected all REST paths, got %#v", document["paths"]))
	}
}
