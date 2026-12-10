package transport

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

type recordedRequest struct {
	method      string
	path        string
	query       string
	auth        string
	contentType string
	body        []byte
}

func recordRequest(t *testing.T, r *http.Request) recordedRequest {
	t.Helper()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		t.Errorf("read request body: %v", err)
	}
	return recordedRequest{
		method:      r.Method,
		path:        r.URL.Path,
		query:       r.URL.RawQuery,
		auth:        r.Header.Get("Authorization"),
		contentType: r.Header.Get("Content-Type"),
		body:        body,
	}
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		t.Errorf("encode response: %v", err)
	}
}

func httpTestClient(t *testing.T, handler http.HandlerFunc) Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return NewHTTP(config.ClientConfig{Server: strings.TrimPrefix(server.URL, "http://"), Transport: "http"})
}

func TestHTTPNewBaseURL(t *testing.T) {
	cases := []struct {
		server string
		tls    bool
		want   string
	}{
		{"127.0.0.1:8080", false, "http://127.0.0.1:8080"},
		{"127.0.0.1:8080", true, "https://127.0.0.1:8080"},
		{"http://example.com/", false, "http://example.com"},
		{"https://example.com/", true, "https://example.com"},
	}
	for _, tc := range cases {
		client := NewHTTP(config.ClientConfig{Server: tc.server, TLS: tc.tls, Transport: "http"})
		if got := client.(*httpClient).baseURL; got != tc.want {
			t.Errorf("base URL for %q = %q, want %q", tc.server, got, tc.want)
		}
	}
}

func TestHTTPRegister(t *testing.T) {
	var got recordedRequest
	client := httpTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = recordRequest(t, r)
		writeJSON(t, w, http.StatusOK, tokenPairResponse{AccessToken: "a1", RefreshToken: "r1"})
	})
	pair, err := client.Register(t.Context(), domain.RegisterRequest{
		Login: "alice", PasswordHash: "phc",
		KDFSalt: []byte{1, 2}, WrappedKey: []byte{3, 4}, WrapNonce: []byte{5, 6},
	})
	if err != nil {
		t.Fatal(err)
	}
	if pair.AccessToken != "a1" || pair.RefreshToken != "r1" {
		t.Fatalf("unexpected token pair: %+v", pair)
	}
	if got.method != http.MethodPost || got.path != "/api/v1/auth/register" || got.auth != "" {
		t.Fatalf("unexpected request: %+v", got)
	}
	if got.contentType != "application/json" {
		t.Fatalf("content type = %q", got.contentType)
	}
	var request registerRequest
	if err = json.Unmarshal(got.body, &request); err != nil {
		t.Fatal(err)
	}
	if request.Login != "alice" || request.PasswordHash != "phc" {
		t.Fatalf("unexpected register body: %+v", request)
	}
	if request.KDFSalt != encode([]byte{1, 2}) || request.WrappedKey != encode([]byte{3, 4}) || request.WrapNonce != encode([]byte{5, 6}) {
		t.Fatalf("key material was not base64 encoded: %+v", request)
	}
}

func TestHTTPLoginHint(t *testing.T) {
	client := httpTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got := recordRequest(t, r)
		if got.path != "/api/v1/auth/hint" {
			t.Errorf("path = %q", got.path)
		}
		writeJSON(t, w, http.StatusOK, loginHintResponse{
			Salt: encode([]byte{7, 8}), Memory: 64, Time: 3, Threads: 2,
		})
	})
	hint, err := client.LoginHint(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	if string(hint.Salt) != string([]byte{7, 8}) || hint.Memory != 64 || hint.Time != 3 || hint.Threads != 2 {
		t.Fatalf("unexpected hint: %+v", hint)
	}

	bad := httpTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(t, w, http.StatusOK, loginHintResponse{Salt: "!!!"})
	})
	if _, err = bad.LoginHint(t.Context(), "alice"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
}

func TestHTTPLogin(t *testing.T) {
	client := httpTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got := recordRequest(t, r)
		if got.path != "/api/v1/auth/login" {
			t.Errorf("path = %q", got.path)
		}
		var request credentialsRequest
		if err := json.Unmarshal(got.body, &request); err != nil {
			t.Errorf("decode login request: %v", err)
		}
		if request.Login != "alice" || request.PasswordHash != "phc" {
			t.Errorf("unexpected login request: %+v", request)
		}
		writeJSON(t, w, http.StatusOK, loginResponse{
			AccessToken: "a1", RefreshToken: "r1", PasswordHash: "phc2",
			KDFSalt: encode([]byte{1}), WrappedKey: encode([]byte{2}), WrapNonce: encode([]byte{3}),
		})
	})
	result, err := client.Login(t.Context(), domain.Credentials{Login: "alice", PasswordHash: "phc"})
	if err != nil {
		t.Fatal(err)
	}
	if result.AccessToken != "a1" || result.RefreshToken != "r1" || result.PasswordHash != "phc2" {
		t.Fatalf("unexpected login result: %+v", result)
	}
	if string(result.KDFSalt) != string([]byte{1}) || string(result.WrappedKey) != string([]byte{2}) || string(result.WrapNonce) != string([]byte{3}) {
		t.Fatalf("unexpected key material: %+v", result)
	}

	for _, field := range []string{"kdf_salt", "wrapped_key", "wrap_nonce"} {
		t.Run(field, func(t *testing.T) {
			bad := httpTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
				response := loginResponse{
					KDFSalt: encode([]byte{1}), WrappedKey: encode([]byte{2}), WrapNonce: encode([]byte{3}),
				}
				switch field {
				case "kdf_salt":
					response.KDFSalt = "!!!"
				case "wrapped_key":
					response.WrappedKey = "!!!"
				case "wrap_nonce":
					response.WrapNonce = "!!!"
				}
				writeJSON(t, w, http.StatusOK, response)
			})
			if _, err := bad.Login(t.Context(), domain.Credentials{Login: "alice"}); !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("got %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestHTTPRefreshAndLogout(t *testing.T) {
	var recordedRefresh recordedRequest
	refresher := httpTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		recordedRefresh = recordRequest(t, r)
		writeJSON(t, w, http.StatusOK, tokenPairResponse{AccessToken: "a2", RefreshToken: "r2"})
	})
	pair, err := refresher.Refresh(t.Context(), "r1")
	if err != nil {
		t.Fatal(err)
	}
	if pair.AccessToken != "a2" || pair.RefreshToken != "r2" {
		t.Fatalf("unexpected token pair: %+v", pair)
	}
	if recordedRefresh.path != "/api/v1/auth/refresh" {
		t.Fatalf("path = %q", recordedRefresh.path)
	}
	var body refreshRequest
	if err = json.Unmarshal(recordedRefresh.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.RefreshToken != "r1" {
		t.Fatalf("refresh token = %q", body.RefreshToken)
	}

	var logoutRequest recordedRequest
	logouter := httpTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		logoutRequest = recordRequest(t, r)
		w.WriteHeader(http.StatusNoContent)
	})
	if err = logouter.Logout(t.Context(), "r2"); err != nil {
		t.Fatal(err)
	}
	if logoutRequest.path != "/api/v1/auth/logout" {
		t.Fatalf("path = %q", logoutRequest.path)
	}
	if err = json.Unmarshal(logoutRequest.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.RefreshToken != "r2" {
		t.Fatalf("logout token = %q", body.RefreshToken)
	}
}

func TestHTTPPush(t *testing.T) {
	var got recordedRequest
	client := httpTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = recordRequest(t, r)
		writeJSON(t, w, http.StatusOK, pushResponse{
			Conflicts: []secretItemResponse{{
				ID: "c1", Ciphertext: encode([]byte("cc")), Nonce: encode([]byte("nn")),
				ClientUpdatedUnixMS: 1700000000123, ClientID: "cid", Deleted: true,
			}},
			Cursor: 77,
		})
	})
	item := domain.Secret{
		ID: "s1", Ciphertext: []byte("secret"), Nonce: []byte("nonce"),
		ClientUpdatedAt: time.UnixMilli(1700000000456).UTC(),
		ClientID:        "client", Deleted: false,
	}
	result, err := client.Push(t.Context(), "token", []domain.Secret{item})
	if err != nil {
		t.Fatal(err)
	}
	if got.path != "/api/v1/secrets/push" {
		t.Fatalf("path = %q", got.path)
	}
	if got.auth != "Bearer token" {
		t.Fatalf("authorization = %q", got.auth)
	}
	var request pushRequest
	if err = json.Unmarshal(got.body, &request); err != nil {
		t.Fatal(err)
	}
	if len(request.Items) != 1 {
		t.Fatalf("got %d items, want 1", len(request.Items))
	}
	sent := request.Items[0]
	if sent.ID != item.ID || sent.Ciphertext != encode(item.Ciphertext) || sent.Nonce != encode(item.Nonce) {
		t.Fatalf("unexpected push item: %+v", sent)
	}
	if sent.ClientUpdatedUnixMS != item.ClientUpdatedAt.UnixMilli() || sent.ClientID != item.ClientID || sent.Deleted {
		t.Fatalf("unexpected push metadata: %+v", sent)
	}
	if len(result.Conflicts) != 1 || result.Cursor != 77 {
		t.Fatalf("unexpected push result: %+v", result)
	}
	conflict := result.Conflicts[0]
	if conflict.ID != "c1" || string(conflict.Ciphertext) != "cc" || string(conflict.Nonce) != "nn" {
		t.Fatalf("unexpected conflict: %+v", conflict)
	}
	if conflict.ClientID != "cid" || !conflict.Deleted || conflict.ClientUpdatedAt.UnixMilli() != 1700000000123 {
		t.Fatalf("unexpected conflict metadata: %+v", conflict)
	}
}

func TestHTTPPull(t *testing.T) {
	var got recordedRequest
	client := httpTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = recordRequest(t, r)
		writeJSON(t, w, http.StatusOK, pullResponse{
			Items: []secretItemResponse{
				{ID: "i1", Ciphertext: encode([]byte("data")), Nonce: encode([]byte("n")), ClientUpdatedUnixMS: 42, ClientID: "cid"},
				{ID: "i2", Ciphertext: "!!!"},
			},
			Cursor: 99,
		})
	})
	result, err := client.Pull(t.Context(), "token", 12, 25)
	if err != nil {
		t.Fatal(err)
	}
	if got.method != http.MethodGet || got.path != "/api/v1/secrets/pull" || got.auth != "Bearer token" {
		t.Fatalf("unexpected request: %+v", got)
	}
	query := strings.Split(got.query, "&")
	if len(query) != 2 || !strings.Contains(got.query, "limit=25") || !strings.Contains(got.query, "since=12") {
		t.Fatalf("unexpected query: %q", got.query)
	}
	if len(result.Items) != 2 || result.Cursor != 99 {
		t.Fatalf("unexpected pull result: %+v", result)
	}
	if result.Items[0].ID != "i1" || string(result.Items[0].Ciphertext) != "data" || string(result.Items[0].Nonce) != "n" {
		t.Fatalf("unexpected item: %+v", result.Items[0])
	}
	if result.Items[0].ClientUpdatedAt.UnixMilli() != 42 || result.Items[0].ClientID != "cid" {
		t.Fatalf("unexpected item metadata: %+v", result.Items[0])
	}
	if len(result.Items[1].Ciphertext) != 0 || len(result.Items[1].Nonce) != 0 {
		t.Fatalf("invalid base64 should decode to empty bytes: %+v", result.Items[1])
	}
}

func TestHTTPStatusMapping(t *testing.T) {
	cases := []struct {
		status  int
		body    string
		want    error
		message string
	}{
		{http.StatusBadRequest, `{"error":"bad input"}`, domain.ErrInvalidInput, "bad input"},
		{http.StatusUnauthorized, `{"error":"expired"}`, domain.ErrUnauthorized, "expired"},
		{http.StatusNotFound, `{"error":"gone"}`, domain.ErrNotFound, "gone"},
		{http.StatusConflict, `{"error":"exists"}`, domain.ErrUserExists, "exists"},
		{http.StatusInternalServerError, ``, nil, "Internal Server Error"},
		{http.StatusBadGateway, `{"error":"upstream"}`, nil, "upstream"},
	}
	for _, tc := range cases {
		client := httpTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		})
		err := client.Logout(t.Context(), "token")
		if err == nil {
			t.Fatalf("status %d produced no error", tc.status)
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("status %d: got %v, want %v", tc.status, err, tc.want)
		}
		if !strings.Contains(err.Error(), tc.message) {
			t.Errorf("status %d: message %q does not contain %q", tc.status, err, tc.message)
		}
	}
}

func TestHTTPRequestFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	client := NewHTTP(config.ClientConfig{Server: strings.TrimPrefix(server.URL, "http://"), Transport: "http"})
	server.Close()
	if _, err := client.Refresh(t.Context(), "token"); err == nil {
		t.Fatal("closed server should produce a transport error")
	}
}

func TestHTTPBase64Helpers(t *testing.T) {
	encoded := encode([]byte{0, 1, 2, 253, 254, 255})
	decoded, err := decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 6 || decoded[0] != 0 || decoded[5] != 255 {
		t.Fatalf("unexpected decoded value: %v", decoded)
	}
	if _, err = decode("not base64!"); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("got %v, want ErrInvalidInput", err)
	}
}
