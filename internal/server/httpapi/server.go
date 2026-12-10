// Package httpapi exposes the auth and secrets services over REST/JSON.
// Handlers are thin adapters; all business logic lives in internal/service.
package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"
	httpSwagger "github.com/swaggo/http-swagger/v2"

	"github.com/voidrunr/gophkeeper/api/openapi"
	"github.com/voidrunr/gophkeeper/internal/auth"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/server"
	"github.com/voidrunr/gophkeeper/internal/service"
	gkweb "github.com/voidrunr/gophkeeper/web"
)

// Server implements the REST endpoints described in api/openapi/gophkeeper.yaml.
type Server struct {
	auth    *auth.Service
	secrets *service.Secrets
}

// New returns an HTTP server backed by the given services.
func New(authService *auth.Service, secretsService *service.Secrets) *Server {
	return &Server{auth: authService, secrets: secretsService}
}

// Handler builds the chi router with all public and authenticated routes.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(chimiddleware.Recoverer)
	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	r.Get("/api/v1/openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openapi.Document)
	})
	r.Handle("/swagger/*", httpSwagger.Handler(func(config *httpSwagger.Config) {
		config.URL = "/api/v1/openapi.yaml"
	}))
	r.Route("/api/v1/auth", func(r chi.Router) {
		r.Post("/register", s.register)
		r.Post("/login", s.login)
		r.Post("/refresh", s.refresh)
		r.Post("/logout", s.logout)
		r.Post("/hint", s.loginHint)
	})
	r.Route("/api/v1/secrets", func(r chi.Router) {
		r.Use(s.authenticate)
		r.Post("/push", s.push)
		r.Get("/pull", s.pull)
	})
	r.Handle("/*", gkweb.Handler())
	return r
}

type registerRequest struct {
	Login        string `json:"login"`
	PasswordHash string `json:"password_hash"`
	KDFSalt      string `json:"kdf_salt"`
	WrappedKey   string `json:"wrapped_key"`
	WrapNonce    string `json:"wrap_nonce"`
}

type credentialsRequest struct {
	Login        string `json:"login"`
	PasswordHash string `json:"password_hash"`
}

type loginHintRequest struct {
	Login string `json:"login"`
}

type loginHintResponse struct {
	Salt    string `json:"salt"`
	Memory  int    `json:"memory"`
	Time    int    `json:"time"`
	Threads int    `json:"threads"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type tokenPairResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
}

type loginResponse struct {
	tokenPairResponse
	PasswordHash string `json:"password_hash"`
	KDFSalt      string `json:"kdf_salt"`
	WrappedKey   string `json:"wrapped_key"`
	WrapNonce    string `json:"wrap_nonce"`
}

type secretItemRequest struct {
	ID                  string `json:"id"`
	Ciphertext          string `json:"ciphertext"`
	Nonce               string `json:"nonce"`
	ClientUpdatedUnixMS int64  `json:"client_updated_unix_ms"`
	ClientID            string `json:"client_id"`
	Deleted             bool   `json:"deleted"`
}

type secretItemResponse struct {
	ID                  string `json:"id"`
	Ciphertext          string `json:"ciphertext"`
	Nonce               string `json:"nonce"`
	ClientUpdatedUnixMS int64  `json:"client_updated_unix_ms"`
	ClientID            string `json:"client_id"`
	Deleted             bool   `json:"deleted"`
}

type pushRequest struct {
	Items []secretItemRequest `json:"items"`
}

type pushResponse struct {
	Conflicts []secretItemResponse `json:"conflicts"`
	Cursor    int64                `json:"cursor"`
}

type pullResponse struct {
	Items  []secretItemResponse `json:"items"`
	Cursor int64                `json:"cursor"`
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	salt, err1 := decodeBase64Field(req.KDFSalt)
	wrapped, err2 := decodeBase64Field(req.WrappedKey)
	nonce, err3 := decodeBase64Field(req.WrapNonce)
	if err1 != nil || err2 != nil || err3 != nil {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	pair, err := s.auth.Register(r.Context(), domain.RegisterRequest{
		Login: req.Login, PasswordHash: req.PasswordHash,
		KDFSalt: salt, WrappedKey: wrapped, WrapNonce: nonce,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tokenPairResponse{AccessToken: pair.AccessToken, RefreshToken: pair.RefreshToken})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req credentialsRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	result, err := s.auth.Login(r.Context(), domain.Credentials{Login: req.Login, PasswordHash: req.PasswordHash})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, loginResponse{
		tokenPairResponse: tokenPairResponse{AccessToken: result.AccessToken, RefreshToken: result.RefreshToken},
		PasswordHash:      result.PasswordHash,
		KDFSalt:           base64.StdEncoding.EncodeToString(result.KDFSalt),
		WrappedKey:        base64.StdEncoding.EncodeToString(result.WrappedKey),
		WrapNonce:         base64.StdEncoding.EncodeToString(result.WrapNonce),
	})
}

func (s *Server) loginHint(w http.ResponseWriter, r *http.Request) {
	var req loginHintRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	hint, err := s.auth.PasswordHint(r.Context(), req.Login)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, loginHintResponse{
		Salt:    base64.StdEncoding.EncodeToString(hint.Salt),
		Memory:  hint.Memory,
		Time:    hint.Time,
		Threads: hint.Threads,
	})
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	pair, err := s.auth.Refresh(r.Context(), req.RefreshToken)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tokenPairResponse{AccessToken: pair.AccessToken, RefreshToken: pair.RefreshToken})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.auth.Logout(r.Context(), req.RefreshToken); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) push(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, domain.ErrUnauthorized)
		return
	}
	var req pushRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	items := make([]domain.Secret, 0, len(req.Items))
	for _, item := range req.Items {
		ciphertext, err1 := decodeBase64Field(item.Ciphertext)
		nonce, err2 := decodeBase64Field(item.Nonce)
		if err1 != nil || err2 != nil {
			writeError(w, domain.ErrInvalidInput)
			return
		}
		items = append(items, domain.Secret{
			ID: item.ID, Ciphertext: ciphertext, Nonce: nonce,
			ClientUpdatedAt: time.UnixMilli(item.ClientUpdatedUnixMS).UTC(),
			ClientID:        item.ClientID, Deleted: item.Deleted,
		})
	}
	result, err := s.secrets.Push(r.Context(), userID, items)
	if err != nil {
		writeError(w, err)
		return
	}
	conflicts := make([]secretItemResponse, 0, len(result.Conflicts))
	for _, item := range result.Conflicts {
		conflicts = append(conflicts, itemResponse(item))
	}
	writeJSON(w, http.StatusOK, pushResponse{Conflicts: conflicts, Cursor: result.Cursor})
}

func (s *Server) pull(w http.ResponseWriter, r *http.Request) {
	userID, ok := server.UserIDFromContext(r.Context())
	if !ok {
		writeError(w, domain.ErrUnauthorized)
		return
	}
	since, err := parseQueryInt(r, "since", 0)
	if err != nil {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	limit, err := parseQueryInt(r, "limit", 100)
	if err != nil {
		writeError(w, domain.ErrInvalidInput)
		return
	}
	result, err := s.secrets.Pull(r.Context(), userID, since, int(limit))
	if err != nil {
		writeError(w, err)
		return
	}
	items := make([]secretItemResponse, 0, len(result.Items))
	for _, item := range result.Items {
		items = append(items, itemResponse(item))
	}
	writeJSON(w, http.StatusOK, pullResponse{Items: items, Cursor: result.Cursor})
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			writeError(w, domain.ErrUnauthorized)
			return
		}
		userID, err := s.auth.UserIDFromAccessToken(strings.TrimPrefix(header, "Bearer "))
		if err != nil {
			writeError(w, domain.ErrUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(server.WithUserID(r.Context(), userID)))
	})
}

func itemResponse(item domain.Secret) secretItemResponse {
	return secretItemResponse{
		ID:                  item.ID,
		Ciphertext:          base64.StdEncoding.EncodeToString(item.Ciphertext),
		Nonce:               base64.StdEncoding.EncodeToString(item.Nonce),
		ClientUpdatedUnixMS: item.ClientUpdatedAt.UnixMilli(),
		ClientID:            item.ClientID,
		Deleted:             item.Deleted,
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
	if err := decoder.Decode(dst); err != nil {
		writeError(w, domain.ErrInvalidInput)
		return false
	}
	return true
}

func decodeBase64Field(value string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, errors.Join(domain.ErrInvalidInput, err)
	}
	return raw, nil
}

func parseQueryInt(r *http.Request, name string, fallback int64) (int64, error) {
	value := r.URL.Query().Get(name)
	if value == "" {
		return fallback, nil
	}
	return strconv.ParseInt(value, 10, 64)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, err error) {
	message := err.Error()
	if server.HTTPStatus(err) >= 500 {
		message = http.StatusText(server.HTTPStatus(err))
	}
	writeJSON(w, server.HTTPStatus(err), map[string]string{"error": message})
}
