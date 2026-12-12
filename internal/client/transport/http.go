package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/voidrunr/gophkeeper/internal/config"
	"github.com/voidrunr/gophkeeper/internal/domain"
)

type httpClient struct {
	baseURL string
	client  *http.Client
}

// NewHTTP builds a REST client. cfg.Server may be a host:port pair or a full
// http(s) URL; cfg.TLS decides the scheme only for host:port values.
func NewHTTP(cfg config.ClientConfig) Client {
	base := strings.TrimRight(cfg.Server, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		scheme := "http"
		if cfg.TLS {
			scheme = "https"
		}
		base = scheme + "://" + base
	}
	return &httpClient{baseURL: base, client: &http.Client{Timeout: cfg.TimeoutOrDefault()}}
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
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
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

// Register implements transport.Client.
func (c *httpClient) Register(ctx context.Context, req domain.RegisterRequest) (domain.TokenPair, error) {
	var response tokenPairResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/auth/register", "", registerRequest{
		Login: req.Login, PasswordHash: req.PasswordHash,
		KDFSalt: encode(req.KDFSalt), WrappedKey: encode(req.WrappedKey), WrapNonce: encode(req.WrapNonce),
	}, &response)
	if err != nil {
		return domain.TokenPair{}, err
	}
	return domain.TokenPair{AccessToken: response.AccessToken, RefreshToken: response.RefreshToken}, nil
}

// LoginHint implements transport.Client.
func (c *httpClient) LoginHint(ctx context.Context, login string) (domain.PasswordHint, error) {
	var response loginHintResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/auth/hint", "", loginHintRequest{Login: login}, &response); err != nil {
		return domain.PasswordHint{}, err
	}
	salt, err := decode(response.Salt)
	if err != nil {
		return domain.PasswordHint{}, err
	}
	return domain.PasswordHint{Salt: salt, Memory: response.Memory, Time: response.Time, Threads: response.Threads}, nil
}

// Login implements transport.Client.
func (c *httpClient) Login(ctx context.Context, creds domain.Credentials) (domain.LoginResult, error) {
	var response loginResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/auth/login", "", credentialsRequest{
		Login: creds.Login, PasswordHash: creds.PasswordHash,
	}, &response)
	if err != nil {
		return domain.LoginResult{}, err
	}
	salt, err := decode(response.KDFSalt)
	if err != nil {
		return domain.LoginResult{}, err
	}
	wrapped, err := decode(response.WrappedKey)
	if err != nil {
		return domain.LoginResult{}, err
	}
	nonce, err := decode(response.WrapNonce)
	if err != nil {
		return domain.LoginResult{}, err
	}
	return domain.LoginResult{
		AccessToken: response.AccessToken, RefreshToken: response.RefreshToken,
		PasswordHash: response.PasswordHash, KDFSalt: salt, WrappedKey: wrapped, WrapNonce: nonce,
	}, nil
}

// Refresh implements transport.Client.
func (c *httpClient) Refresh(ctx context.Context, refreshToken string) (domain.TokenPair, error) {
	var response tokenPairResponse
	err := c.do(ctx, http.MethodPost, "/api/v1/auth/refresh", "", refreshRequest{RefreshToken: refreshToken}, &response)
	if err != nil {
		return domain.TokenPair{}, err
	}
	return domain.TokenPair{AccessToken: response.AccessToken, RefreshToken: response.RefreshToken}, nil
}

// Logout implements transport.Client.
func (c *httpClient) Logout(ctx context.Context, refreshToken string) error {
	return c.do(ctx, http.MethodPost, "/api/v1/auth/logout", "", refreshRequest{RefreshToken: refreshToken}, nil)
}

// Push implements transport.Client.
func (c *httpClient) Push(ctx context.Context, accessToken string, items []domain.Secret) (domain.PushResult, error) {
	request := pushRequest{Items: make([]secretItemRequest, 0, len(items))}
	for _, item := range items {
		request.Items = append(request.Items, secretItemRequest{
			ID: item.ID, Ciphertext: encode(item.Ciphertext), Nonce: encode(item.Nonce),
			ClientUpdatedUnixMS: item.ClientUpdatedAt.UnixMilli(),
			ClientID:            item.ClientID, Deleted: item.Deleted,
		})
	}
	var response pushResponse
	if err := c.do(ctx, http.MethodPost, "/api/v1/secrets/push", accessToken, request, &response); err != nil {
		return domain.PushResult{}, err
	}
	conflicts := make([]domain.Secret, 0, len(response.Conflicts))
	for _, item := range response.Conflicts {
		conflicts = append(conflicts, fromHTTPItem(item))
	}
	return domain.PushResult{Conflicts: conflicts, Cursor: response.Cursor}, nil
}

// Pull implements transport.Client.
func (c *httpClient) Pull(ctx context.Context, accessToken string, since int64, limit int) (domain.PullResult, error) {
	query := url.Values{}
	query.Set("since", strconv.FormatInt(since, 10))
	query.Set("limit", strconv.Itoa(limit))
	var response pullResponse
	if err := c.do(ctx, http.MethodGet, "/api/v1/secrets/pull?"+query.Encode(), accessToken, nil, &response); err != nil {
		return domain.PullResult{}, err
	}
	items := make([]domain.Secret, 0, len(response.Items))
	for _, item := range response.Items {
		items = append(items, fromHTTPItem(item))
	}
	return domain.PullResult{Items: items, Cursor: response.Cursor}, nil
}

// Close implements transport.Client.
func (c *httpClient) Close() error {
	c.client.CloseIdleConnections()
	return nil
}

func (c *httpClient) do(ctx context.Context, method, path, token string, body any, dst any) error {
	var payload io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = strings.NewReader(string(encoded))
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode >= http.StatusBadRequest {
		var bodyError struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(response.Body).Decode(&bodyError)
		return mapHTTPStatus(response.StatusCode, bodyError.Error)
	}
	if dst == nil {
		return nil
	}
	return json.NewDecoder(response.Body).Decode(dst)
}

func fromHTTPItem(item secretItemResponse) domain.Secret {
	ciphertext, _ := decode(item.Ciphertext)
	nonce, _ := decode(item.Nonce)
	return domain.Secret{
		ID: item.ID, Ciphertext: ciphertext, Nonce: nonce,
		ClientUpdatedAt: time.UnixMilli(item.ClientUpdatedUnixMS).UTC(),
		ClientID:        item.ClientID, Deleted: item.Deleted,
	}
}

func encode(value []byte) string { return base64.StdEncoding.EncodeToString(value) }

func decode(value string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 value", domain.ErrInvalidInput)
	}
	return raw, nil
}

func mapHTTPStatus(status int, message string) error {
	switch status {
	case http.StatusBadRequest:
		return fmt.Errorf("%w: %s", domain.ErrInvalidInput, message)
	case http.StatusUnauthorized:
		return fmt.Errorf("%w: %s", domain.ErrUnauthorized, message)
	case http.StatusNotFound:
		return fmt.Errorf("%w: %s", domain.ErrNotFound, message)
	case http.StatusConflict:
		return fmt.Errorf("%w: %s", domain.ErrUserExists, message)
	default:
		if message == "" {
			message = http.StatusText(status)
		}
		return errors.New(message)
	}
}
