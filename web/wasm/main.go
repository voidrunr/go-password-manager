//go:build js && wasm
package main

import (
	"encoding/json"
	"fmt"
	"syscall/js"
	"time"

	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/secretfmt"
)

func main() {
	api := js.Global().Get("Object").New()
	api.Set("call", js.FuncOf(call))
	js.Global().Set("gophkeeper", api)
	if ready := js.Global().Get("onGophkeeperReady"); ready.Type() == js.TypeFunction {
		ready.Invoke()
	}
	select {}
}

// call dispatches one operation and returns {ok, result, error}. result is a
// JSON string on success; error is a plain message on failure.
func call(_ js.Value, args []js.Value) any {
	out := map[string]any{"ok": false, "result": "", "error": ""}
	if len(args) < 2 {
		out["error"] = "expected op and payload"
		return out
	}
	result, err := dispatch(args[0].String(), args[1].String())
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	out["ok"] = true
	out["result"] = result
	return out
}

func dispatch(op, payload string) (string, error) {
	switch op {
	case "newId":
		return newID()
	case "now":
		return now()
	case "registerMaterial":
		return registerMaterial(payload)
	case "deriveVerifier":
		return deriveVerifier(payload)
	case "unwrapDataKey":
		return unwrapDataKey(payload)
	case "encryptEntry":
		return encryptEntry(payload)
	case "decryptEntry":
		return decryptEntry(payload)
	case "otp":
		return otp(payload)
	default:
		return "", fmt.Errorf("unknown operation %q", op)
	}
}

type registerMaterialReq struct {
	Password string `json:"password"`
}

type registerMaterialRes struct {
	PasswordHash string `json:"passwordHash"`
	KDFSalt      []byte `json:"kdfSalt"`
	WrappedKey   []byte `json:"wrappedKey"`
	WrapNonce    []byte `json:"wrapNonce"`
	DataKey      []byte `json:"dataKey"`
	ClientID     string `json:"clientId"`
}

func registerMaterial(payload string) (string, error) {
	var req registerMaterialReq
	if err := json.Unmarshal([]byte(payload), &req); err != nil {
		return "", err
	}
	if req.Password == "" {
		return "", fmt.Errorf("password is required")
	}
	passwordHash, err := crypto.HashPassword(req.Password)
	if err != nil {
		return "", err
	}
	dataKey, err := crypto.NewDataKey()
	if err != nil {
		return "", err
	}
	salt, err := crypto.NewSalt(crypto.SaltSize)
	if err != nil {
		return "", err
	}
	wrapped, nonce, err := crypto.WrapKey(dataKey, crypto.DeriveKey(req.Password, salt))
	if err != nil {
		return "", err
	}
	clientID, err := crypto.NewID()
	if err != nil {
		return "", err
	}
	return marshal(registerMaterialRes{
		PasswordHash: passwordHash, KDFSalt: salt, WrappedKey: wrapped,
		WrapNonce: nonce, DataKey: dataKey, ClientID: clientID,
	})
}

type deriveVerifierReq struct {
	Password string `json:"password"`
	Salt     []byte `json:"salt"`
	Memory   int    `json:"memory"`
	Time     int    `json:"time"`
	Threads  int    `json:"threads"`
}

type deriveVerifierRes struct {
	PasswordHash string `json:"passwordHash"`
}

func deriveVerifier(payload string) (string, error) {
	var req deriveVerifierReq
	if err := json.Unmarshal([]byte(payload), &req); err != nil {
		return "", err
	}
	hash, err := crypto.HashPasswordWithParams(req.Password, crypto.PHCParams{
		Memory: req.Memory, Time: req.Time, Threads: req.Threads, Salt: req.Salt,
	})
	if err != nil {
		return "", err
	}
	return marshal(deriveVerifierRes{PasswordHash: hash})
}

type unwrapReq struct {
	Password   string `json:"password"`
	KDFSalt    []byte `json:"kdfSalt"`
	WrappedKey []byte `json:"wrappedKey"`
	WrapNonce  []byte `json:"wrapNonce"`
}

type unwrapRes struct {
	DataKey []byte `json:"dataKey"`
}

func unwrapDataKey(payload string) (string, error) {
	var req unwrapReq
	if err := json.Unmarshal([]byte(payload), &req); err != nil {
		return "", err
	}
	dataKey, err := crypto.UnwrapKey(req.WrappedKey, req.WrapNonce, crypto.DeriveKey(req.Password, req.KDFSalt))
	if err != nil {
		return "", fmt.Errorf("invalid password: %w", err)
	}
	return marshal(unwrapRes{DataKey: dataKey})
}

type encryptReq struct {
	DataKey   []byte          `json:"dataKey"`
	Login     string          `json:"login"`
	ID        string          `json:"id"`
	Payload   json.RawMessage `json:"payload"`
	UpdatedAt string          `json:"updatedAt"`
	Deleted   bool            `json:"deleted"`
}

type encryptRes struct {
	Ciphertext          []byte `json:"ciphertext"`
	Nonce               []byte `json:"nonce"`
	ClientUpdatedUnixMs int64  `json:"clientUpdatedUnixMs"`
}

func encryptEntry(payload string) (string, error) {
	var req encryptReq
	if err := json.Unmarshal([]byte(payload), &req); err != nil {
		return "", err
	}
	if len(req.DataKey) != crypto.KeySize {
		return "", fmt.Errorf("invalid data key")
	}
	if req.ID == "" || req.Login == "" {
		return "", fmt.Errorf("login and id are required")
	}
	var entry domain.Payload
	if len(req.Payload) > 0 && string(req.Payload) != "null" {
		if err := json.Unmarshal(req.Payload, &entry); err != nil {
			return "", fmt.Errorf("decode payload: %w", err)
		}
	}
	updatedAt, err := time.Parse(time.RFC3339Nano, req.UpdatedAt)
	if err != nil {
		return "", fmt.Errorf("invalid updatedAt: %w", err)
	}
	plain, err := secretfmt.Encode(secretfmt.Stored{
		Payload: entry, UpdatedAt: updatedAt, Deleted: req.Deleted,
	})
	if err != nil {
		return "", err
	}
	ciphertext, nonce, err := crypto.Encrypt(req.DataKey, secretfmt.AAD(req.Login, req.ID), plain)
	if err != nil {
		return "", err
	}
	return marshal(encryptRes{
		Ciphertext: ciphertext, Nonce: nonce, ClientUpdatedUnixMs: updatedAt.UnixMilli(),
	})
}

type decryptReq struct {
	DataKey             []byte `json:"dataKey"`
	Login               string `json:"login"`
	ID                  string `json:"id"`
	Ciphertext          []byte `json:"ciphertext"`
	Nonce               []byte `json:"nonce"`
	ClientUpdatedUnixMs int64  `json:"clientUpdatedUnixMs"`
}

type decryptRes struct {
	Payload   json.RawMessage `json:"payload"`
	UpdatedAt string          `json:"updatedAt"`
	Deleted   bool            `json:"deleted"`
}

func decryptEntry(payload string) (string, error) {
	var req decryptReq
	if err := json.Unmarshal([]byte(payload), &req); err != nil {
		return "", err
	}
	if len(req.Ciphertext) == 0 {
		return marshal(decryptRes{
			Payload:   json.RawMessage(`{}`),
			UpdatedAt: time.UnixMilli(req.ClientUpdatedUnixMs).UTC().Format(time.RFC3339Nano),
		})
	}
	plain, err := crypto.Decrypt(req.DataKey, secretfmt.AAD(req.Login, req.ID), req.Ciphertext, req.Nonce)
	if err != nil {
		return "", fmt.Errorf("decrypt entry: %w", err)
	}
	stored, err := secretfmt.Decode(plain)
	if err != nil {
		return "", fmt.Errorf("decode entry: %w", err)
	}
	updatedAt := stored.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.UnixMilli(req.ClientUpdatedUnixMs).UTC()
	}
	raw, err := json.Marshal(stored.Payload)
	if err != nil {
		return "", err
	}
	return marshal(decryptRes{
		Payload: raw, UpdatedAt: updatedAt.UTC().Format(time.RFC3339Nano), Deleted: stored.Deleted,
	})
}

type otpReq struct {
	Secret    string `json:"secret"`
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
	Counter   uint64 `json:"counter"`
}

type otpRes struct {
	Code        string `json:"code"`
	NextCounter uint64 `json:"nextCounter"`
}

func otp(payload string) (string, error) {
	var req otpReq
	if err := json.Unmarshal([]byte(payload), &req); err != nil {
		return "", err
	}
	raw, err := crypto.DecodeBase32(req.Secret)
	if err != nil {
		return "", err
	}
	digits := req.Digits
	if digits == 0 {
		digits = 6
	}
	next := req.Counter
	var code string
	if req.Period > 0 {
		code, err = crypto.TOTP(raw, time.Now().UTC(), req.Period, digits, req.Algorithm)
	} else {
		code, err = crypto.HOTP(raw, req.Counter, digits, req.Algorithm)
		next = req.Counter + 1
	}
	if err != nil {
		return "", err
	}
	return marshal(otpRes{Code: code, NextCounter: next})
}

func newID() (string, error) {
	id, err := crypto.NewID()
	if err != nil {
		return "", err
	}
	return marshal(struct {
		ID string `json:"id"`
	}{ID: id})
}

func now() (string, error) {
	at := time.Now().UTC()
	return marshal(struct {
		RFC3339 string `json:"rfc3339"`
		UnixMs  int64  `json:"unixMs"`
	}{RFC3339: at.Format(time.RFC3339Nano), UnixMs: at.UnixMilli()})
}

func marshal(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
