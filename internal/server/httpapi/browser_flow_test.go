package httpapi

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/crypto"
	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/secretfmt"
)

// TestBrowserFlow mirrors the exact sequence the Elm client performs over REST:
// register with client-side material, fetch the Argon2id hint, rebuild the
// verifier, unwrap the data key, encrypt a secret and read it back from pull.
func TestBrowserFlow(t *testing.T) {
	_, base := testServer(t)

	const password = "correct horse battery staple"
	kdfSalt, err := crypto.NewSalt(crypto.SaltSize)
	if err != nil {
		t.Fatal(err)
	}
	dataKey, err := crypto.NewDataKey()
	if err != nil {
		t.Fatal(err)
	}
	wrappedKey, wrapNonce, err := crypto.WrapKey(dataKey, crypto.DeriveKey(password, kdfSalt))
	if err != nil {
		t.Fatal(err)
	}
	passwordHash, err := crypto.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}

	status, registered := request(t, http.MethodPost, base+"/api/v1/auth/register", "", map[string]any{
		"login":         "alice",
		"password_hash": passwordHash,
		"kdf_salt":      base64.StdEncoding.EncodeToString(kdfSalt),
		"wrapped_key":   base64.StdEncoding.EncodeToString(wrappedKey),
		"wrap_nonce":    base64.StdEncoding.EncodeToString(wrapNonce),
	})
	if status != http.StatusOK {
		t.Fatalf("register: %d %#v", status, registered)
	}

	status, hint := request(t, http.MethodPost, base+"/api/v1/auth/hint", "", map[string]any{"login": "alice"})
	if status != http.StatusOK {
		t.Fatalf("hint: %d %#v", status, hint)
	}
	verifier, err := crypto.HashPasswordWithParams(password, crypto.PHCParams{
		Memory:  int(hint["memory"].(float64)),
		Time:    int(hint["time"].(float64)),
		Threads: int(hint["threads"].(float64)),
		Salt:    mustBase64(t, hint["salt"].(string)),
	})
	if err != nil {
		t.Fatal(err)
	}

	status, login := request(t, http.MethodPost, base+"/api/v1/auth/login", "", map[string]any{
		"login": "alice", "password_hash": verifier,
	})
	if status != http.StatusOK {
		t.Fatalf("login: %d %#v", status, login)
	}
	token := login["access_token"].(string)

	unwrapped, err := crypto.UnwrapKey(
		mustBase64(t, login["wrapped_key"].(string)),
		mustBase64(t, login["wrap_nonce"].(string)),
		crypto.DeriveKey(password, mustBase64(t, login["kdf_salt"].(string))),
	)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	if !bytes.Equal(unwrapped, dataKey) {
		t.Fatal("unwrapped data key does not match the original")
	}

	id, err := crypto.NewID()
	if err != nil {
		t.Fatal(err)
	}
	updatedAt := time.Now().UTC()
	payload := domain.Payload{Kind: domain.KindCredential, Title: "Mail", Login: "a@b.c", Password: "pw"}
	plain, err := secretfmt.Encode(secretfmt.Stored{Payload: payload, UpdatedAt: updatedAt})
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, nonce, err := crypto.Encrypt(unwrapped, secretfmt.AAD("alice", id), plain)
	if err != nil {
		t.Fatal(err)
	}

	status, pushed := request(t, http.MethodPost, base+"/api/v1/secrets/push", token, map[string]any{
		"items": []map[string]any{{
			"id":                     id,
			"ciphertext":             base64.StdEncoding.EncodeToString(ciphertext),
			"nonce":                  base64.StdEncoding.EncodeToString(nonce),
			"client_updated_unix_ms": updatedAt.UnixMilli(),
			"client_id":              "browser",
			"deleted":                false,
		}},
	})
	if status != http.StatusOK {
		t.Fatalf("push: %d %#v", status, pushed)
	}

	status, pulled := request(t, http.MethodGet, base+"/api/v1/secrets/pull?since=0&limit=100", token, nil)
	if status != http.StatusOK {
		t.Fatalf("pull: %d %#v", status, pulled)
	}
	items, _ := pulled["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("pull returned %d items, want 1", len(items))
	}
	item := items[0].(map[string]any)

	gotPlain, err := crypto.Decrypt(
		unwrapped,
		secretfmt.AAD("alice", item["id"].(string)),
		mustBase64(t, item["ciphertext"].(string)),
		mustBase64(t, item["nonce"].(string)),
	)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	stored, err := secretfmt.Decode(gotPlain)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if stored.Payload.Title != "Mail" || stored.Payload.Password != "pw" {
		t.Fatalf("payload mismatch: %+v", stored.Payload)
	}
}

func mustBase64(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatalf("decode base64 %q: %v", value, err)
	}
	return decoded
}
