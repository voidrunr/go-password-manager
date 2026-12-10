package secretfmt_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/domain"
	"github.com/voidrunr/gophkeeper/internal/secretfmt"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	updated := time.Date(2026, 12, 9, 12, 30, 45, 123456789, time.UTC)
	in := secretfmt.Stored{
		Payload: domain.Payload{
			Kind:     domain.KindCard,
			Title:    "bank",
			Metadata: "personal",
			Card: &domain.Card{
				Number: "0000123412341234", Holder: "A B", Expiry: "12/30", CVV: "123", BankName: "Bank",
			},
		},
		UpdatedAt: updated,
	}
	encoded, err := secretfmt.Encode(in)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	out, err := secretfmt.Decode(encoded)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Payload.Kind != domain.KindCard || out.Payload.Card == nil {
		t.Fatalf("payload mismatch: %+v", out.Payload)
	}
	if out.Payload.Card.Number != "0000123412341234" {
		t.Fatalf("card number lost leading zeroes: %q", out.Payload.Card.Number)
	}
	if !out.UpdatedAt.Equal(updated) {
		t.Fatalf("updated_at = %s, want %s", out.UpdatedAt, updated)
	}
	if out.Deleted {
		t.Fatal("deleted flag should default to false")
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	if _, err := secretfmt.Decode([]byte("not json")); err == nil {
		t.Fatal("expected an error for invalid plaintext")
	}
}

func TestAADIsLengthPrefixed(t *testing.T) {
	got := secretfmt.AAD("alice", "abc")
	want := []byte("gophkeeper:entry:v1\n5:alice\n3:abc")
	if !bytes.Equal(got, want) {
		t.Fatalf("AAD = %q, want %q", got, want)
	}

	pairs := [][2]string{
		{"a", "bc"},
		{"ab", "c"},
		{"alice", "abc"},
		{"bob", "abc"},
		{"alice", "abd"},
	}
	seen := make(map[string]bool, len(pairs))
	for _, pair := range pairs {
		key := string(secretfmt.AAD(pair[0], pair[1]))
		if seen[key] {
			t.Fatalf("AAD collision for %v", pair)
		}
		seen[key] = true
	}
}
