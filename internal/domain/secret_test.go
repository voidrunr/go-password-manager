package domain

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSecretKindString(t *testing.T) {
	tests := []struct {
		name string
		kind SecretKind
		want string
	}{
		{name: "credential", kind: KindCredential, want: "credential"},
		{name: "text", kind: KindText, want: "text"},
		{name: "binary", kind: KindBinary, want: "binary"},
		{name: "card", kind: KindCard, want: "card"},
		{name: "otp", kind: KindOTP, want: "otp"},
		{name: "zero", kind: 0, want: "unknown"},
		{name: "out of range", kind: 99, want: "unknown"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.kind.String(); got != tc.want {
				t.Fatalf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseSecretKind(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    SecretKind
		wantErr bool
	}{
		{name: "credential", input: "credential", want: KindCredential},
		{name: "text", input: "text", want: KindText},
		{name: "binary", input: "binary", want: KindBinary},
		{name: "card", input: "card", want: KindCard},
		{name: "otp", input: "otp", want: KindOTP},
		{name: "unknown", input: "unknown", wantErr: true},
		{name: "empty", input: "", wantErr: true},
		{name: "uppercase", input: "TEXT", wantErr: true},
		{name: "padded", input: " text ", wantErr: true},
		{name: "bogus", input: "bogus", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSecretKind(tc.input)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "unknown secret kind") {
					t.Fatalf("error = %v, want unknown secret kind", err)
				}
				if got != 0 {
					t.Fatalf("kind = %d on error, want 0", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("kind = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSecretKindMarshalJSON(t *testing.T) {
	tests := []struct {
		name string
		kind SecretKind
		want string
	}{
		{name: "credential", kind: KindCredential, want: `"credential"`},
		{name: "text", kind: KindText, want: `"text"`},
		{name: "binary", kind: KindBinary, want: `"binary"`},
		{name: "card", kind: KindCard, want: `"card"`},
		{name: "otp", kind: KindOTP, want: `"otp"`},
		{name: "zero", kind: 0, want: `"unknown"`},
		{name: "out of range", kind: 99, want: `"unknown"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.kind.MarshalJSON()
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("MarshalJSON() = %s, want %s", got, tc.want)
			}
			encoded, err := json.Marshal(tc.kind)
			if err != nil {
				t.Fatal(err)
			}
			if string(encoded) != tc.want {
				t.Fatalf("json.Marshal() = %s, want %s", encoded, tc.want)
			}
		})
	}
}

func TestSecretKindMarshalJSONInPayload(t *testing.T) {
	encoded, err := json.Marshal(Payload{Kind: KindOTP, Title: "mail"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"kind":"otp"`) {
		t.Fatalf("unexpected payload JSON: %s", encoded)
	}
}

func TestSecretKindUnmarshalJSON(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    SecretKind
		wantErr bool
	}{
		{name: "credential", input: `"credential"`, want: KindCredential},
		{name: "text", input: `"text"`, want: KindText},
		{name: "binary", input: `"binary"`, want: KindBinary},
		{name: "card", input: `"card"`, want: KindCard},
		{name: "otp", input: `"otp"`, want: KindOTP},
		{name: "unknown", input: `"unknown"`, want: 0},
		{name: "bogus", input: `"bogus"`, wantErr: true},
		{name: "empty string", input: `""`, wantErr: true},
		{name: "number", input: `7`, wantErr: true},
		{name: "null", input: `null`, wantErr: true},
		{name: "array", input: `["otp"]`, wantErr: true},
		{name: "malformed", input: `{`, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got SecretKind
			err := json.Unmarshal([]byte(tc.input), &got)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("input %s accepted", tc.input)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("kind = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSecretKindUnmarshalJSONKeepsValueOnError(t *testing.T) {
	got := KindCard
	if err := got.UnmarshalJSON([]byte(`"bogus"`)); err == nil {
		t.Fatal("invalid kind accepted")
	}
	if got != KindCard {
		t.Fatalf("kind changed on error: %d", got)
	}
}

func TestSecretKindJSONRoundTrip(t *testing.T) {
	for _, kind := range []SecretKind{0, KindCredential, KindText, KindBinary, KindCard, KindOTP, 99} {
		t.Run(kind.String(), func(t *testing.T) {
			encoded, err := json.Marshal(kind)
			if err != nil {
				t.Fatal(err)
			}
			var decoded SecretKind
			if err := json.Unmarshal(encoded, &decoded); err != nil {
				t.Fatal(err)
			}
			want := kind
			if want > KindOTP {
				want = 0
			}
			if decoded != want {
				t.Fatalf("round trip = %d, want %d", decoded, want)
			}
		})
	}
}
