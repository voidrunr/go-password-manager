package repository

import (
	"testing"
	"time"

	"github.com/voidrunr/gophkeeper/internal/domain"
)

func TestNewer(t *testing.T) {
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	later := base.Add(time.Minute)

	tests := []struct {
		name     string
		incoming domain.Secret
		current  domain.Secret
		want     bool
	}{
		{
			name:     "newer timestamp wins",
			incoming: domain.Secret{ClientUpdatedAt: later, ClientID: "a"},
			current:  domain.Secret{ClientUpdatedAt: base, ClientID: "z"},
			want:     true,
		},
		{
			name:     "older timestamp loses",
			incoming: domain.Secret{ClientUpdatedAt: base, ClientID: "z"},
			current:  domain.Secret{ClientUpdatedAt: later, ClientID: "a"},
			want:     false,
		},
		{
			name:     "equal timestamp larger client id wins",
			incoming: domain.Secret{ClientUpdatedAt: base, ClientID: "b"},
			current:  domain.Secret{ClientUpdatedAt: base, ClientID: "a"},
			want:     true,
		},
		{
			name:     "equal timestamp smaller client id loses",
			incoming: domain.Secret{ClientUpdatedAt: base, ClientID: "a"},
			current:  domain.Secret{ClientUpdatedAt: base, ClientID: "b"},
			want:     false,
		},
		{
			name:     "tombstone wins over live record",
			incoming: domain.Secret{ClientUpdatedAt: base, ClientID: "a", Deleted: true},
			current:  domain.Secret{ClientUpdatedAt: base, ClientID: "a", Deleted: false},
			want:     true,
		},
		{
			name:     "live record does not beat tombstone",
			incoming: domain.Secret{ClientUpdatedAt: base, ClientID: "a", Deleted: false},
			current:  domain.Secret{ClientUpdatedAt: base, ClientID: "a", Deleted: true},
			want:     false,
		},
		{
			name:     "two tombstones do not replace each other",
			incoming: domain.Secret{ClientUpdatedAt: base, ClientID: "a", Deleted: true},
			current:  domain.Secret{ClientUpdatedAt: base, ClientID: "a", Deleted: true},
			want:     false,
		},
		{
			name:     "identical live records do not replace each other",
			incoming: domain.Secret{ClientUpdatedAt: base, ClientID: "a"},
			current:  domain.Secret{ClientUpdatedAt: base, ClientID: "a"},
			want:     false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Newer(tt.incoming, tt.current); got != tt.want {
				t.Fatalf("Newer() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCompareNormalizesTimestamps(t *testing.T) {
	// The same instant expressed in two zones must compare as equal timestamps,
	// so the client ID tie-break decides the winner.
	utc := time.Date(2026, 5, 1, 8, 0, 0, 0, time.UTC)
	shifted := utc.In(time.FixedZone("UTC+3", 3*60*60))

	incoming := domain.Secret{ClientUpdatedAt: shifted, ClientID: "b"}
	current := domain.Secret{ClientUpdatedAt: utc, ClientID: "a"}
	if !Compare(incoming, current) {
		t.Fatal("expected larger client id to win after normalisation")
	}
}

func TestCompareTreatsZeroTimestampAsEpoch(t *testing.T) {
	incoming := domain.Secret{ClientID: "z"}
	current := domain.Secret{ClientUpdatedAt: time.Unix(0, 0).Add(time.Second).UTC(), ClientID: "a"}
	if Compare(incoming, current) {
		t.Fatal("zero timestamp should normalise to the epoch and lose to a later record")
	}
}

func TestNormalize(t *testing.T) {
	if got := normalize(time.Time{}); !got.Equal(time.Unix(0, 0)) || got.Location() != time.UTC {
		t.Fatalf("normalize(zero) = %v, want epoch UTC", got)
	}
	local := time.Date(2026, 3, 4, 5, 6, 7, 0, time.FixedZone("X", 3600))
	if got := normalize(local); got.Location() != time.UTC || !got.Equal(local) {
		t.Fatalf("normalize(local) = %v, want same instant in UTC", got)
	}
}
