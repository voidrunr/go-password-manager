package buildinfo

import "testing"

func TestGet(t *testing.T) {
	oldVersion, oldDate, oldCommit := Version, Date, Commit
	t.Cleanup(func() {
		Version, Date, Commit = oldVersion, oldDate, oldCommit
	})
	Version, Date, Commit = "v1.2.3", "2026-01-02T03:04:05Z", "abc123"
	info := Get()
	if info.Version != Version || info.Date != Date || info.Commit != Commit {
		t.Fatalf("Get() = %+v, want version=%q date=%q commit=%q", info, Version, Date, Commit)
	}
	info.Version = "changed"
	info.Date = "changed"
	info.Commit = "changed"
	if Version != "v1.2.3" || Date != "2026-01-02T03:04:05Z" || Commit != "abc123" {
		t.Fatalf("Get() did not return a snapshot: %q %q %q", Version, Date, Commit)
	}
}

func TestInfoString(t *testing.T) {
	tests := []struct {
		name string
		info Info
		want string
	}{
		{name: "zero", info: Info{}, want: "version= build_date= commit="},
		{name: "defaults", info: Info{Version: "dev", Date: "unknown", Commit: "unknown"}, want: "version=dev build_date=unknown commit=unknown"},
		{name: "release", info: Info{Version: "v2.0.0", Date: "2026-11-22T00:00:00Z", Commit: "deadbee"}, want: "version=v2.0.0 build_date=2026-11-22T00:00:00Z commit=deadbee"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.info.String(); got != tc.want {
				t.Fatalf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}
