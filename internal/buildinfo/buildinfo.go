// Package buildinfo exposes version metadata injected at link time.
package buildinfo

import "fmt"

var (
	// Version is set via -ldflags "-X .../internal/buildinfo.Version=...".
	Version = "dev"
	// Date is the UTC build timestamp in RFC3339 form.
	Date = "unknown"
	// Commit is the source revision the binary was built from.
	Commit = "unknown"
)

// Info is a snapshot of the build metadata.
type Info struct {
	Version string
	Date    string
	Commit  string
}

// Get returns the values compiled into the binary.
func Get() Info { return Info{Version: Version, Date: Date, Commit: Commit} }

// String renders the metadata as a single human-readable line.
func (i Info) String() string {
	return fmt.Sprintf("version=%s build_date=%s commit=%s", i.Version, i.Date, i.Commit)
}
