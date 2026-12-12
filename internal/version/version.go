// Package version reports the semantic version of the skinner build.
package version

// Version is the version advertised by this build. Release binaries inject the
// real value at link time via
// -X github.com/mevarx/Skinner/internal/version.Version={{.Version}};
// development builds keep the default.
var Version = "0.1.0"
