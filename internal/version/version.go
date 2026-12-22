// Package version holds build-time identity of the provider.
package version

// RuntimeName is the provider name reported to the driver.
const RuntimeName = "secrets-store-csi-driver-provider-selectel"

// Version is overwritten at build time with -ldflags -X.
var Version = "0.0.0-dev"
