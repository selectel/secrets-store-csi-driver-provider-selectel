package server

import (
	"context"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/secrets-store-csi-driver/provider/v1alpha1"

	"github.com/selectel/secrets-store-csi-driver-provider-selectel/internal/version"
)

func TestVersion(t *testing.T) {
	resp, err := New(nil, slog.New(slog.DiscardHandler)).Version(context.Background(), &v1alpha1.VersionRequest{Version: "v1alpha1"})
	require.NoError(t, err)
	assert.Equal(t, "v1alpha1", resp.Version)
	assert.Equal(t, "secrets-store-csi-driver-provider-selectel", resp.RuntimeName)
	assert.Equal(t, version.Version, resp.RuntimeVersion)
}
