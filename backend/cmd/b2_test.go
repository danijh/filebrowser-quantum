package cmd

import (
	"encoding/json"
	"testing"

	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProvisionScopeJSON_defaults(t *testing.T) {
	var entries []scopeSyncEntry
	require.NoError(t, json.Unmarshal([]byte(provisionScopeJSON("", 0, "")), &entries))
	require.Len(t, entries, 1)
	assert.Equal(t, "/", entries[0].Scope)
	assert.Zero(t, entries[0].QuotaBytes)
	assert.Empty(t, entries[0].QuotaMeter)
}

func TestProvisionScopeJSON_quota(t *testing.T) {
	var entries []scopeSyncEntry
	require.NoError(t, json.Unmarshal([]byte(provisionScopeJSON("/clients/acme", 53687091200, "")), &entries))
	require.Len(t, entries, 1)
	assert.Equal(t, "/clients/acme", entries[0].Scope)
	assert.Equal(t, int64(53687091200), entries[0].QuotaBytes)
	assert.Equal(t, "index_size", entries[0].QuotaMeter)
}

func TestProvisionScopeJSON_explicitMeter(t *testing.T) {
	var entries []scopeSyncEntry
	require.NoError(t, json.Unmarshal([]byte(provisionScopeJSON("/", 1024, "accounted")), &entries))
	require.Len(t, entries, 1)
	assert.Equal(t, "accounted", entries[0].QuotaMeter)
}

func TestResolveScopeQuota_explicitWins(t *testing.T) {
	b, m, err := resolveScopeQuota("anything", "", 2048, "accounted")
	require.NoError(t, err)
	assert.Equal(t, int64(2048), b)
	assert.Equal(t, "accounted", m)
}

func TestResolveScopeQuota_package(t *testing.T) {
	old := settings.Config.Server.QuotaPackages
	defer func() { settings.Config.Server.QuotaPackages = old }()
	settings.Config.Server.QuotaPackages = []*settings.QuotaPackage{
		{Name: "b2-50gb", LimitBytes: 53687091200, Meter: "index_size"},
		{Name: "b2-unlimited-meter", LimitBytes: 1024},
	}

	b, m, err := resolveScopeQuota("b2-50gb", "", 0, "")
	require.NoError(t, err)
	assert.Equal(t, int64(53687091200), b)
	assert.Equal(t, "index_size", m)

	b, m, err = resolveScopeQuota("b2-unlimited-meter", "", 0, "")
	require.NoError(t, err)
	assert.Equal(t, int64(1024), b)
	assert.Empty(t, m)

	_, _, err = resolveScopeQuota("missing", "", 0, "")
	require.Error(t, err)
}

func TestResolveScopeQuota_productAndPackageMutuallyExclusive(t *testing.T) {
	_, _, err := resolveScopeQuota("pkg", "42", 0, "")
	require.Error(t, err)
}
