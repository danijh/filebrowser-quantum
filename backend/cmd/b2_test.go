package cmd

import (
	"encoding/json"
	"testing"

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
