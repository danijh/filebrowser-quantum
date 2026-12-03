package fossbilling

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQuotaBytes(t *testing.T) {
	cases := map[string]int64{
		"40 GB":   40 * 1073741824,
		"110 GB":  110 * 1073741824,
		"450 GB":  450 * 1073741824,
		"1 TB":    1099511627776,
		"5 GB":    5 * 1073741824,
		"512 MB":  512 * 1048576,
		"1024":    1024,
		"10 gb":   10 * 1073741824,
		"1.5 GiB": 3 * 1073741824 / 2,
	}
	for in, want := range cases {
		got, err := QuotaBytes(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}

	for _, bad := range []string{"", "unlimited", "abc GB", "-5 GB"} {
		_, err := QuotaBytes(bad)
		assert.Error(t, err, bad)
	}
}

func TestProductQuota(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"list": []map[string]any{
					{"id": 7, "title": "Starter (40 GB)", "config": map[string]any{"storage": "40 GB", "storage_source": "personal-storage"}},
					{"id": 8, "title": "Creative", "config": `{"storage":"110 GB"}`},
					{"id": 9, "title": "NoStorage", "config": map[string]any{}},
				},
			},
		})
	}))
	defer srv.Close()

	c := &Client{baseURL: srv.URL, token: "secret-token", http: srv.Client()}
	got, err := c.ProductQuota(context.Background(), "7")
	require.NoError(t, err)
	assert.Equal(t, int64(40*1073741824), got)
	assert.Equal(t, "/api/admin/product/get_list", gotPath)
	assert.Contains(t, gotAuth, "Basic ")

	got, err = c.ProductQuota(context.Background(), "8")
	require.NoError(t, err)
	assert.Equal(t, int64(110*1073741824), got)

	_, err = c.ProductQuota(context.Background(), "9")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "config.storage")

	_, err = c.ProductQuota(context.Background(), "999")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}
