// Package fossbilling is a minimal client for the FOSSBilling admin API,
// used by CLI provisioning to resolve a product's storage quota live from
// product.config.storage (e.g. "40 GB") so plan changes in the billing
// admin take effect without editing filebrowser config.
package fossbilling

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Client talks to FOSSBilling's /api/admin endpoints with HTTP Basic auth
// (username "admin", password = admin API token).
type Client struct {
	baseURL string
	token   string
	http    *http.Client
}

// FromEnv builds a client from FOSSBILLING_BASE_URL (default
// http://localhost:8086) and FOSSBILLING_ADMIN_TOKEN (required).
func FromEnv() (*Client, error) {
	base := strings.TrimRight(os.Getenv("FOSSBILLING_BASE_URL"), "/")
	if base == "" {
		base = "http://localhost:8086"
	}
	token := strings.TrimSpace(os.Getenv("FOSSBILLING_ADMIN_TOKEN"))
	if token == "" {
		return nil, fmt.Errorf("FOSSBILLING_ADMIN_TOKEN is not set")
	}
	return &Client{
		baseURL: base,
		token:   token,
		http:    &http.Client{Timeout: 10 * time.Second},
	}, nil
}

type productListResponse struct {
	Result struct {
		List []product `json:"list"`
	} `json:"result"`
}

type product struct {
	ID     json.Number     `json:"id"`
	Title  string          `json:"title"`
	Config json.RawMessage `json:"config"`
}

// productConfig mirrors the FOSSBilling product config keys used for storage
// products. config may arrive as a JSON object or a JSON-encoded string.
type productConfig struct {
	Storage       string `json:"storage"`
	StorageSource string `json:"storage_source"`
}

func (p *product) config() (*productConfig, error) {
	raw := bytes.TrimSpace(p.Config)
	if len(raw) == 0 || string(raw) == "null" {
		return &productConfig{}, nil
	}
	// Some installs store config as a JSON string inside the field.
	var asString string
	if raw[0] == '"' {
		if err := json.Unmarshal(raw, &asString); err != nil {
			return nil, err
		}
		raw = []byte(asString)
	}
	var cfg productConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

var sizePattern = regexp.MustCompile(`(?i)^\s*(\d+(?:\.\d+)?)\s*(b|kb|mb|gb|tb|kib|mib|gib|tib)?\s*$`)

// QuotaBytes parses a FOSSBilling config.storage value like "40 GB" into
// bytes. Unit handling mirrors the website provisioning code: kb/mb/gb/tb
// and their KiB/MiB/GiB/TiB spellings all use 1024-based factors.
func QuotaBytes(quota string) (int64, error) {
	m := sizePattern.FindStringSubmatch(strings.TrimSpace(quota))
	if m == nil {
		return 0, fmt.Errorf("cannot parse storage quota %q", quota)
	}
	value, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, fmt.Errorf("cannot parse storage quota %q: %w", quota, err)
	}
	factor := int64(1)
	switch strings.ToLower(m[2]) {
	case "tb", "tib":
		factor = 1099511627776
	case "gb", "gib":
		factor = 1073741824
	case "mb", "mib":
		factor = 1048576
	case "kb", "kib":
		factor = 1024
	}
	return int64(value*float64(factor) + 0.5), nil
}

// ProductQuota fetches the product list and returns the parsed
// config.storage quota (bytes) for the given FOSSBilling product id.
func (c *Client) ProductQuota(ctx context.Context, productID string) (int64, error) {
	body, err := json.Marshal(map[string]any{"per_page": 100})
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/admin/product/get_list", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.SetBasicAuth("admin", c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("fossbilling product/get_list: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, err
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("fossbilling product/get_list: HTTP %d: %.200s", resp.StatusCode, data)
	}

	var out productListResponse
	if err := json.Unmarshal(data, &out); err != nil {
		return 0, fmt.Errorf("fossbilling product/get_list: invalid JSON: %w", err)
	}
	for i := range out.Result.List {
		p := &out.Result.List[i]
		if p.ID.String() != productID {
			continue
		}
		cfg, err := p.config()
		if err != nil {
			return 0, fmt.Errorf("fossbilling product %s: invalid config: %w", productID, err)
		}
		if cfg.Storage == "" {
			return 0, fmt.Errorf("fossbilling product %s (%s) has no config.storage", productID, p.Title)
		}
		return QuotaBytes(cfg.Storage)
	}
	return 0, fmt.Errorf("fossbilling product %s not found", productID)
}
