// Package b2 implements a minimal Backblaze B2 Native API client used for
// provisioning per-client application keys. It is intentionally separate from
// the S3-compatible data path (internal/storage/s3fs): key management is a
// control-plane operation that the S3 API does not expose.
package b2

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const authorizeURL = "https://api.backblazeb2.com/b2api/v2/b2_authorize_account"

// Client is an authorized B2 native API session.
type Client struct {
	APIURL     string
	AuthToken  string
	AccountID  string
	S3APIURL   string // S3-compatible endpoint reported by b2_authorize_account
	HTTPClient *http.Client
}

// Authorize exchanges a keyID/applicationKey pair (master or app key) for an
// API session via b2_authorize_account.
func Authorize(keyID, applicationKey string) (*Client, error) {
	if keyID == "" || applicationKey == "" {
		return nil, fmt.Errorf("B2 key ID and application key are required (set B2_KEY_ID and B2_APP_KEY)")
	}
	req, err := http.NewRequest(http.MethodGet, authorizeURL, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(keyID, applicationKey)

	hc := &http.Client{Timeout: 30 * time.Second}
	res, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("b2 authorize: %w", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("b2 authorize failed (%d): %s", res.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		AccountID   string `json:"accountId"`
		APIURL      string `json:"apiUrl"`
		AuthToken   string `json:"authorizationToken"`
		DownloadURL string `json:"downloadUrl"`
		S3APIURL    string `json:"s3ApiUrl"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("b2 authorize: decode response: %w", err)
	}
	if out.APIURL == "" || out.AuthToken == "" || out.AccountID == "" {
		return nil, fmt.Errorf("b2 authorize: incomplete response")
	}
	return &Client{
		APIURL:     strings.TrimRight(out.APIURL, "/"),
		AuthToken:  out.AuthToken,
		AccountID:  out.AccountID,
		S3APIURL:   strings.TrimRight(out.S3APIURL, "/"),
		HTTPClient: hc,
	}, nil
}

// Region extracts the B2 region (e.g. "us-west-004") from the S3 API URL
// (s3.<region>.backblazeb2.com). Falls back to parsing api.<region> hosts for
// accounts on the legacy API URL format.
func (c *Client) Region() string {
	for _, raw := range []string{c.S3APIURL, c.APIURL} {
		host := raw
		if i := strings.Index(host, "://"); i >= 0 {
			host = host[i+3:]
		}
		parts := strings.SplitN(host, ".", 3)
		// s3.us-west-004.backblazeb2.com → ["s3","us-west-004","backblazeb2.com"]
		// api.us-west-004.backblazeb2.com → same shape
		if len(parts) == 3 && (parts[0] == "s3" || parts[0] == "api") {
			return parts[1]
		}
	}
	return ""
}

// S3Endpoint returns the S3-compatible endpoint for this account's region.
// Prefers the s3ApiUrl reported by b2_authorize_account.
func (c *Client) S3Endpoint() string {
	if c.S3APIURL != "" {
		return c.S3APIURL
	}
	if r := c.Region(); r != "" {
		return "https://s3." + r + ".backblazeb2.com"
	}
	return ""
}

func (c *Client) call(op string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(http.MethodPost, c.APIURL+"/b2api/v2/"+op, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.AuthToken)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("b2 %s: %w", op, err)
	}
	defer res.Body.Close()
	resBody, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("b2 %s failed (%d): %s", op, res.StatusCode, strings.TrimSpace(string(resBody)))
	}
	if out != nil {
		return json.Unmarshal(resBody, out)
	}
	return nil
}

// Bucket is a B2 bucket summary.
type Bucket struct {
	ID   string `json:"bucketId"`
	Name string `json:"bucketName"`
}

// ListBuckets returns buckets visible to the authorized key.
func (c *Client) ListBuckets() ([]Bucket, error) {
	var out struct {
		Buckets []Bucket `json:"buckets"`
	}
	if err := c.call("b2_list_buckets", map[string]string{"accountId": c.AccountID}, &out); err != nil {
		return nil, err
	}
	return out.Buckets, nil
}

// BucketID resolves a bucket name to its ID.
func (c *Client) BucketID(name string) (string, error) {
	buckets, err := c.ListBuckets()
	if err != nil {
		return "", err
	}
	for _, b := range buckets {
		if b.Name == name {
			return b.ID, nil
		}
	}
	return "", fmt.Errorf("bucket %q not found or not visible to this key", name)
}

// CreateBucket creates a private bucket. Requires the writeBuckets capability
// (master key or a dedicated provisioning key) — do NOT grant this to client keys.
func (c *Client) CreateBucket(name string) error {
	return c.call("b2_create_bucket", map[string]string{
		"accountId":  c.AccountID,
		"bucketName": name,
		"bucketType": "allPrivate",
	}, nil)
}

// CORSRule mirrors one entry of the corsRules list accepted by b2_update_bucket.
type CORSRule struct {
	Name           string   `json:"corsRuleName"`
	AllowedOrigins []string `json:"allowedOrigins"`
	AllowedHeaders []string `json:"allowedHeaders,omitempty"`
	AllowedOps     []string `json:"allowedOperations"`
	ExposeHeaders  []string `json:"exposeHeaders,omitempty"`
	MaxAgeSeconds  int      `json:"maxAgeSeconds"`
}

// UpdateBucketCORS replaces the bucket's entire CORS rule list via
// b2_update_bucket (B2 has no merge — the provided list becomes the new list).
// Requires the writeBuckets capability.
func (c *Client) UpdateBucketCORS(bucketID string, rules []CORSRule) error {
	return c.call("b2_update_bucket", map[string]any{
		"accountId": c.AccountID,
		"bucketId":  bucketID,
		"corsRules": rules,
	}, nil)
}

// KeyResult is the credential pair returned by b2_create_key. ApplicationKey is
// shown only once — callers must persist it immediately.
type KeyResult struct {
	KeyID          string `json:"applicationKeyId"`
	ApplicationKey string `json:"applicationKey"`
}

// CreateKeyOptions configures b2_create_key.
type CreateKeyOptions struct {
	KeyName      string
	Capabilities []string
	BucketID     string // empty = all buckets the key may access
	NamePrefix   string // restrict to file names starting with this prefix
	BucketIDs    []string
}

// CreateKey provisions a new application key.
func (c *Client) CreateKey(opts CreateKeyOptions) (*KeyResult, error) {
	payload := map[string]any{
		"accountId":    c.AccountID,
		"capabilities": opts.Capabilities,
		"keyName":      opts.KeyName,
	}
	if opts.BucketID != "" {
		payload["bucketId"] = opts.BucketID
	}
	if len(opts.BucketIDs) > 0 {
		payload["bucketIds"] = opts.BucketIDs
	}
	if opts.NamePrefix != "" {
		payload["namePrefix"] = opts.NamePrefix
	}
	var out KeyResult
	if err := c.call("b2_create_key", payload, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
