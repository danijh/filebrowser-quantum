package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/gtsteffaniak/filebrowser/backend/internal/b2"
)

// b2Auth carries B2 native API credentials. Use a dedicated provisioning key or
// the master key — NEVER a client data key. Read from env to keep secrets out
// of shell history and config files.
type b2Auth struct {
	KeyID  string `env:"B2_KEY_ID" help:"B2 key ID / application key ID"`
	AppKey string `env:"B2_APP_KEY" help:"B2 application key"`
}

func (a *b2Auth) client() (*b2.Client, error) {
	return b2.Authorize(a.KeyID, a.AppKey)
}

// B2Cmd groups Backblaze B2 control-plane commands (key/bucket provisioning).
// These use the B2 Native API, not the S3-compatible data path.
type B2Cmd struct {
	Provision    B2ProvisionCmd    `cmd:"" name:"provision" help:"Create a per-client app key restricted to bucket+prefix and print a source config snippet"`
	Buckets      B2BucketsCmd      `cmd:"" name:"buckets" help:"List buckets visible to the authorized key"`
	CreateBucket B2CreateBucketCmd `cmd:"" name:"create-bucket" help:"Create a private bucket (needs writeBuckets capability, e.g. master key)"`
	Cors         B2CorsCmd         `cmd:"" name:"cors" help:"Replace a bucket's CORS rules (needed for browser presigned uploads)"`
}

type B2BucketsCmd struct {
	b2Auth `embed:""`
}

func (b *B2BucketsCmd) Run() error {
	client, err := b.client()
	if err != nil {
		return err
	}
	buckets, err := client.ListBuckets()
	if err != nil {
		return err
	}
	for _, bk := range buckets {
		fmt.Printf("%s\t%s\n", bk.Name, bk.ID)
	}
	return nil
}

type B2CreateBucketCmd struct {
	b2Auth `embed:""`
	Name   string `arg:"" help:"Bucket name (globally unique per B2 account/region)"`
	Region string `name:"region" help:"Override region; default uses the key's home region"`
}

func (b *B2CreateBucketCmd) Run() error {
	client, err := b.client()
	if err != nil {
		return err
	}
	if err := client.CreateBucket(b.Name); err != nil {
		return err
	}
	fmt.Printf("created private bucket %q\n", b.Name)
	return nil
}

type B2CorsCmd struct {
	b2Auth `embed:""`

	Bucket  string   `arg:"" help:"Bucket name"`
	Origins []string `name:"origin" required:"" help:"Allowed origin(s), e.g. https://files.example.com (repeatable; 'https' allows any HTTPS origin)"`
	Ops     string   `name:"ops" help:"Comma-separated allowedOperations (default s3_put,s3_get,s3_head)"`
	Headers string   `name:"headers" help:"Comma-separated allowedHeaders (default content-type)"`
}

// Run replaces the bucket CORS rule list so browsers can PUT/GET presigned URLs
// directly against the S3-compatible endpoint. B2 replaces the whole list on
// every update, so existing rules are overwritten — list every origin you need.
func (c *B2CorsCmd) Run() error {
	client, err := c.client()
	if err != nil {
		return err
	}
	bucketID, err := client.BucketID(c.Bucket)
	if err != nil {
		return err
	}

	ops := c.Ops
	if ops == "" {
		ops = "s3_put,s3_get,s3_head"
	}
	headers := c.Headers
	if headers == "" {
		headers = "content-type"
	}
	split := func(s string) []string {
		var out []string
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}

	rules := []b2.CORSRule{{
		Name:           "filebrowser",
		AllowedOrigins: c.Origins,
		AllowedOps:     split(ops),
		AllowedHeaders: split(headers),
		ExposeHeaders:  []string{"ETag"},
		MaxAgeSeconds:  3600,
	}}
	if err := client.UpdateBucketCORS(bucketID, rules); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "CORS rules on bucket %q replaced: origins=%v ops=%v\n", c.Bucket, c.Origins, rules[0].AllowedOps)
	fmt.Fprintln(os.Stderr, "note: b2_update_bucket replaces the entire rule list — re-add any other rules you need via --origin/--ops")
	return nil
}

type B2ProvisionCmd struct {
	b2Auth `embed:""`

	Client       string `arg:"" help:"Client identifier (used in prefix and key name)"`
	Bucket       string `name:"bucket" required:"" help:"Bucket that will hold all clients"`
	Prefix       string `name:"prefix" help:"Object prefix for this client (default clients/<client>/)"`
	KeyName      string `name:"key-name" help:"B2 key name (default fb-<client>)"`
	Capabilities string `name:"capabilities" help:"Comma-separated capabilities (default listBuckets,listFiles,readFiles,writeFiles,deleteFiles)"`
	SourceName   string `name:"source-name" help:"Display name for the source in config (default client id)"`
	NoSnippet    bool   `name:"no-snippet" help:"Do not print the config.yaml snippet"`

	User         string `name:"user" help:"FileBrowser username to grant a scope on the new source (requires config.yaml + database)"`
	Scope        string `name:"scope" help:"Scope path within the source for --user (default / = whole source)"`
	QuotaBytes   int64  `name:"quota-bytes" help:"Scope storage limit in bytes for --user (e.g. 53687091200 = 50 GiB)"`
	QuotaMeter   string `name:"quota-meter" help:"Quota meter for --user: index_size (default) or accounted"`
	QuotaPackage string `name:"quota-package" help:"Named plan from server.quotaPackages; used when --quota-bytes is not set"`
	QuotaProduct string `name:"quota-product" help:"FOSSBilling product id; resolves quota live from product config.storage"`
}

// defaultClientCapabilities are the minimum caps a per-client data key needs for
// the filebrowser S3 backend: list/read/write/delete objects inside its bucket
// and prefix. listAllBucketNames is deliberately excluded.
var defaultClientCapabilities = []string{
	"listBuckets", "listFiles", "readFiles", "writeFiles", "deleteFiles",
}

func (p *B2ProvisionCmd) Run() error {
	client, err := p.client()
	if err != nil {
		return err
	}

	prefix := p.Prefix
	if prefix == "" {
		prefix = "clients/" + p.Client + "/"
	}
	prefix = strings.Trim(prefix, "/") + "/"

	keyName := p.KeyName
	if keyName == "" {
		keyName = "fb-" + p.Client
	}

	caps := defaultClientCapabilities
	if p.Capabilities != "" {
		caps = strings.Split(p.Capabilities, ",")
		for i := range caps {
			caps[i] = strings.TrimSpace(caps[i])
		}
	}

	bucketID, err := client.BucketID(p.Bucket)
	if err != nil {
		return err
	}

	key, err := client.CreateKey(b2.CreateKeyOptions{
		KeyName:      keyName,
		Capabilities: caps,
		BucketID:     bucketID,
		NamePrefix:   prefix,
	})
	if err != nil {
		return err
	}

	sourceName := p.SourceName
	if sourceName == "" {
		sourceName = p.Client
	}
	s3Path := "s3://" + p.Bucket + "/" + strings.TrimSuffix(prefix, "/")
	envName := "B2_APP_KEY_" + strings.ToUpper(strings.NewReplacer("-", "_", ".", "_").Replace(p.Client))

	fmt.Fprintf(os.Stderr, "created key %q (keyID %s) scoped to bucket %s prefix %s\n",
		keyName, key.KeyID, p.Bucket, prefix)
	fmt.Fprintln(os.Stderr, "IMPORTANT: the application key is shown only once. Store it now, e.g.:")
	fmt.Fprintf(os.Stderr, "  export %s='%s'\n", envName, key.ApplicationKey)
	fmt.Fprintln(os.Stderr, "The key ID can be stored as a plain config value or alongside the secret.")

	if !p.NoSnippet {
		fmt.Println()
		fmt.Println("# Add to server.sources in config.yaml:")
		fmt.Println("- path: " + s3Path)
		fmt.Printf("  name: %s\n", sourceName)
		fmt.Println("  config:")
		fmt.Println("    s3:")
		if ep := client.S3Endpoint(); ep != "" {
			fmt.Printf("      endpoint: %s\n", ep)
		}
		if r := client.Region(); r != "" {
			fmt.Printf("      region: %s\n", r)
		}
		fmt.Printf("      accessKey: %s\n", key.KeyID)
		fmt.Printf("      secretKey: ${%s}\n", envName)
		fmt.Println("      # pathStyle: false   # B2 supports virtual-hosted style")
	}

	if p.User != "" {
		quotaBytes, quotaMeter, err := resolveScopeQuota(p.QuotaPackage, p.QuotaProduct, p.QuotaBytes, p.QuotaMeter)
		if err != nil {
			return err
		}
		if err := p.applyUserScope(sourceName, quotaBytes, quotaMeter); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not apply scope/quota for user %q: %v\n", p.User, err)
			fmt.Fprintf(os.Stderr, "after adding the source above and restarting, run:\n  filebrowser user scope-sync %s --source %s --scopes '%s'%s%s\n",
				p.User, sourceName, provisionScopeJSON(p.Scope, quotaBytes, quotaMeter), quotaPackageFlag(p.QuotaPackage), quotaProductFlag(p.QuotaProduct))
		}
	}
	return nil
}

// quotaPackageFlag renders the --quota-package suffix for printed commands.
func quotaPackageFlag(name string) string {
	if name == "" {
		return ""
	}
	return " --quota-package " + name
}

// quotaProductFlag renders the --quota-product suffix for printed commands.
func quotaProductFlag(id string) string {
	if id == "" {
		return ""
	}
	return " --quota-product " + id
}

// applyUserScope grants the filebrowser user a scope (and optional storage
// quota) on the newly provisioned source. Requires the database to be
// initialized — runCLI routes 'b2 provision --user ...' through init.
func (p *B2ProvisionCmd) applyUserScope(sourceName string, quotaBytes int64, quotaMeter string) error {
	scopesJSON := provisionScopeJSON(p.Scope, quotaBytes, quotaMeter)
	return syncUserScopes(p.User, sourceName, scopesJSON, p.QuotaPackage, p.QuotaProduct)
}

// provisionScopeJSON builds the --scopes payload for user scope-sync.
func provisionScopeJSON(scope string, quotaBytes int64, meter string) string {
	if scope == "" {
		scope = "/"
	}
	entry := scopeSyncEntry{Scope: scope}
	if quotaBytes > 0 {
		entry.QuotaBytes = quotaBytes
		entry.QuotaMeter = meter
		if entry.QuotaMeter == "" {
			entry.QuotaMeter = "index_size"
		}
	}
	out, _ := json.Marshal([]scopeSyncEntry{entry})
	return string(out)
}
