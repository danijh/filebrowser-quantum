package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/gtsteffaniak/filebrowser/backend/internal/adapters/fs/files"
	"github.com/gtsteffaniak/filebrowser/backend/internal/database/users"
	"github.com/gtsteffaniak/filebrowser/backend/internal/fossbilling"
	"github.com/gtsteffaniak/filebrowser/backend/internal/state"
	"github.com/gtsteffaniak/filebrowser/backend/internal/storage"
	"github.com/gtsteffaniak/filebrowser/backend/internal/storage/s3fs"
	"github.com/gtsteffaniak/filebrowser/backend/internal/utils"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/indexing/iteminfo"
	"github.com/gtsteffaniak/filebrowser/backend/pkg/settings"
	"github.com/gtsteffaniak/go-logger/logger"
)

var (
	configPath string
)

func setRule(backendSourcePath, indexPath, ruleCategory, value string, allow bool) error {
	if backendSourcePath == "" {
		return fmt.Errorf("backend source path is missing; check --source / -s")
	}
	if indexPath == "" {
		return fmt.Errorf("--path / -p is required (index path within the source, e.g. /)")
	}
	if ruleCategory == "" {
		return fmt.Errorf("role is required: use --role / -r <user|group|all>")
	}
	if ruleCategory != "all" && value == "" {
		return fmt.Errorf("value is required when role is 'user' or 'group': use --value / -v <username|groupname>")
	}

	parsedPath, err := utils.ParseSanitizedIndexPath(indexPath, true)
	if err != nil {
		return err
	}

	if allow {
		switch ruleCategory {
		case "user":
			err = state.AllowUser(backendSourcePath, parsedPath, value)
		case "group":
			err = state.AllowGroup(backendSourcePath, parsedPath, value)
		default:
			return fmt.Errorf("invalid role for allow: must be 'user' or 'group'")
		}
	} else {
		switch ruleCategory {
		case "user":
			err = state.DenyUser(backendSourcePath, parsedPath, value)
		case "group":
			err = state.DenyGroup(backendSourcePath, parsedPath, value)
		case "all":
			err = state.DenyAll(backendSourcePath, parsedPath)
		default:
			return fmt.Errorf("invalid role: must be 'user', 'group', or 'all'")
		}
	}

	if err != nil {
		return fmt.Errorf("failed to add or update rule: %w", err)
	}

	action := "deny"
	if allow {
		action = "allow"
	}
	if ruleCategory == "all" {
		fmt.Printf("successfully added %s rule for all users on index path '%s' in filesystem path '%s'\n", action, indexPath, backendSourcePath)
	} else {
		fmt.Printf("successfully added %s rule for %s '%s' on index path '%s' in filesystem path '%s'\n", action, ruleCategory, value, indexPath, backendSourcePath)
	}
	return nil
}

func setUser(username, password, passwordHash string, asAdmin bool) error {
	user, err := state.GetUserByUsername(username)
	if err != nil {
		newUser := users.User{
			FrontendUser: users.FrontendUser{
				Username:    username,
				LoginMethod: users.LoginMethodPassword,
			},
		}
		for _, source := range settings.Config.Server.SourceMap {
			if source.Config.DefaultEnabled {
				newUser.BackendScopes = append(newUser.BackendScopes, users.BackendScope{
					Path:  source.Path,
					Scope: source.Config.DefaultUserScope,
				})
			}
		}

		if asAdmin {
			logger.Infof("Creating user as admin: %s\n", username)
		} else {
			logger.Infof("Creating non-admin user: %s\n", username)
		}
		newUser.Permissions = settings.ConvertPermissionsToUsers(settings.Config.UserDefaults.Account.Permissions)
		newUser.Permissions.Admin = asAdmin
		if passwordHash != "" {
			err = state.CreateUserWithPasswordHash(&newUser, passwordHash)
		} else {
			err = state.CreateUser(&newUser, password)
		}
		if err != nil {
			return fmt.Errorf("could not create user: %v", err)
		}
		if dirErr := files.MakeUserDirs(&newUser, true); dirErr != nil {
			logger.Error(dirErr.Error())
		}
		fmt.Printf("successfully created user")
		state.NotifyExternalChange()
		return nil
	}
	if user.LoginMethod != users.LoginMethodPassword {
		logger.Infof("Converting user %s from %s to password login method", username, user.LoginMethod)
	}
	user.TOTPSecret = ""
	user.TOTPNonce = ""
	user.LoginMethod = users.LoginMethodPassword
	if asAdmin {
		user.Permissions.Admin = true
	}
	if user.Version == 0 {
		user.Version = users.CurrentUserMigrationVersion
	}
	if passwordHash != "" {
		err = state.UpdateUserWithPasswordHash(&user, passwordHash, "password", "totpSecret", "totpNonce", "loginMethod", "permissions", "version")
	} else {
		err = state.UpdateUser(&user, password, "password", "totpSecret", "totpNonce", "loginMethod", "permissions", "version")
	}
	if err != nil {
		return fmt.Errorf("could not update user: %v", err)
	}
	fmt.Printf("successfully updated user: %s\n", username)
	state.NotifyExternalChange()
	return nil
}

// scopeSyncEntry is one element of the --scopes JSON accepted by scope-sync.
type scopeSyncEntry struct {
	Scope       string                       `json:"scope"`
	Permissions *users.SourceFilePermissions `json:"permissions,omitempty"`
	QuotaBytes  int64                        `json:"quotaBytes,omitempty"`
	QuotaMeter  string                       `json:"quotaMeter,omitempty"`
}

// resolveScopeQuota returns the effective quota limit/meter for a scope entry:
// explicit --quota-bytes/--quota-meter win; then --quota-product resolves the
// limit live from the FOSSBilling product's config.storage; finally the named
// quota package (server.quotaPackages in config.yaml) supplies static values.
// Returns (0, "", nil) when none is set.
func resolveScopeQuota(quotaPackage, quotaProduct string, quotaBytes int64, quotaMeter string) (int64, string, error) {
	if quotaBytes > 0 {
		return quotaBytes, quotaMeter, nil
	}
	if quotaProduct != "" {
		if quotaPackage != "" {
			return 0, "", fmt.Errorf("--quota-product and --quota-package are mutually exclusive")
		}
		client, err := fossbilling.FromEnv()
		if err != nil {
			return 0, "", err
		}
		bytes, err := client.ProductQuota(context.Background(), quotaProduct)
		if err != nil {
			return 0, "", err
		}
		return bytes, quotaMeter, nil
	}
	if quotaPackage == "" {
		return 0, "", nil
	}
	pkg, ok := settings.FindQuotaPackage(quotaPackage)
	if !ok {
		return 0, "", fmt.Errorf("quota package %q not found in server.quotaPackages", quotaPackage)
	}
	return pkg.LimitBytes, pkg.Meter, nil
}

// syncUserScopes replaces all BackendScopes of a user that belong to one
// source (matched by backend path) with the scopes given as JSON. Scopes for
// other sources are preserved. Used by external provisioning (e.g. billing
// sync) to grant per-product folders without going through the web API.
// Entries without quotaBytes inherit the quota package/product named by
// quotaPackage/quotaProduct.
func syncUserScopes(username, sourceKey, scopesJSON, quotaPackage, quotaProduct string) error {
	user, err := state.GetUserByUsername(username)
	if err != nil {
		return fmt.Errorf("user %s not found", username)
	}

	sourcePath, err := resolveSourcePath(sourceKey)
	if err != nil {
		return err
	}

	var entries []scopeSyncEntry
	if err := json.Unmarshal([]byte(scopesJSON), &entries); err != nil {
		return fmt.Errorf("invalid --scopes JSON: %w", err)
	}
	pkgBytes, pkgMeter, err := resolveScopeQuota(quotaPackage, quotaProduct, 0, "")
	if err != nil {
		return err
	}

	fullAccess := users.SourceFilePermissions{View: true, Download: true, Modify: true, Delete: true, Create: true, Configured: true}
	newScopes := make([]users.BackendScope, 0, len(entries))
	seen := map[string]bool{}
	for _, e := range entries {
		rawScope := strings.TrimSpace(e.Scope)
		if rawScope == "" {
			continue
		}
		scopePath := path.Clean("/" + strings.TrimPrefix(rawScope, "/"))
		if strings.Contains(scopePath, "..") || seen[scopePath] {
			continue
		}
		seen[scopePath] = true
		perms := fullAccess
		if e.Permissions != nil {
			perms = users.MarkSourceFilePermissionsConfigured(*e.Permissions)
		}
		bs := users.BackendScope{Path: sourcePath, Scope: scopePath, Permissions: perms}
		quotaBytes, quotaMeter := e.QuotaBytes, e.QuotaMeter
		if quotaBytes <= 0 {
			quotaBytes, quotaMeter = pkgBytes, pkgMeter
		}
		if quotaBytes > 0 {
			meter := quotaMeter
			if meter == "" {
				meter = "index_size"
			}
			bs.Quota = &users.ScopeQuota{ID: uuid.New().String(), LimitBytes: quotaBytes, Meter: meter}
		}
		newScopes = append(newScopes, bs)
	}

	kept := user.BackendScopes[:0]
	for _, bs := range user.BackendScopes {
		if bs.Path != sourcePath {
			kept = append(kept, bs)
		}
	}
	user.BackendScopes = append(kept, newScopes...)
	users.SyncBackendSourcePermissionsMap(&user)

	if err := state.UpdateUser(&user, "", "backendScopes", "backendSourcePermissions", "version"); err != nil {
		return fmt.Errorf("could not update user scopes: %v", err)
	}
	fmt.Printf("successfully synced %d scope(s) for %s on %s\n", len(newScopes), username, sourcePath)
	state.NotifyExternalChange()
	return nil
}

// quotaSyncEntry is one element of the --quotas JSON accepted by quota-sync.
type quotaSyncEntry struct {
	Path       string `json:"path"`
	LimitBytes int64  `json:"limitBytes"`
	Meter      string `json:"meter,omitempty"`
}

// resolveSourcePath maps a source name (e.g. "juicefs") or an already-absolute
// backend path to the configured backend path.
func resolveSourcePath(sourceKey string) (string, error) {
	sourcePath := sourceKey
	if info, ok := settings.Config.Server.NameToSource[sourceKey]; ok && info != nil {
		sourcePath = info.Path
	}
	if !strings.HasPrefix(sourcePath, "/") {
		return "", fmt.Errorf("invalid source: %s (expected a configured source name or absolute backend path)", sourceKey)
	}
	return sourcePath, nil
}

// syncUserQuotas replaces all folder quotas bound to a user on one source
// with the quotas given as JSON. Used by external provisioning to enforce
// per-product storage caps without going through the admin HTTP API.
func syncUserQuotas(username, sourceKey, quotasJSON string) error {
	user, err := state.GetUserByUsername(username)
	if err != nil {
		return fmt.Errorf("user %s not found", username)
	}
	sourcePath, err := resolveSourcePath(sourceKey)
	if err != nil {
		return err
	}

	var entries []quotaSyncEntry
	if err := json.Unmarshal([]byte(quotasJSON), &entries); err != nil {
		return fmt.Errorf("invalid --quotas JSON: %w", err)
	}

	type desired struct {
		limitBytes int64
		meter      string
	}
	desiredByPath := make(map[string]desired, len(entries))
	for _, e := range entries {
		quotaPath := path.Clean("/" + strings.TrimPrefix(strings.TrimSpace(e.Path), "/"))
		// "/" is allowed: dedicated per-client sources mount at the user's
		// root scope, so the package quota applies to the whole source.
		if strings.Contains(quotaPath, "..") || e.LimitBytes <= 0 {
			continue
		}
		desiredByPath[quotaPath] = desired{limitBytes: e.LimitBytes, meter: e.Meter}
	}

	existing := state.ListFolderQuotasForSource(sourcePath)
	for _, q := range existing {
		if q.UserID != user.ID {
			continue
		}
		if _, keep := desiredByPath[q.Path]; !keep {
			if err := state.DeleteFolderQuota(q.ID); err != nil {
				return fmt.Errorf("could not delete quota %s: %w", q.ID, err)
			}
		}
	}

	applied := 0
	for quotaPath, d := range desiredByPath {
		var existingID string
		for _, q := range existing {
			if q.UserID == user.ID && q.Path == quotaPath {
				existingID = q.ID
				break
			}
		}
		// Empty meter means "not specified": UpdateFolderQuota preserves the
		// stored meter and CreateFolderQuota defaults to index_size. Index
		// meters are allowed from CLI (ValidateConfiguredMeter exempts CLI
		// mode); the server resolves the effective meter at runtime.
		if existingID != "" {
			if _, err := state.UpdateFolderQuota(existingID, d.limitBytes, d.meter, nil); err != nil {
				return fmt.Errorf("could not update quota %s: %w", existingID, err)
			}
		} else {
			if _, err := state.CreateFolderQuota(sourcePath, quotaPath, user.ID, d.limitBytes, d.meter); err != nil {
				return fmt.Errorf("could not create quota for %s: %w", quotaPath, err)
			}
		}
		applied++
	}
	fmt.Printf("successfully synced %d folder quota(s) for %s on %s\n", applied, username, sourcePath)
	quotaPaths := make([]string, 0, len(desiredByPath))
	for quotaPath := range desiredByPath {
		quotaPaths = append(quotaPaths, quotaPath)
	}
	ensureRemoteQuotaDirs(sourcePath, quotaPaths)
	state.NotifyExternalChange()
	return nil
}

// ensureRemoteQuotaDirs materializes remote (S3) quota roots with a zero-byte
// .keep object so the index reports folder sizes and index meters stay
// effective. Local backends already have real directories and are skipped.
// S3 sources are not registered in CLI mode, so RegisterSources runs first;
// failures only skip remote writes, never fail the sync.
func ensureRemoteQuotaDirs(sourcePath string, quotaPaths []string) {
	if err := s3fs.RegisterSources(settings.Config.Server.SourceMap); err != nil {
		logger.Warningf("quota-sync: could not register s3 sources: %v", err)
	}
	for _, quotaPath := range quotaPaths {
		full := path.Join(sourcePath, quotaPath, ".keep")
		if !storage.IsRemote(full) {
			continue
		}
		if err := storage.WriteFile(full, nil, 0o644); err != nil {
			logger.Warningf("quota-sync: could not create %s: %v", full, err)
		}
	}
}

func promoteUser(username string) error {
	user, err := state.GetUserByUsername(username)
	if err != nil {
		return fmt.Errorf("user %s not found", username)
	}
	if user.LoginMethod != users.LoginMethodPassword {
		return fmt.Errorf("user %s cannot be promoted: only password-login users can be granted admin via CLI", username)
	}
	if user.Permissions.Admin {
		fmt.Printf("user %s is already an admin\n", username)
		return nil
	}
	user.Permissions.Admin = true
	if user.Version == 0 {
		user.Version = users.CurrentUserMigrationVersion
	}
	err = state.UpdateUser(&user, "", "permissions")
	if err != nil {
		return fmt.Errorf("could not promote user: %v", err)
	}
	fmt.Printf("successfully promoted user to admin: %s\n", username)
	state.NotifyExternalChange()
	return nil
}

func askQuestion(reader *bufio.Reader, prompt string, defaultValue string) string {
	fmt.Printf("%s (default: %s): ", prompt, defaultValue)
	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)
	if input == "" {
		return defaultValue
	}
	return input
}

func askYesNoQuestion(reader *bufio.Reader, prompt string, defaultValue string) bool {
	for {
		answer := askQuestion(reader, prompt, defaultValue)
		answer = strings.ToLower(answer)
		if answer == "yes" || answer == "y" {
			return true
		}
		if answer == "no" || answer == "n" {
			return false
		}
		fmt.Println("Error: Invalid input. Please enter 'yes' or 'no'.")
	}
}

func createConfig(configpath string, noInput bool) error {
	if noInput {
		return fmt.Errorf("'setup' requires interactive input; rerun without --no-input")
	}

	reader := bufio.NewReader(os.Stdin)
	config := settings.SetDefaults(false)
	config.Server.Sources = []*settings.Source{{Path: "./"}}

	if configpath == "" {
		configpath = "config.yaml"
	}

	fmt.Println("--- Starting Configuration Setup ---")
	realPath := ""
	for {
		config.Server.Sources[0].Path = askQuestion(reader, "What is the source filesystem path?", "./")
		absolutePath, err := filepath.Abs(config.Server.Sources[0].Path)
		if err == nil {
			var isDir bool
			realPath, isDir, _ = iteminfo.ResolveSymlinks(absolutePath)
			if realPath != "" && isDir {
				break
			}
		}
		fmt.Printf("Error: The path '%s' does not exist or isn't valid. Please try again.\n", config.Server.Sources[0].Path)
	}
	defaultSourceName := filepath.Base(realPath)
	sourceName := askQuestion(reader, "What should the first source name be?", defaultSourceName)
	if sourceName != defaultSourceName {
		config.Server.Sources[0].Name = sourceName
	}

	for {
		portStr := askQuestion(reader, "What port should the server listen on?", "80")
		port, err := strconv.Atoi(portStr)
		if err == nil && (port >= 1 && port <= 65535) {
			config.Http.Port = port
			break
		}
		fmt.Printf("Error: '%s' is not a valid port. Please enter a number between 1 and 65535.\n", portStr)
	}

	config.Server.Logging = []settings.LogConfig{
		{
			Output: "stdout",
			Levels: "info|warning|error",
		},
	}

	for {
		// "database.db" is the reserved legacy-bolt filename and is rejected
		// at startup (see backend/cmd/migrate.go), so the wizard must not
		// suggest it as the default.
		config.Server.DatabaseV2.Path = askQuestion(reader, "What should the file name and path be for the database?", "./filebrowser.sqlite")
		if strings.HasSuffix(config.Server.DatabaseV2.Path, ".sqlite") {
			break
		}
		fmt.Printf("Error: '%s' is not a valid path. Please enter a path to a file ending in .sqlite", config.Server.DatabaseV2.Path)
	}
	const defaultFrontendName = "FileBrowser Quantum"
	brandName := askQuestion(reader, "What should the application brand name be?", defaultFrontendName)
	if brandName != defaultFrontendName {
		config.Frontend.Name = brandName
	}
	adminUsername := askQuestion(reader, "What should the default admin username be?", "admin")
	if adminUsername != "admin" {
		config.Auth.Methods.PasswordAuth.AdminUsername = adminUsername
	}
	const adminPasswordGenerateDefault = "generate on startup"
	adminPassword := askQuestion(reader, "What should the default admin password be?", adminPasswordGenerateDefault)
	if adminPassword != "" && !strings.EqualFold(adminPassword, adminPasswordGenerateDefault) {
		config.Auth.Methods.PasswordAuth.AdminPassword = adminPassword
	}

	modifyDefault := askYesNoQuestion(reader, "Should a new user be able to modify content by default?", "no")
	config.Server.Sources[0].Config.DefaultPermissions = settings.NormalizeSourceFilePermissions(users.SourceFilePermissions{
		View:     true,
		Download: true,
		Modify:   modifyDefault,
		Create:   modifyDefault,
		Delete:   modifyDefault,
	})
	config.UserDefaults.Account.Permissions.Share = askYesNoQuestion(reader, "Should a new user be able to create shares by default?", "no")

	fmt.Println("--- 	Configuration Complete 	---")

	yamlData, err := generateSetupConfigYAML(&config)
	if err != nil {
		return fmt.Errorf("generating config YAML: %w", err)
	}

	err = os.WriteFile(configpath, []byte(yamlData), 0600)
	if err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}
	if _, err := os.Stat(config.Server.DatabaseV2.Path); err == nil {
		response := askYesNoQuestion(reader, "Database specified already exists. Move database file to backup to start fresh?", "no")
		if !response {
			return nil
		}
		backupPath := config.Server.DatabaseV2.Path + ".bak"
		err = os.Rename(config.Server.DatabaseV2.Path, backupPath)
		if err != nil {
			fmt.Printf("Error moving database file to backup: %v\n", err)
		} else {
			fmt.Printf("Database file moved to backup: %s\n", backupPath)
		}
	}
	return nil
}

func generateSetupConfigYAML(config *settings.Settings) (string, error) {
	embeddedPaths := []string{
		"frontend/public/config.generated.yaml",
		"../frontend/public/config.generated.yaml",
		"internal/web/dist/config.generated.yaml",
		"../internal/web/dist/config.generated.yaml",
	}
	for _, path := range embeddedPaths {
		embeddedYaml, err := os.ReadFile(path)
		if err == nil && len(embeddedYaml) > 0 {
			return settings.GenerateConfigYamlWithEmbedded(config, true, false, false, string(embeddedYaml))
		}
	}
	return settings.GenerateConfigYaml(config, true, false, false)
}

func generateYaml() {
	generateConfig := os.Getenv("FILEBROWSER_GENERATE_CONFIG") == "true"
	if generateConfig || settings.Env.IsDevMode {
		logger.Info("Generating config.yaml")
		settings.GenerateYaml()
	}

	if generateConfig {
		os.Exit(0)
	}
}

func SplitByMultiple(str string) []string {
	delimiters := []rune{'|', ',', ' '}
	return strings.FieldsFunc(str, func(r rune) bool {
		for _, d := range delimiters {
			if r == d {
				return true
			}
		}
		return false
	})
}
