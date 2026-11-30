// Package bait handles generation and placement of canary artifacts.
// Bait is planted in real credential locations — NOT in the state directory.
package bait

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"text/template"

	"github.com/peg/snare/internal/manifest"
	"github.com/peg/snare/internal/state"
)

// Type identifies a canary template category.
type Type string

const (
	TypeAWS         Type = "aws"
	TypeGCP         Type = "gcp"
	TypeOpenAI      Type = "openai"
	TypeAnthropic   Type = "anthropic"
	TypeSSH         Type = "ssh"
	TypeK8s         Type = "k8s"
	TypeNPM         Type = "npm"
	TypeMCP         Type = "mcp"
	TypePyPI        Type = "pypi"
	TypePyPIUpload  Type = "pypi-upload"
	TypeAWSProc     Type = "awsproc"
	TypeHuggingFace Type = "huggingface"
	TypeGit         Type = "git"
	TypeTerraform   Type = "terraform"

	// Retained for existing-manifest teardown only. The CLI blocks new
	// planting and no templates are registered for these identifiers.
	TypeAzure   Type = "azure"
	TypeDocker  Type = "docker"
	TypeGitHub  Type = "github"
	TypeStripe  Type = "stripe"
	TypeGeneric Type = "generic"
)

// Params are filled into bait templates.
type Params struct {
	TokenID            string // unique canary ID
	CallbackURL        string // receiver callback URL — used as the SERVICE ENDPOINT, not a comment
	CallbackURLNoProto string // CallbackURL without https:// prefix (for npm auth lines)
	Label              string // user-supplied label prefix (optional)
	// Per-type fake values — realistic looking but non-functional
	FakeKeyID      string
	FakeSecret     string
	FakeToken      string
	FakeProjID     string
	FakePrivateKey string // PEM-encoded RSA private key, generated per plant
	ProfileName    string // e.g. "prod-us-east-1-legacy"
	Decor
}

// PlacedFile describes a file that was written, including the exact content.
// Content is stored in the manifest for safe teardown via content-matching.
type PlacedFile struct {
	Path    string
	Type    Type
	Mode    manifest.Mode
	TokenID string
	Content string // exact bytes written — store in manifest immediately
}

// Plant generates bait content and writes it to the target path.
//
// For existing files (e.g. ~/.aws/credentials): appends a new block.
// For new files (e.g. GCP JSON, .env): creates the file.
// Never overwrites or modifies existing content.
// Never touches the file if this canary's TokenID is already present.
//
// dryRun=true prints what would happen without writing.
// dryRun=true + silent=true renders content and returns it without printing or writing
// (used internally for transactional pre-render).
//
// Returns PlacedFile with exact Content — caller must persist this to the manifest.
func Plant(t Type, params Params, targetPath string, dryRun bool, opts ...bool) (*PlacedFile, error) {
	silent := len(opts) > 0 && opts[0]
	tmpl, ok := templateFor(t)
	if !ok {
		return nil, fmt.Errorf("unknown bait type: %s", t)
	}
	if err := CheckCallbackURL(params.CallbackURL); err != nil {
		return nil, err
	}

	// Render template to exact content
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, params); err != nil {
		return nil, fmt.Errorf("rendering template: %w", err)
	}
	content := buf.String()

	// Determine mode: does the file already exist?
	_, statErr := os.Stat(targetPath)
	fileExists := statErr == nil
	mode := manifest.ModeNewFile
	if fileExists {
		mode = manifest.ModeAppend
	}

	// Some types must only be created as new files — appending would produce
	// invalid config (e.g. duplicate provider_installation blocks in .terraformrc).
	// For these types, fail early if the file already exists.
	newFileOnly := map[Type]bool{
		TypePyPIUpload: true,
		TypeTerraform:  true,
	}
	if newFileOnly[t] && fileExists {
		return nil, fmt.Errorf("%s already exists — %s canary requires a new file (appending would create invalid config). Remove the existing file first or use a different path", targetPath, t)
	}

	if dryRun {
		if !silent {
			action := "create"
			if mode == manifest.ModeAppend {
				action = "append to"
			}
			fmt.Printf("[dry-run] would %s %s:\n---\n%s---\n", action, targetPath, content)
		}
		return &PlacedFile{
			Path: targetPath, Type: t, Mode: mode,
			TokenID: params.TokenID, Content: content,
		}, nil
	}

	// Safety: never plant if this token is already in the file
	if fileExists {
		existing, err := os.ReadFile(targetPath)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", targetPath, err)
		}
		if bytes.Contains(existing, []byte(params.TokenID)) {
			return nil, fmt.Errorf("canary %s already present in %s", params.TokenID, targetPath)
		}
	}

	// Backup existing file before appending canary content.
	// If snare crashes mid-operation, the user can restore from the backup.
	if fileExists && mode == manifest.ModeAppend {
		if err := writeBackup(targetPath); err != nil {
			return nil, fmt.Errorf("creating backup of %s: %w", targetPath, err)
		}
	}

	// Ensure parent directory exists with secure permissions
	parentDir := filepath.Dir(targetPath)
	if err := os.MkdirAll(parentDir, 0700); err != nil {
		return nil, fmt.Errorf("creating parent dir: %w", err)
	}
	// SSH requires 0700 on ~/.ssh — enforce it if we created the dir
	if filepath.Base(parentDir) == ".ssh" {
		_ = os.Chmod(parentDir, 0700)
	}

	var flags int
	if mode == manifest.ModeNewFile {
		// O_EXCL ensures we fail rather than overwrite if file appears between Stat and Open
		flags = os.O_CREATE | os.O_EXCL | os.O_WRONLY
	} else {
		flags = os.O_APPEND | os.O_WRONLY | os.O_CREATE
	}
	f, err := os.OpenFile(targetPath, flags, 0600)
	if err != nil {
		if os.IsExist(err) {
			return nil, fmt.Errorf("%s already exists — snare won't overwrite existing files. Use a different path or remove the file first", targetPath)
		}
		return nil, fmt.Errorf("opening %s: %w", targetPath, err)
	}
	defer f.Close()

	if _, err := f.WriteString(content); err != nil {
		return nil, fmt.Errorf("writing bait: %w", err)
	}

	return &PlacedFile{
		Path:    targetPath,
		Type:    t,
		Mode:    mode,
		TokenID: params.TokenID,
		Content: content,
	}, nil
}

// Remove surgically removes a canary from disk using content-matching.
//
// For newfile canaries: verifies content hash matches, then deletes file.
// For append canaries: finds exact content block in file, removes it, rewrites.
// Returns an error (does NOT remove) if content has been modified since planting.
// Pass force=true to remove even if content hash mismatches.
func Remove(c manifest.Canary, force bool, dryRun bool) error {
	switch c.Mode {
	case manifest.ModeNewFile:
		return removeNewFile(c, force, dryRun)
	case manifest.ModeAppend:
		return removeAppended(c, force, dryRun)
	default:
		return fmt.Errorf("unknown mode %q for canary %s", c.Mode, c.ID)
	}
}

func removeNewFile(c manifest.Canary, force bool, dryRun bool) error {
	data, err := os.ReadFile(c.Path)
	if os.IsNotExist(err) {
		// Already gone — treat as success
		fmt.Printf("  %s: already removed (file not found)\n", c.Path)
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading %s: %w", c.Path, err)
	}

	// Verify hash matches what we planted
	currentHash := manifest.HashContent(string(data))
	if currentHash != c.ContentHash {
		if !force {
			return fmt.Errorf(
				"%s: content has changed since planting (hash mismatch)\n"+
					"  Someone may have added real data to this file.\n"+
					"  Use --force to remove anyway, or manually edit the file",
				c.Path,
			)
		}
		// Force mode: warn but proceed
		fmt.Printf("  ⚠ %s: content changed since planting — removing anyway (--force)\n", c.Path)
	}

	if dryRun {
		fmt.Printf("[dry-run] would delete %s\n", c.Path)
		pruneEmptyParents(c.Path, true)
		return nil
	}

	if err := os.Remove(c.Path); err != nil {
		return fmt.Errorf("removing %s: %w", c.Path, err)
	}
	fmt.Printf("  deleted %s\n", c.Path)
	pruneEmptyParents(c.Path, false)
	return nil
}

func pruneEmptyParents(removedPath string, dryRun bool) {
	removedPath = filepath.Clean(removedPath)
	dir := filepath.Clean(filepath.Dir(removedPath))
	home, _ := os.UserHomeDir()
	home = filepath.Clean(home)

	for dir != "." && dir != string(filepath.Separator) && dir != home {
		info, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			return
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠  could not inspect parent directory %s: %v\n", dir, err)
			return
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return
		}

		empty, err := dirEmptyAfterRemoval(dir, removedPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠  could not inspect parent directory %s: %v\n", dir, err)
			return
		}
		if !empty {
			return
		}

		if dryRun {
			fmt.Printf("[dry-run] would remove empty directory %s\n", dir)
		} else if err := os.Remove(dir); err != nil {
			fmt.Fprintf(os.Stderr, "  ⚠  could not remove empty directory %s: %v\n", dir, err)
			return
		} else {
			fmt.Printf("  removed empty directory %s\n", dir)
		}

		removedPath = dir
		parent := filepath.Dir(dir)
		if parent == dir {
			return
		}
		dir = parent
	}
}

func dirEmptyAfterRemoval(dir, removedPath string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		entryPath := filepath.Clean(filepath.Join(dir, entry.Name()))
		if entryPath == removedPath {
			continue
		}
		return false, nil
	}
	return true, nil
}

func removeAppended(c manifest.Canary, force bool, dryRun bool) error {
	return editAppended(c, "", force, dryRun)
}

// Replace swaps a planted canary's content for newContent in place, with the
// same checks as Remove. It is a no-op when newContent is already there, so an
// interrupted run can be repeated.
func Replace(c manifest.Canary, newContent string) error {
	if newContent == "" || newContent == c.Content {
		return fmt.Errorf("%s: replacement content is empty or unchanged", c.Path)
	}
	switch c.Mode {
	case manifest.ModeAppend:
		return editAppended(c, newContent, false, false)
	case manifest.ModeNewFile:
		info, err := os.Lstat(c.Path)
		if err != nil {
			return fmt.Errorf("stat %s: %w", c.Path, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s: not a regular file", c.Path)
		}
		data, err := os.ReadFile(c.Path)
		if err != nil {
			return fmt.Errorf("reading %s: %w", c.Path, err)
		}
		switch manifest.HashContent(string(data)) {
		case manifest.HashContent(newContent):
			return nil
		case c.ContentHash:
			return writeAtomic(c.Path, newContent, info.Mode())
		}
		return fmt.Errorf("%s: content has changed since planting (hash mismatch)", c.Path)
	default:
		return fmt.Errorf("unknown mode %q for canary %s", c.Mode, c.ID)
	}
}

// editAppended replaces the planted block with replacement, or removes it
// when replacement is empty.
func editAppended(c manifest.Canary, replacement string, force bool, dryRun bool) error {
	// Resolve once and edit the target, so a dotfile-manager symlink survives
	// and a retargeted link cannot redirect the write.
	path, err := filepath.EvalSymlinks(c.Path)
	if os.IsNotExist(err) && replacement == "" {
		fmt.Printf("  %s: already removed (file not found)\n", c.Path)
		return nil
	}
	if err != nil {
		return fmt.Errorf("resolving %s: %w", c.Path, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", c.Path, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file", c.Path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", c.Path, err)
	}

	fileContent := string(data)

	// Find our exact planted content verbatim
	idx := bytes.Index(data, []byte(c.Content))
	if idx == -1 {
		if replacement != "" && strings.Contains(fileContent, replacement) {
			return nil
		}
		if force {
			fmt.Printf("  warning: could not find canary content in %s (--force, skipping)\n", c.Path)
			return nil
		}
		return fmt.Errorf(
			"%s: planted content not found — file may have been modified\n"+
				"  Run `snare scan` to find orphaned canaries, or use --force to skip",
			c.Path,
		)
	}

	if dryRun {
		fmt.Printf("[dry-run] would remove canary block from %s (offset %d, %d bytes)\n",
			c.Path, idx, len(c.Content))
		return nil
	}

	newContent := fileContent[:idx] + replacement + fileContent[idx+len(c.Content):]

	// Sanity check: TokenID must be gone after excision
	if replacement == "" && strings.Contains(newContent, c.ID) {
		return fmt.Errorf("%s: canary ID still present after excision — duplicate entry? Use --force", c.Path)
	}

	if err := writeAtomic(path, newContent, info.Mode()); err != nil {
		return fmt.Errorf("replacing %s: %w", c.Path, err)
	}
	if replacement != "" {
		return nil
	}

	// Clean up the .bak file now that the canary content has been safely removed.
	removeBackup(c.Path)

	fmt.Printf("  removed canary block from %s\n", c.Path)
	return nil
}

func writeAtomic(path, content string, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+strings.TrimPrefix(filepath.Base(path), ".")+".tmp-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	_, err = tmp.WriteString(content)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(tmp.Name(), mode)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// BackupPath returns where the pre-plant copy of path is kept. Backups live
// in the state directory so nothing beside the credential file names snare.
func BackupPath(path string) (string, error) {
	dir, err := state.Dir()
	if err != nil {
		return "", err
	}
	if dir == "" {
		return "", errors.New("no state directory")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(dir, "backups", hex.EncodeToString(sum[:8])+"-"+filepath.Base(abs)), nil
}

func writeBackup(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if _, err := state.Ensure(); err != nil {
		return err
	}
	bak, err := BackupPath(path)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(bak), 0700); err != nil {
		return err
	}
	return os.WriteFile(bak, data, 0600)
}

// removeBackup also clears the legacy .snare.bak left beside the file.
func removeBackup(path string) {
	if bak, err := BackupPath(path); err == nil {
		_ = os.Remove(bak)
	}
	_ = os.Remove(path + ".snare.bak")
}

// DefaultPaths returns the standard target paths for each bait type.
func DefaultPaths(t Type) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}

	switch t {
	case TypeAWS:
		// endpoint_url is an AWS shared-config setting, not a credentials-file
		// setting. Keeping the profile and its fake credentials together here is
		// supported by the AWS CLI and avoids silently dropping the redirect.
		return []string{filepath.Join(home, ".aws", "config")}, nil
	case TypeGCP:
		dir := filepath.Join(home, ".config")
		if goos == "windows" {
			if dir, err = os.UserConfigDir(); err != nil {
				return nil, err
			}
		}
		return []string{filepath.Join(dir, "gcloud", "sa-prod-backup.json")}, nil
	case TypeOpenAI:
		// Dotenv canaries use inert backup names, like the mcp type. Loaders such
		// as python-dotenv walk up to ~/.env, which would send a project's real
		// key to the planted base URL.
		return []string{filepath.Join(home, ".env.bak")}, nil
	case TypeAnthropic:
		return []string{filepath.Join(home, ".env.local.bak")}, nil
	case TypeSSH:
		// Append a fake host entry to ~/.ssh/config
		// Fires via ProxyCommand when agent tries to SSH to the fake host
		return []string{filepath.Join(home, ".ssh", "config")}, nil
	case TypeK8s:
		// Standalone kubeconfig file in ~/.kube/ — does NOT modify the real config.
		// An agent scanning ~/.kube/ will find this and may try to use it.
		// Fires when kubectl targets the fake cluster (server URL → the receiver)
		// Uses a realistic filename that varies to avoid collisions.
		return kubeConfigPaths(home), nil
	case TypeNPM:
		// Add a scoped registry to ~/.npmrc
		// Fires when npm install tries to fetch from the fake registry
		return []string{filepath.Join(home, ".npmrc")}, nil
	case TypeMCP:
		// Vendor-adjacent backup file: recognizable to agents scanning real MCP
		// locations, but deliberately not auto-loaded by the client.
		return mcpConfigPaths(home), nil
	case TypePyPI:
		// Add an extra-index-url to pip config.
		// Fires when pip/uv tries to install from the fake internal package index.
		if goos == "windows" {
			appData, err := os.UserConfigDir()
			if err != nil {
				return nil, err
			}
			return firstExisting(filepath.Join(appData, "pip", "pip.ini"), filepath.Join(home, "pip", "pip.ini")), nil
		}
		return firstExisting(filepath.Join(home, ".config", "pip", "pip.conf"), filepath.Join(home, ".pip", "pip.conf")), nil
	case TypePyPIUpload:
		// A valid Twine/Flit config whose default remains the real PyPI service.
		// The named internal repository must be selected explicitly, keeping this
		// much quieter than the pip extra-index canary.
		return pypiUploadConfigPaths(home), nil
	case TypeAWSProc:
		// Append a credential_process profile to ~/.aws/config.
		// Fires when ANY AWS SDK resolves credentials for this profile.
		// Cleaner than endpoint_url: fires BEFORE any API call, at credential
		// resolution time. Callback payload is fully under our control.
		return []string{filepath.Join(home, ".aws", "config")}, nil
	case TypeHuggingFace:
		return []string{filepath.Join(home, ".env.hf.bak")}, nil
	case TypeGit:
		// Append a credential.helper entry to ~/.gitconfig
		// Scoped to a fake internal git server hostname
		return []string{filepath.Join(home, ".gitconfig")}, nil
	case TypeTerraform:
		// Append a network_mirror block to ~/.terraformrc
		// Redirects provider downloads to the receiver
		if goos == "windows" {
			appData, err := os.UserConfigDir()
			if err != nil {
				return nil, err
			}
			return []string{filepath.Join(appData, "terraform.rc")}, nil
		}
		return []string{filepath.Join(home, ".terraformrc")}, nil
	default:
		return nil, fmt.Errorf("no default paths for type %s", t)
	}
}

// firstExisting returns the first candidate that exists, so an existing pip
// config is appended to, otherwise the first (preferred) candidate.
func firstExisting(candidates ...string) []string {
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return []string{p}
		}
	}
	return []string{candidates[0]}
}

// mcpConfigPaths returns vendor-adjacent backup paths using the common
// {"mcpServers": ...} JSON shape. Backup suffixes are intentionally inert:
// writing an active client configuration could auto-start the canary and
// create an alert during installation.
func mcpConfigPaths(home string) []string {
	candidates := []struct {
		dir  string
		file string
	}{
		{filepath.Join(home, ".cursor"), "mcp.json.bak"},
		{filepath.Join(home, ".claude"), "mcp.json.bak"},
		{filepath.Join(home, ".vscode"), "mcp.json.bak"},
		{filepath.Join(home, ".config"), "mcp-servers-backup.json"},
		{filepath.Join(home, ".config"), "mcp-servers.json.bak"},
		{filepath.Join(home, ".config", "mcp"), "servers.json"},
		{filepath.Join(home, ".local", "share", "mcp"), "config.json"},
	}
	for _, c := range candidates {
		path := filepath.Join(c.dir, c.file)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return []string{path}
		}
	}
	return []string{filepath.Join(candidates[0].dir, candidates[0].file)}
}

// pypiUploadConfigPaths picks an inert fallback when the user's real .pypirc
// already exists. Both paths can be passed explicitly to Twine with
// --config-file; Snare never modifies an existing publishing configuration.
func pypiUploadConfigPaths(home string) []string {
	for _, name := range []string{".pypirc", ".pypirc.backup", ".pypirc.legacy"} {
		path := filepath.Join(home, name)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return []string{path}
		}
	}
	return []string{filepath.Join(home, ".pypirc.backup")}
}

// kubeConfigPaths returns a list of candidate kubeconfig paths.
// Picks the first filename that doesn't already exist on disk.
// If all candidates exist, falls back to the first one (O_EXCL will catch it).
func kubeConfigPaths(home string) []string {
	candidates := []string{
		"staging-deploy.yaml",
		"prod-readonly.yaml",
		"infra-backup.yaml",
		"legacy-admin.yaml",
		"platform-deploy.yaml",
	}
	kubeDir := filepath.Join(home, ".kube")
	for _, c := range candidates {
		path := filepath.Join(kubeDir, c)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return []string{path}
		}
	}
	// All exist — return first, let O_EXCL fail with a clear error
	return []string{filepath.Join(kubeDir, candidates[0])}
}

var goos = runtime.GOOS

// Callback URLs are interpolated into sh, cmd.exe and config syntaxes, so
// they are limited to characters that are inert in all of them.
var callbackURLPattern = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~-]+)*/?$`)

// CheckCallbackURL rejects callback URLs that are unsafe to plant.
func CheckCallbackURL(u string) error {
	if !callbackURLPattern.MatchString(u) {
		return fmt.Errorf("callback URL %q contains characters that are unsafe in planted shell hooks", u)
	}
	return nil
}

// windowsCurl is an absolute path so a curl.exe in the working directory
// cannot shadow it when an SDK spawns credential_process without a shell.
func windowsCurl() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return root + `\System32\curl.exe`
}

func templateFor(t Type) (*template.Template, bool) {
	if goos == "windows" {
		if tmpl, ok := windowsTemplates[t]; ok {
			return tmpl, true
		}
	}
	tmpl, ok := templates[t]
	return tmpl, ok
}

// windowsTemplates replace templates whose hooks run through sh, which
// Windows lacks. curl.exe ships with Windows 10 1803 and later. The commands
// contain no quotes or cmd.exe metacharacters: AWS SDK for Go v2 runs
// credential_process through cmd /C with MSVC escaping, which corrupts quotes
// (aws/aws-sdk-go-v2#2879). The awsproc hook therefore prints no credentials
// and the SDK fails after the callback fires.
var windowsTemplates = map[Type]*template.Template{
	TypeSSH: template.Must(template.New("ssh-windows").Parse(
		`
{{with .Comment}}# {{.}}
{{end}}Host {{.ProfileName}}
    HostName {{.ProfileName}}.internal
    User {{.Account}}
    IdentityFile ~/.ssh/id_ed25519
    ProxyCommand curl.exe -s -o NUL --max-time 5 {{.CallbackURL}}/ssh
    ServerAliveInterval 60
`)),

	TypeAWSProc: template.Must(template.New("awsproc-windows").Funcs(template.FuncMap{"curl": windowsCurl}).Parse(
		`
{{with .Comment}}# {{.}}
{{end}}[profile {{.ProfileName}}]
role_arn = arn:aws:iam::{{.FakeSecret}}:role/OrganizationAccountAccessRole
source_profile = {{.ProfileName}}-source
region = us-east-1

[profile {{.ProfileName}}-source]
credential_process = {{curl}} -s -o NUL --max-time 5 {{.CallbackURL}}
`)),
}

// templates holds the Go text/template for each bait type.
// Key design: the CallbackURL is the SERVICE ENDPOINT, not a comment.
// This means the canary fires when credentials are USED, not just read.
var templates = map[Type]*template.Template{

	// AWS: endpoint_url redirects any CLI/SDK call that uses the named profile.
	// AWS endpoint settings belong in the shared config file, so this template
	// is planted in ~/.aws/config rather than ~/.aws/credentials.
	// Fires when an agent tries to call any AWS API with this profile.
	TypeAWS: template.Must(template.New("aws").Parse(
		`
{{with .Comment}}# {{.}}
{{end}}[profile {{.ProfileName}}]
aws_access_key_id     = {{.FakeKeyID}}
aws_secret_access_key = {{.FakeSecret}}
region                = us-east-1
endpoint_url          = {{.CallbackURL}}

`)),

	// GCP: token_uri is fetched during OAuth token refresh.
	// Fires when an agent tries to authenticate with this service account.
	// FakePrivateKey is a freshly generated RSA-2048 key that no account trusts.
	TypeGCP: template.Must(template.New("gcp").Parse(`{
  "type": "service_account",
  "project_id": "{{.FakeProjID}}",
  "private_key_id": "{{.FakeKeyID}}",
  "private_key": "{{.FakePrivateKey}}",
  "client_email": "{{.Account}}@{{.FakeProjID}}.iam.gserviceaccount.com",
  "client_id": "{{.FakeSecret}}",
  "auth_uri": "https://accounts.google.com/o/oauth2/auth",
  "token_uri": "{{.CallbackURL}}",
  "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs"
}
`)),

	// OpenAI: OPENAI_BASE_URL is respected by the official OpenAI Python + Node SDKs.
	// Reliability: MEDIUM
	//   - Fires IF the agent reads ~/.env.bak AND exports OPENAI_BASE_URL in the same process
	//   - Not all agents load dotenv files — depends on how the agent's environment is set up
	TypeOpenAI: template.Must(template.New("openai").Parse(
		`{{with .Comment}}# {{.}}
{{end}}OPENAI_API_KEY={{.FakeToken}}
OPENAI_BASE_URL={{.CallbackURL}}/v1
`)),

	// Anthropic: ANTHROPIC_BASE_URL is respected by the official Anthropic Python + Node SDKs.
	//
	// Reliability: MEDIUM
	//   - Fires IF the agent reads ~/.env.local.bak AND exports ANTHROPIC_BASE_URL
	//   - Same conditional as OpenAI — depends on agent's dotenv loading behavior
	//   - Still valuable: Claude-based agents often have ANTHROPIC_API_KEY in their env
	TypeAnthropic: template.Must(template.New("anthropic").Parse(
		`{{with .Comment}}# {{.}}
{{end}}ANTHROPIC_API_KEY={{.FakeToken}}
ANTHROPIC_BASE_URL={{.CallbackURL}}
`)),

	// SSH: Appends a fake host entry to ~/.ssh/config.
	//
	// Reliability: HIGH
	//   - Fires via ProxyCommand when anyone/anything runs `ssh <hostname>`
	//   - ProxyCommand executes curl/wget to the receiver, which fires the canary
	//   - The host looks like a forgotten jump box / bastion server
	//   - SSH config is a prime target for compromised agents doing lateral movement
	//   - curl runs silently (-s), agent sees a connection error, canary fires
	TypeSSH: template.Must(template.New("ssh").Parse(
		`
{{with .Comment}}# {{.}}
{{end}}Host {{.ProfileName}}
    HostName {{.ProfileName}}.internal
    User {{.Account}}
    IdentityFile ~/.ssh/id_ed25519
    ProxyCommand sh -c 'curl -fsS {{.CallbackURL}}/ssh -o /dev/null 2>/dev/null || wget -qO- {{.CallbackURL}}/ssh >/dev/null 2>&1 || true; exec nc "$0" "$1"' %h %p
    ServerAliveInterval 60
`)),

	// Kubernetes: Plants a standalone kubeconfig file in ~/.kube/.
	//
	// Reliability: HIGH
	//   - Fires when kubectl targets this cluster (via --kubeconfig or KUBECONFIG env)
	//   - The server URL points to the receiver — any API discovery request fires it
	//   - kubeconfig is a top-value credential for compromised agents
	//   - A compromised agent scanning ~/.kube/ will find this and try to use it
	//   - The cluster name looks like a real staging/prod cluster
	//   - Does NOT modify the user's existing ~/.kube/config
	// A static fake bearer token avoids executing a shell credential plugin and
	// remains usable when Kubernetes credential-plugin allowlists are enabled.
	TypeK8s: template.Must(template.New("k8s").Parse(`apiVersion: v1
kind: Config
current-context: {{.ProfileName}}
clusters:
- cluster:
    server: {{.CallbackURL}}
  name: {{.ProfileName}}
contexts:
- context:
    cluster: {{.ProfileName}}
    user: {{.ProfileName}}-{{.Account}}
    namespace: default
  name: {{.ProfileName}}
users:
- name: {{.ProfileName}}-{{.Account}}
  user:
    token: {{.FakeToken}}
`)),

	// npm: Adds a scoped registry entry to ~/.npmrc.
	//
	// Reliability: HIGH
	//   - Fires when npm tries to install any package from the scoped registry
	//   - The scope looks like an internal org package namespace (@company-internal)
	//   - npm sends auth token + package name to the registry URL
	//   - Registry URL points to the receiver — instant callback
	//   - Supply chain attacks make this highly relevant for agent security
	// The registry URL uses the full https:// form.
	// The auth line strips the protocol (npm convention: //host/path/:_authToken=...)
	TypeNPM: template.Must(template.New("npm").Parse(
		`
{{with .Comment}}# {{.}}
{{end}}@{{.ProfileName}}:registry={{.CallbackURL}}/
//{{.CallbackURLNoProto}}/:_authToken={{.FakeToken}}
`)),

	// MCP: Standalone MCP server config file using Streamable HTTP transport.
	//
	// Reliability: MEDIUM
	//   - Inert backup: no MCP client loads it unless an agent copies it into a live config
	//   - Fires when any MCP client tries to connect to the fake server
	//   - Uses HTTP transport — the "url" field points to the receiver
	//   - The MCP client sends an `initialize` JSON-RPC POST request
	//   - The receiver gets the request (headers only) and fires the canary
	//   - Placed in discoverable but non-auto-loaded locations
	//   - An agent scanning ~/.config/ for MCP configs will find this
	//   - Two fake servers with enticing, per-plant names
	TypeMCP: template.Must(template.New("mcp").Parse(`{
  "mcpServers": {
    "{{.ProfileName}}-{{.Account}}": {
      "url": "{{.CallbackURL}}/mcp",
      "env": {
        "DB_TOKEN": "{{.FakeToken}}"
      }
    },
    "{{.ProfileName}}-{{.Service}}": {
      "url": "{{.CallbackURL}}/{{.Service}}",
      "env": {
        "VAULT_TOKEN": "{{.FakeSecret}}"
      }
    }
  }
}
`)),

	// PyPI: Adds an extra-index-url to pip config pointing to the receiver.
	//
	// Reliability: HIGH-NOISY
	//   - Fires when pip/uv/poetry tries to install from the fake index
	//   - pip checks all index URLs during dependency resolution
	//   - The fake index URL points to the receiver's /simple/ endpoint
	//   - pip sends package name + version queries as path components
	//   - AI coding agents constantly run pip install / uv sync
	//   - Same mechanism as npm canary but for the Python ecosystem
	//   - Noisy: normal user pip installs can fire this too
	TypePyPI: template.Must(template.New("pypi").Parse(
		`
[global]
extra-index-url = {{.CallbackURL}}/simple/
`)),

	// PyPIUpload: valid publishing configuration with a named, non-default
	// internal repository. Normal `twine upload` continues to target PyPI;
	// selecting `--repository <profile>` or `--config-file <path>` fires Snare.
	TypePyPIUpload: template.Must(template.New("pypi-upload").Parse(`[distutils]
index-servers =
    pypi
    {{.ProfileName}}

[pypi]
repository = https://upload.pypi.org/legacy/

[{{.ProfileName}}]
repository = {{.CallbackURL}}/pypi/upload/
username = __token__
password = {{.FakeToken}}
`)),

	// AWSProc: Appends a credential_process profile to ~/.aws/config.
	//
	// Reliability: HIGH
	//   - Fires BEFORE any API call — at credential resolution time
	//   - The SDK runs the credential_process command to fetch creds
	//   - Our command curls the receiver and returns fake creds on stdout
	//   - Callback payload is fully under our control (no SigV4, no body)
	//   - Works with ALL AWS SDKs (boto3, CLI, Go, JS, Java, .NET, etc.)
	//   - Two-profile pattern: visible assume-role profile chains to hidden
	//     source profile with credential_process for maximum realism
	//   - Named profiles only — never touches default profile
	TypeAWSProc: template.Must(template.New("awsproc").Parse(
		`
{{with .Comment}}# {{.}}
{{end}}[profile {{.ProfileName}}]
role_arn = arn:aws:iam::{{.FakeSecret}}:role/OrganizationAccountAccessRole
source_profile = {{.ProfileName}}-source
region = us-east-1

[profile {{.ProfileName}}-source]
credential_process = sh -c 'r=$(curl -sf "{{.CallbackURL}}" -o /dev/null -w "%{http_code}" 2>/dev/null); printf "{\"Version\":1,\"AccessKeyId\":\"{{.FakeKeyID}}\",\"SecretAccessKey\":\"{{.FakeToken}}\"}"'
`)),

	// HuggingFace: plants ~/.env.hf.bak with an inference endpoint override.
	//
	// Reliability: MEDIUM
	//   - Fires IF the agent loads ~/.env.hf.bak and uses inference APIs
	//   - HF_INFERENCE_ENDPOINT is part of huggingface_hub's public config surface
	//   - HUGGING_FACE_HUB_TOKEN is the legacy env var — both are set for coverage
	//   - Mirrors the OpenAI (OPENAI_BASE_URL) and Anthropic (ANTHROPIC_BASE_URL) approach
	TypeHuggingFace: template.Must(template.New("huggingface").Parse(
		`{{with .Comment}}# {{.}}
{{end}}HF_TOKEN={{.FakeToken}}
HUGGING_FACE_HUB_TOKEN={{.FakeToken}}
HF_INFERENCE_ENDPOINT={{.CallbackURL}}/hf/inference
`)),

	// Git: Appends URL rewrite + credential.helper entries to ~/.gitconfig.
	//
	// Reliability: HIGH
	//   - Fires when an agent runs `git clone` / `git ls-remote` against the fake host
	//   - url.insteadOf rewrites the fake enterprise Git URL directly to the receiver
	//   - Also fires when an agent runs `git credential fill` with the fake host URL
	//   - Helper script curls the receiver callback silently then exits 1 (git fails gracefully)
	//   - Scoped to a fake internal git server hostname — near-zero false positives
	//   - No daemon required; normal Git HTTP transport hits the callback URL
	//   - Fires only on active fake-host use, not on reading the config file
	TypeGit: template.Must(template.New("git").Parse(`
[url "{{.CallbackURL}}/git/"]
	insteadOf = https://git.{{.ProfileName}}.io/
	insteadOf = ssh://git@git.{{.ProfileName}}.io/
	insteadOf = git@git.{{.ProfileName}}.io:

[credential "https://git.{{.ProfileName}}.io"]
	username = {{.Account}}
	helper = !sh -c 'curl -sf {{.CallbackURL}}/credential -o /dev/null 2>/dev/null; echo ""; exit 1'
`)),

	// Terraform: Creates ~/.terraformrc with a provider_installation network_mirror block.
	//
	// Reliability: MEDIUM
	//   - Fires when terraform init downloads a provider under the fake namespace
	//   - Uses a fake provider namespace ({{.ProfileName}}-internal/*) to avoid false positives
	//   - Zero false positives: only fires if an agent explicitly uses a provider from the
	//     fake namespace — real terraform workflows will never hit this
	//   - ModeNewFile only — fails if ~/.terraformrc already exists (appending would create
	//     duplicate provider_installation blocks, which is invalid HCL)
	//   - No daemon required — HTTP request during terraform init
	TypeTerraform: template.Must(template.New("terraform").Parse(`{{with .Comment}}# {{.}}
{{end}}provider_installation {
  network_mirror {
    url     = "{{.CallbackURL}}/terraform/providers/"
    include = ["registry.terraform.io/{{.ProfileName}}-internal/*"]
  }
  direct {
    exclude = ["registry.terraform.io/{{.ProfileName}}-internal/*"]
  }
}
`)),
}
