// Package autorun lists configuration entries that make AI coding agents and
// editors run a command on their own: agent hooks and helpers, MCP server
// commands and folder-open tasks. Malware that wants to persist through a
// developer's tools adds one of these, so snare scan reports new or changed
// entries against a baseline.
package autorun

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Entry is one auto-run setting. Key is unique across files.
type Entry struct {
	File    string
	Name    string
	Key     string
	Hash    string
	Summary string
}

type source struct {
	rel     string
	extract func(map[string]any) map[string]any
}

// Besides hooks: helper commands, env (NODE_OPTIONS can load code at every
// start), plugins (which carry hooks) and auto-approval of repo MCP servers.
var claudeSettingsKeys = []string{"hooks", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "statusLine",
	"env", "enabledPlugins", "extraKnownMarketplaces", "enableAllProjectMcpServers", "enabledMcpjsonServers"}

func claudeSettings(doc map[string]any) map[string]any {
	out := map[string]any{}
	if hooks, ok := doc["hooks"].(map[string]any); ok {
		for event, v := range hooks {
			out["hooks."+event] = v
		}
	}
	for _, k := range claudeSettingsKeys[1:] {
		if v, ok := doc[k]; ok {
			out[k] = v
		}
	}
	return out
}

// hooks reads Cursor's hooks.json.
func hooks(doc map[string]any) map[string]any {
	out := map[string]any{}
	if m, ok := doc["hooks"].(map[string]any); ok {
		for event, v := range m {
			out["hooks."+event] = v
		}
	}
	return out
}

func servers(key string) func(map[string]any) map[string]any {
	return func(doc map[string]any) map[string]any {
		out := map[string]any{}
		if m, ok := doc[key].(map[string]any); ok {
			for name, v := range m {
				out[key+"."+name] = v
			}
		}
		return out
	}
}

// claudeUser also covers per-project servers stored in ~/.claude.json.
func claudeUser(doc map[string]any) map[string]any {
	out := servers("mcpServers")(doc)
	if projects, ok := doc["projects"].(map[string]any); ok {
		for dir, p := range projects {
			if p, ok := p.(map[string]any); ok {
				for k, v := range servers("mcpServers")(p) {
					out[fmt.Sprintf("projects[%q].%s", dir, k)] = v
				}
			}
		}
	}
	return out
}

func folderOpenTasks(doc map[string]any) map[string]any {
	out := map[string]any{}
	tasks, _ := doc["tasks"].([]any)
	for i, t := range tasks {
		t, ok := t.(map[string]any)
		if !ok {
			continue
		}
		if opts, ok := t["runOptions"].(map[string]any); ok && opts["runOn"] == "folderOpen" {
			name := fmt.Sprintf("tasks[%d]", i)
			if label, ok := t["label"].(string); ok && label != "" {
				name = "tasks." + label
			}
			// A duplicate label must not hide the earlier task.
			if _, taken := out[name]; taken {
				name = fmt.Sprintf("%s#%d", name, i)
			}
			out[name] = t
		}
	}
	return out
}

var (
	userSources = []source{
		{".claude/settings.json", claudeSettings},
		{".claude/settings.local.json", claudeSettings},
		{".claude.json", claudeUser},
		{".cursor/mcp.json", servers("mcpServers")},
		{".cursor/hooks.json", hooks},
		{".gemini/settings.json", servers("mcpServers")},
		{".codeium/windsurf/mcp_config.json", servers("mcpServers")},
	}
	configSources = []source{
		{"Claude/claude_desktop_config.json", servers("mcpServers")},
		{"Code/User/tasks.json", folderOpenTasks},
		{"Code/User/mcp.json", servers("servers")},
		{"Code - Insiders/User/tasks.json", folderOpenTasks},
		{"Code - Insiders/User/mcp.json", servers("servers")},
		{"VSCodium/User/tasks.json", folderOpenTasks},
		{"Cursor/User/tasks.json", folderOpenTasks},
		{"Windsurf/User/tasks.json", folderOpenTasks},
	}
	repoSources = []source{
		{".claude/settings.json", claudeSettings},
		{".claude/settings.local.json", claudeSettings},
		{".mcp.json", servers("mcpServers")},
		{".cursor/mcp.json", servers("mcpServers")},
		{".cursor/hooks.json", hooks},
		{".gemini/settings.json", servers("mcpServers")},
		{".vscode/tasks.json", folderOpenTasks},
		{".vscode/mcp.json", servers("servers")},
	}
	// Repositories directly under these home folders are watched too.
	RepoParents = []string{"src", "code", "projects", "dev", "repos", "work", "git", "workspace"}
)

// Collect reads every watched file under home and configDir (the user
// config folder, os.UserConfigDir). Missing files are skipped. A file that
// does not parse is kept as one entry hashing its bytes, so a change to it
// is still reported.
func Collect(home, configDir string) []Entry {
	var out []Entry
	for _, s := range userSources {
		out = append(out, read(filepath.Join(home, s.rel), s.extract)...)
	}
	if configDir != "" {
		for _, s := range configSources {
			out = append(out, read(filepath.Join(configDir, s.rel), s.extract)...)
		}
	}
	for _, parent := range RepoParents {
		dirs, _ := os.ReadDir(filepath.Join(home, parent))
		for _, d := range dirs {
			repo := filepath.Join(home, parent, d.Name())
			if !d.IsDir() {
				continue
			}
			if _, err := os.Stat(filepath.Join(repo, ".git")); err != nil {
				continue
			}
			for _, s := range repoSources {
				out = append(out, read(filepath.Join(repo, s.rel), s.extract)...)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// ~/.claude.json grows with project history, so the cap is generous.
const maxFile = 64 << 20

func read(path string, extract func(map[string]any) map[string]any) []Entry {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil
	}
	var doc map[string]any
	if len(data) > maxFile || json.Unmarshal(StripJSONC(data), &doc) != nil {
		h := sha256.New()
		h.Write(data)
		_, _ = io.Copy(h, f)
		return []Entry{entry(path, "(file)", "not parsed (invalid JSON or over 64 MiB), sha256 "+hex.EncodeToString(h.Sum(nil)))}
	}
	var out []Entry
	for name, v := range extract(doc) {
		out = append(out, entry(path, name, v))
	}
	return out
}

func entry(path, name string, v any) Entry {
	b, _ := json.Marshal(v) // map keys are sorted, so equal values hash equally
	sum := sha256.Sum256(b)
	return Entry{File: path, Name: name, Key: path + "\x00" + name, Hash: hex.EncodeToString(sum[:]), Summary: summarize(v)}
}

// summarize shows what runs: command and arguments first, then the rest,
// with env and header values left out because they often hold tokens.
func summarize(v any) string {
	enc := func(x any) string {
		var buf bytes.Buffer
		e := json.NewEncoder(&buf)
		e.SetEscapeHTML(false)
		_ = e.Encode(x)
		return strings.TrimSpace(buf.String())
	}
	var parts []string
	if m, ok := v.(map[string]any); ok {
		rank := func(k string) int {
			if i := slices.Index([]string{"command", "args", "url", "type"}, k); i >= 0 {
				return i
			}
			return 99
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			ri, rj := rank(keys[i]), rank(keys[j])
			return ri < rj || ri == rj && keys[i] < keys[j]
		})
		for _, k := range keys {
			val := m[k]
			if sub, ok := val.(map[string]any); ok && (k == "env" || k == "headers") {
				names := make([]string, 0, len(sub))
				for n := range sub {
					names = append(names, n)
				}
				sort.Strings(names)
				val = "values hidden: " + strings.Join(names, ", ")
			}
			parts = append(parts, k+"="+enc(val))
		}
	} else {
		parts = append(parts, enc(v))
	}
	s := []rune(strings.Join(parts, " "))
	if len(s) > 300 {
		s = append(s[:297], []rune("...")...)
	}
	return string(s)
}

// Printable replaces control, format (bidi) and other non-printing runes so
// file contents and names cannot rewrite the terminal.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// StripJSONC removes // and /* */ comments and trailing commas, as VS Code
// accepts in tasks.json and mcp.json, leaving string contents untouched.
func StripJSONC(in []byte) []byte {
	in = bytes.TrimPrefix(in, []byte("\xef\xbb\xbf"))
	noComments := scan(in, func(out *bytes.Buffer, in []byte, i int) int {
		if in[i] != '/' || i+1 >= len(in) {
			return -1
		}
		switch in[i+1] {
		case '/':
			if end := bytes.IndexByte(in[i:], '\n'); end >= 0 {
				return i + end - 1
			}
			return len(in)
		case '*':
			if end := bytes.Index(in[i+2:], []byte("*/")); end >= 0 {
				out.WriteByte(' ')
				return i + end + 3
			}
			return len(in)
		}
		return -1
	})
	return scan(noComments, func(_ *bytes.Buffer, in []byte, i int) int {
		if in[i] != ',' {
			return -1
		}
		rest := bytes.TrimLeft(in[i+1:], " \t\r\n")
		if len(rest) > 0 && (rest[0] == '}' || rest[0] == ']') {
			return i
		}
		return -1
	})
}

// scan copies in, letting skip consume bytes outside strings: it returns
// the index of the last byte consumed, or -1 to copy in[i].
func scan(in []byte, skip func(*bytes.Buffer, []byte, int) int) []byte {
	var out bytes.Buffer
	inStr, esc := false, false
	for i := 0; i < len(in); i++ {
		c := in[i]
		if !inStr {
			if j := skip(&out, in, i); j >= 0 {
				i = j
				continue
			}
			inStr = c == '"'
		} else if esc {
			esc = false
		} else if c == '\\' {
			esc = true
		} else if c == '"' {
			inStr = false
		}
		out.WriteByte(c)
	}
	return out.Bytes()
}

// Diff returns entries that are new or whose value was never accepted.
// baseline maps Key to every accepted Hash, so switching between branches
// whose settings differ stays quiet once both were accepted. Removed entries
// are not reported.
func Diff(baseline map[string][]string, current []Entry) (added, changed []Entry) {
	for _, e := range current {
		switch old, ok := baseline[e.Key]; {
		case !ok:
			added = append(added, e)
		case !slices.Contains(old, e.Hash):
			changed = append(changed, e)
		}
	}
	return added, changed
}
