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
	"os"
	"path/filepath"
	"sort"
	"time"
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

var claudeSettingsKeys = []string{"hooks", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "statusLine"}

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
					out["projects."+dir+"."+k] = v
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
		{".gemini/settings.json", servers("mcpServers")},
		{".codeium/windsurf/mcp_config.json", servers("mcpServers")},
	}
	configSources = []source{
		{"Claude/claude_desktop_config.json", servers("mcpServers")},
		{"Code/User/tasks.json", folderOpenTasks},
		{"Code/User/mcp.json", servers("servers")},
		{"Cursor/User/tasks.json", folderOpenTasks},
	}
	repoSources = []source{
		{".claude/settings.json", claudeSettings},
		{".claude/settings.local.json", claudeSettings},
		{".mcp.json", servers("mcpServers")},
		{".cursor/mcp.json", servers("mcpServers")},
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

const maxFile = 8 << 20

func read(path string, extract func(map[string]any) map[string]any) []Entry {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	if fi.Size() > maxFile {
		return []Entry{entry(path, "(file)", fmt.Sprintf("too large to parse: %d bytes, modified %s", fi.Size(), fi.ModTime().UTC().Format(time.RFC3339)))}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc map[string]any
	if err := json.Unmarshal(StripJSONC(data), &doc); err != nil {
		sum := sha256.Sum256(data)
		return []Entry{entry(path, "(file)", "does not parse as JSON, sha256 "+hex.EncodeToString(sum[:]))}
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
	summary := string(b)
	if len(summary) > 200 {
		summary = summary[:197] + "..."
	}
	return Entry{File: path, Name: name, Key: path + "\x00" + name, Hash: hex.EncodeToString(sum[:]), Summary: summary}
}

// StripJSONC removes // and /* */ comments and trailing commas, as VS Code
// accepts in tasks.json and mcp.json, leaving string contents untouched.
func StripJSONC(in []byte) []byte {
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

// Diff returns entries that are new or changed relative to baseline, which
// maps Key to Hash. Removed entries are not reported.
func Diff(baseline map[string]string, current []Entry) (added, changed []Entry) {
	for _, e := range current {
		switch old, ok := baseline[e.Key]; {
		case !ok:
			added = append(added, e)
		case old != e.Hash:
			changed = append(changed, e)
		}
	}
	return added, changed
}
