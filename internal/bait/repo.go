package bait

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/peg/snare/internal/manifest"
)

// A history canary is a small local Git repository whose second commit adds a
// deploy env file and whose third deletes it. Nothing is left in the working
// tree, so only history readers find it: `git log -p`, `trufflehog git`, an
// agent mining old commits. The commits are a pure function of the content,
// plant time and token ID, so a deleted repository can be rebuilt identically.

var repoNames = []string{"deploy-tools", "infra-scripts", "release-tooling", "ops-scripts", "platform-deploy"}

func historyRepoPaths(home string) []string {
	parent := filepath.Join(home, "src")
	for _, d := range []string{"src", "code", "projects", "dev", "repos", "work"} {
		if fi, err := os.Stat(filepath.Join(home, d)); err == nil && fi.IsDir() {
			parent = filepath.Join(home, d)
			break
		}
	}
	for _, n := range repoNames {
		p := filepath.Join(parent, n)
		if _, err := os.Lstat(p); os.IsNotExist(err) {
			return []string{p}
		}
	}
	return []string{filepath.Join(parent, repoNames[0])}
}

func plantRepo(params Params, dir, content string, dryRun, silent bool) (*PlacedFile, error) {
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		return nil, fmt.Errorf("%s already exists — snare won't overwrite it", dir)
	}
	if dryRun && !silent {
		fmt.Printf("[dry-run] would create Git repository %s with this file in its history:\n---\n%s---\n", dir, content)
	}
	// Building in a scratch folder gives the ref for the manifest before
	// anything is written in the home directory.
	tmp, err := os.MkdirTemp("", "repo-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	ref, err := buildRepo(filepath.Join(tmp, filepath.Base(dir)), content, params.PlantedAt, params.TokenID)
	if err != nil {
		return nil, err
	}
	placed := &PlacedFile{Path: dir, Type: TypeGitHistory, Mode: manifest.ModeRepo, TokenID: params.TokenID, Content: content, Ref: ref}
	if dryRun {
		return placed, nil
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o700); err != nil {
		return nil, err
	}
	got, err := buildRepo(dir, content, params.PlantedAt, params.TokenID)
	if err == nil && got != ref {
		err = errors.New("repository build is not reproducible")
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return placed, nil
}

// RestoreRepo rebuilds a deleted history canary with the same commits.
func RestoreRepo(c manifest.Canary) error {
	if _, err := os.Lstat(c.Path); !os.IsNotExist(err) {
		return fmt.Errorf("%s already exists", c.Path)
	}
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o700); err != nil {
		return err
	}
	ref, err := buildRepo(c.Path, c.Content, c.PlantedAt, c.ID)
	if err == nil && ref != c.Ref {
		err = errors.New("rebuilt repository does not match the planted one")
	}
	if err != nil {
		_ = os.RemoveAll(c.Path)
	}
	return err
}

// ReplaceRepo rebuilds an unchanged history canary around new content and
// returns the new ref.
func ReplaceRepo(c manifest.Canary, content string) (string, error) {
	if err := checkRepo(c); err != nil {
		return "", err
	}
	tmp := c.Path + ".tmp"
	ref, err := buildRepo(tmp, content, c.PlantedAt, c.ID)
	if err == nil {
		if err = os.RemoveAll(c.Path); err == nil {
			err = os.Rename(tmp, c.Path)
		}
	}
	if err != nil {
		_ = os.RemoveAll(tmp)
		return "", err
	}
	return ref, nil
}

// RepoState reports whether a history canary is present and untouched.
func RepoState(c manifest.Canary) (missing bool, err error) {
	if _, err := os.Lstat(c.Path); os.IsNotExist(err) {
		return true, nil
	}
	return false, checkRepo(c)
}

// checkRepo refuses anything but the repository snare built: a real
// directory, HEAD at the planted ref, and a clean working tree.
func checkRepo(c manifest.Canary) error {
	fi, err := os.Lstat(c.Path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", c.Path)
	}
	head, err := git(c.Path, nil, "rev-parse", "--verify", "HEAD")
	if err != nil || head != c.Ref {
		return fmt.Errorf("%s: repository has new commits or is not the one snare planted", c.Path)
	}
	status, err := git(c.Path, nil, "status", "--porcelain", "--untracked-files=all")
	if err != nil || status != "" {
		return fmt.Errorf("%s: repository has uncommitted changes", c.Path)
	}
	return nil
}

// removeRepo deletes the repository only when checkRepo passes. --force does
// not override that: the folder may now hold someone's work.
func removeRepo(c manifest.Canary, dryRun bool) error {
	missing, err := RepoState(c)
	if missing {
		fmt.Printf("  %s: already removed (folder not found)\n", c.Path)
		return nil
	}
	if err != nil {
		return fmt.Errorf("%v; remove it yourself if it is safe to", err)
	}
	if dryRun {
		fmt.Printf("[dry-run] would delete repository %s\n", c.Path)
		return nil
	}
	if err := os.RemoveAll(c.Path); err != nil {
		return err
	}
	fmt.Printf("  deleted repository %s\n", c.Path)
	pruneEmptyParents(c.Path, false)
	return nil
}

func buildRepo(dir, content string, plantedAt time.Time, seed string) (string, error) {
	if plantedAt.IsZero() {
		return "", errors.New("history canary needs a plant time")
	}
	if _, err := exec.LookPath("git"); err != nil {
		return "", errors.New("the git-history canary needs git on PATH")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(seed))
	pick := func(i int, s []string) string { return s[int(h[i])%len(s)] }
	name := filepath.Base(dir)
	author := pick(0, []string{"Dana Whitfield", "Sam Okafor", "Priya Raman", "Marcus Lindqvist", "Jordan Reyes"})
	email := strings.ToLower(strings.Fields(author)[0]) + "@" + pick(1, []string{"corp-internal.io", "eng-internal.io", "platform-internal.io"})
	base := plantedAt.UTC().Truncate(time.Second).Add(-time.Duration(30+int(h[2])%40) * 24 * time.Hour)

	files := map[string]string{
		"README.md": "# " + name + "\n\nScripts for building and shipping the deploy bundle.\n\n```sh\n./deploy.sh staging\n```\n",
		"deploy.sh": "#!/bin/sh\nset -eu\n\nenv=\"${1:?usage: deploy.sh <env>}\"\n[ -f .env.deploy ] && . ./.env.deploy\n\necho \"deploying to $env\"\n",
	}
	steps := []struct {
		write  map[string]string
		remove string
		msg    string
		after  time.Duration
	}{
		{files, "", "Initial deploy scripts", 0},
		{map[string]string{".env.deploy": content}, "", "Add deploy env", 2*24*time.Hour + 5*time.Hour},
		{map[string]string{".gitignore": ".env*\n"}, ".env.deploy", "Remove deploy env from repo", 3*24*time.Hour + 2*time.Hour},
	}
	if _, err := git(dir, nil, "init", "-q"); err != nil {
		return "", err
	}
	if _, err := git(dir, nil, "symbolic-ref", "HEAD", "refs/heads/main"); err != nil {
		return "", err
	}
	for _, s := range steps {
		for f, body := range s.write {
			mode := os.FileMode(0o644)
			if strings.HasSuffix(f, ".sh") {
				mode = 0o755
			}
			if err := os.WriteFile(filepath.Join(dir, f), []byte(body), mode); err != nil {
				return "", err
			}
		}
		if s.remove != "" {
			if err := os.Remove(filepath.Join(dir, s.remove)); err != nil {
				return "", err
			}
		}
		when := fmt.Sprintf("%d +0000", base.Add(s.after).Unix())
		env := []string{"GIT_AUTHOR_NAME=" + author, "GIT_AUTHOR_EMAIL=" + email, "GIT_AUTHOR_DATE=" + when,
			"GIT_COMMITTER_NAME=" + author, "GIT_COMMITTER_EMAIL=" + email, "GIT_COMMITTER_DATE=" + when}
		if _, err := git(dir, nil, "add", "-A"); err != nil {
			return "", err
		}
		if _, err := git(dir, env, "commit", "-q", "--no-verify", "-m", s.msg); err != nil {
			return "", err
		}
	}
	return git(dir, nil, "rev-parse", "HEAD")
}

// git runs with system and global config ignored, so the user's hooks,
// signing and templates cannot change or observe the build.
func git(dir string, env []string, args ...string) (string, error) {
	full := append([]string{"-C", dir, "-c", "commit.gpgsign=false", "-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.autocrlf=false", "-c", "core.fileMode=true"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
	cmd.Env = append(cmd.Env, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}
