package cli

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/config"
	"github.com/peg/snare/internal/manifest"
)

// cmdRotatePath moves this install to a new random callback path and rewrites
// active canaries in place. Tokens are kept, and receivers accept any path
// before the token, so copies of the old files still alert. The target is
// saved first, so an interrupted run resumes it.
func cmdRotatePath(args []string) {
	cfg, err := requireConfig()
	if err != nil {
		fatal(err)
	}
	newBase := cfg.NextCallbackBase
	if requested := flagValue(args, "--callback-base"); requested != "" || newBase == "" {
		if newBase, err = nextCallbackBase(cfg, requested); err != nil {
			fatal(err)
		}
	}
	// A 404 or redirect means a proxy or route in front of the receiver does
	// not forward the new path yet.
	if err := config.ProbeCallbackBase(newBase); err != nil {
		fatal(fmt.Errorf("the receiver did not answer on the new path (%v); forward it first, or pass --callback-base", err))
	}
	m, err := manifest.Load()
	if err != nil {
		fatal(err)
	}
	cfg.APIBaseURL = cfg.APIBase()
	cfg.NextCallbackBase = newBase
	if err := cfg.Save(); err != nil {
		fatal(fmt.Errorf("saving config: %w", err))
	}

	moved, failed := 0, 0
	for i := range m.Canaries {
		c := &m.Canaries[i]
		if !c.Active {
			continue
		}
		content, err := repathContent(c.Content, c.ID, newBase)
		if err == errSamePath {
			continue
		}
		// The issuer is inside the signed token, so it is signed again.
		if err == nil && bait.Type(c.Type) == bait.TypeKeycloak {
			content = bait.KeycloakConfig(newBase+"/"+c.ID, c.ID, c.PlantedAt)
		}
		if err == nil && c.Mode == manifest.ModeRepo {
			var ref string
			if ref, err = bait.ReplaceRepo(*c, content); err == nil {
				c.Ref = ref
			}
		} else if err == nil {
			err = bait.Replace(*c, content)
		}
		if err == nil {
			c.Content, c.ContentHash = content, manifest.HashContent(content)
			err = m.Save()
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "  ✗ %s: %v\n", c.Path, err)
			failed++
			continue
		}
		moved++
	}

	cfg.CallbackBase, cfg.NextCallbackBase = newBase, ""
	if err := cfg.Save(); err != nil {
		fatal(fmt.Errorf("saving config: %w", err))
	}
	fmt.Printf("  ✓ new callback path saved; %d canary file(s) rewritten, same tokens\n", moved)
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "  %d canary file(s) not rewritten. They still alert on their old URL; re-plant them with `snare teardown --token <id>` and `snare plant`.\n", failed)
		os.Exit(1)
	}
	fmt.Println("  Run `snare doctor --test` to confirm alerts arrive.")
}

// nextCallbackBase returns the callback base to move to: the operator's
// choice, or a new random path, always on the current callback host so
// tokens stay with the receiver that registered them.
func nextCallbackBase(cfg *config.Config, requested string) (string, error) {
	cur, err := url.Parse(cfg.CallbackBase)
	if err != nil {
		return "", err
	}
	var base string
	if requested != "" {
		requested = strings.TrimSuffix(strings.TrimSpace(requested), "/")
		u, err := url.Parse(requested)
		if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", fmt.Errorf("invalid --callback-base %q: use http(s)://host[/path]", requested)
		}
		if u.Scheme != cur.Scheme || u.Host != cur.Host {
			return "", fmt.Errorf("--callback-base must stay on %s://%s; to change receivers, disarm and enroll again", cur.Scheme, cur.Host)
		}
		if base, err = config.WithRandomPath(requested); err != nil {
			return "", err
		}
	} else {
		if api, _ := url.Parse(config.DefaultAPIBase); cur.Host == api.Host {
			return "", fmt.Errorf("canaries on %s only answer under /c/; move to your assigned callback host with `snare disarm`, `snare init --force` and `snare arm`", api.Host)
		}
		seg, err := config.NewCallbackPath()
		if err != nil {
			return "", err
		}
		base = config.ParentBase(cfg.CallbackBase) + "/" + seg
	}
	if base == cfg.CallbackBase {
		return "", fmt.Errorf("already on %s", base)
	}
	if err := config.CheckCallbackPath(base); err != nil {
		return "", err
	}
	return base, bait.CheckCallbackURL(base)
}

var (
	plantedBasePattern = regexp.MustCompile(`(https?://)(?:[A-Za-z0-9._~-]+:[A-Za-z0-9._~-]+@)?([A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*)`)
	errSamePath        = fmt.Errorf("already on this path")
)

// repathContent points every callback URL for id in content at newBase. The
// old base must be on the same scheme and host, so a canary planted for
// another receiver is never silently redirected.
func repathContent(content, id, newBase string) (string, error) {
	suffix := "/" + id
	var oldBase string
	// Userinfo (git-credentials) is left out of the base and kept in place.
	for _, m := range plantedBasePattern.FindAllStringSubmatch(content, -1) {
		if i := strings.Index(m[2], suffix); i > 0 && (len(m[2]) == i+len(suffix) || m[2][i+len(suffix)] == '/') {
			oldBase = m[1] + m[2][:i]
			break
		}
	}
	if oldBase == "" {
		return "", fmt.Errorf("callback URL for %s not found in planted content", id)
	}
	o, err1 := url.Parse(oldBase)
	n, err2 := url.Parse(newBase)
	if err1 != nil || err2 != nil || o.Scheme != n.Scheme || o.Host != n.Host {
		return "", fmt.Errorf("planted for %s, not the current receiver; re-plant it instead", oldBase)
	}
	if oldBase == newBase {
		return "", errSamePath
	}
	from := strings.TrimPrefix(oldBase, o.Scheme+"://") + suffix
	return strings.ReplaceAll(content, from, strings.TrimPrefix(newBase, n.Scheme+"://")+suffix), nil
}
