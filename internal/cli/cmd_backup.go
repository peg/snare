package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
	"golang.org/x/term"

	"github.com/peg/snare/internal/bait"
	"github.com/peg/snare/internal/config"
	"github.com/peg/snare/internal/manifest"
	"github.com/peg/snare/internal/state"
)

const maxBackup = 16 << 20

type backupFile struct {
	Config   *config.Config  `json:"config"`
	Manifest json.RawMessage `json:"manifest"`
}

// cmdBackup writes the config and canary list as an armored age file,
// encrypted to --to recipients or a passphrase. Nothing is kept on this machine.
func cmdBackup(args []string) {
	cfg, err := config.Load()
	if err != nil || cfg == nil {
		fatal(fmt.Errorf("snare not initialized — run `snare arm` first"))
	}
	m, err := manifest.Load()
	if err != nil {
		fatal(err)
	}
	payload, err := json.Marshal(m)
	if err == nil {
		payload, err = json.Marshal(backupFile{Config: cfg, Manifest: payload})
	}
	if err != nil {
		fatal(err)
	}

	var recipients []age.Recipient
	if to := flagValue(args, "--to"); to != "" {
		if recipients, err = age.ParseRecipients(strings.NewReader(to)); err != nil {
			fatal(fmt.Errorf("--to: %w", err))
		}
	} else {
		pass, err := readPassphrase("Backup passphrase (12+ characters): ")
		if err == nil && len(pass) < 12 {
			err = errors.New("passphrase must be at least 12 characters")
		}
		var again string
		if err == nil {
			again, err = readPassphrase("Repeat passphrase: ")
		}
		if err == nil && again != pass {
			err = errors.New("passphrases do not match")
		}
		var r *age.ScryptRecipient
		if err == nil {
			r, err = age.NewScryptRecipient(pass)
		}
		if err != nil {
			fatal(err)
		}
		recipients = []age.Recipient{r}
	}

	out := os.Stdout
	if path := flagValue(args, "-o"); path != "" {
		if out, err = os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600); err != nil {
			fatal(err)
		}
	}
	a := armor.NewWriter(out)
	w, err := age.Encrypt(a, recipients...)
	if err == nil {
		_, err = w.Write(payload)
	}
	if err == nil {
		err = w.Close()
	}
	if err == nil {
		err = a.Close()
	}
	if out != os.Stdout {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(out.Name())
		}
	}
	if err != nil {
		fatal(err)
	}
	fmt.Fprintf(os.Stderr, "  ✓ backed up %d canaries. Back up again after arm, plant, teardown or rotate.\n", len(m.Canaries))
}

// cmdRestore rebuilds the config if this machine has none and adds the
// backup's canaries to the manifest, replacing one whose key is lost.
func cmdRestore(args []string) {
	var path string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--identity" || a == "--state-dir":
			i++
		case a == "-y":
		case strings.HasPrefix(a, "-") || path != "":
			fatal(fmt.Errorf("unexpected argument %q", a))
		default:
			path = a
		}
	}
	if path == "" {
		fatal(errors.New("usage: snare restore <file> [--identity <file>] [-y]"))
	}
	f, err := os.Open(path)
	if err != nil {
		fatal(err)
	}
	defer f.Close()

	var ids []age.Identity
	if idPath := flagValue(args, "--identity"); idPath != "" {
		idf, err := os.Open(idPath)
		if err != nil {
			fatal(err)
		}
		ids, err = age.ParseIdentities(idf)
		idf.Close()
		if err != nil {
			fatal(fmt.Errorf("--identity: %w", err))
		}
	} else {
		pass, err := readPassphrase("Backup passphrase: ")
		var id *age.ScryptIdentity
		if err == nil {
			id, err = age.NewScryptIdentity(pass)
		}
		if err != nil {
			fatal(err)
		}
		ids = []age.Identity{id}
	}

	var src io.Reader = bufio.NewReader(f)
	if head, _ := src.(*bufio.Reader).Peek(len(armor.Header)); string(head) == armor.Header {
		src = armor.NewReader(src)
	}
	r, err := age.Decrypt(src, ids...)
	if err != nil {
		fatal(fmt.Errorf("decrypting %s: %w", path, err))
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBackup+1))
	if err == nil && len(data) > maxBackup {
		err = errors.New("backup too large")
	}
	var b backupFile
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&b); err == nil && dec.More() {
			err = errors.New("trailing data")
		}
	}
	if err == nil && (b.Config == nil || len(b.Manifest) == 0) {
		err = errors.New("backup is missing its config or manifest")
	}
	if err == nil {
		err = b.Config.Validate()
	}
	if err == nil {
		err = bait.CheckCallbackURL(b.Config.CallbackURL("x"))
	}
	var bm *manifest.Manifest
	if err == nil {
		bm, err = manifest.ParseBackup(b.Manifest)
	}
	if err != nil {
		fatal(fmt.Errorf("reading backup: %w", err))
	}

	cur, err := config.Load()
	if err != nil {
		fatal(err)
	}
	if cur != nil && cur.DeviceID != b.Config.DeviceID {
		fatal(fmt.Errorf("this machine is device %s, the backup is device %s", cur.DeviceID, b.Config.DeviceID))
	}

	webhook := "none (receiver default)"
	if u, err := url.Parse(b.Config.WebhookURL); err == nil && u.Host != "" {
		webhook = u.Host
	}
	fmt.Printf("  Device:   %s\n  Callback: %s\n  API:      %s\n  Webhook:  %s\n  Canaries: %d\n", b.Config.DeviceID, b.Config.CallbackBase, b.Config.APIBase(), webhook, len(bm.Canaries))
	for _, c := range bm.Canaries {
		fmt.Printf("    %-12s %s\n", c.Type, c.Path)
	}
	if _, err := manifest.Load(); errors.Is(err, manifest.ErrUnreadable) {
		fmt.Println("  ⚠  This machine's canary list cannot be opened and will be replaced; canaries planted after this backup are then found only by `snare scan`.")
	}
	if !hasFlag(args, "-y") {
		if !stdinIsTerminal() {
			fatal(errors.New("pass -y to restore without a terminal"))
		}
		fmt.Print("  Restore this backup? [y/N] ")
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fatal(errors.New("restore cancelled"))
		}
	}

	if cur == nil {
		prepareStateDir(args)
		if err := b.Config.Save(); err != nil {
			fatal(err)
		}
		fmt.Println("  ✓ config restored")
	}
	n, err := manifest.Restore(bm)
	if err != nil {
		fatal(err)
	}
	dir, _ := state.Dir()
	fmt.Printf("  ✓ %d canaries restored to %s. Run `snare scan` to check them on disk.\n", n, dir)
}

// readPassphrase reads a line from the terminal without echo.
func readPassphrase(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("a passphrase needs a terminal (in Git Bash, run through winpty); or use --to/--identity with an age key")
	}
	fmt.Fprint(os.Stderr, prompt)
	p, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	return string(p), err
}
