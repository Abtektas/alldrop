package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// AllDrop replaces itself with a newer release when the owner asks for it.
//
// An update runs on the computers of people who cannot judge it, so where it
// comes from is not enough. Each release has a file update.txt with its version
// and the SHA-256 of every program, signed with a key that is not on GitHub (see
// sign.sh). Only versions newer than this one are accepted, so that nobody can
// bring back an old one with a known hole.

// Variables, so that tests can set them.
var (
	releases = "https://github.com/Abtektas/alldrop/releases"
	// updateKey is the public key, as in the second field of an SSH .pub file.
	// Without it, AllDrop does not look for updates.
	updateKey = "AAAAC3NzaC1lZDI1NTE5AAAAILI+RoGbmLia5YBeMxN6qYyOeURaXgSTp2WbDCuOef9e"
)

const (
	updateFile    = "update.txt"
	updateContext = "alldrop-update" // the signature's namespace
	maxProgram    = 200 << 20
	updateDir     = ".alldrop-update-" // beside the program, while an update runs
	// justUpdated tells the new version that it replaces a running one.
	justUpdated = "ALLDROP_UPDATED"
)

type update struct {
	version string
	sums    map[string]string // SHA-256 by file name
}

// parseVersion reads "v1.2.3".
func parseVersion(s string) (v [3]int, ok bool) {
	parts := strings.Split(strings.TrimPrefix(s, "v"), ".")
	if len(parts) != 3 || !strings.HasPrefix(s, "v") {
		return v, false
	}
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 31)
		if err != nil {
			return v, false
		}
		v[i] = int(n)
	}
	return v, true
}

// newer reports whether version a comes after b. A test build has no place in
// this order.
func newer(a, b string) bool {
	x, okA := parseVersion(a)
	y, okB := parseVersion(b)
	if !okA || !okB {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

// readUpdate checks the signature that "ssh-keygen -Y sign" put at the end.
func readUpdate(text, key string) (*update, error) {
	bad := errors.New("the update is not signed by AllDrop's maker")
	body, armored, _ := strings.Cut(text, "-----BEGIN SSH SIGNATURE-----")
	armored, _, _ = strings.Cut(armored, "-----END SSH SIGNATURE-----")
	sig, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(armored), ""))
	if err != nil || len(sig) < ed25519.SignatureSize {
		return nil, bad
	}
	public, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(public) < ed25519.PublicKeySize {
		return nil, bad
	}
	// The key and the kind of signature are fixed, so nothing else in the
	// signature's envelope matters. What was signed is in OpenSSH's PROTOCOL.sshsig.
	hash := sha512.Sum512([]byte(body))
	signed := []byte("SSHSIG")
	for _, part := range []string{updateContext, "", "sha512", string(hash[:])} {
		signed = binary.BigEndian.AppendUint32(signed, uint32(len(part)))
		signed = append(signed, part...)
	}
	if !ed25519.Verify(public[len(public)-ed25519.PublicKeySize:], signed, sig[len(sig)-ed25519.SignatureSize:]) {
		return nil, bad
	}

	lines := strings.Split(strings.TrimSpace(body), "\n")
	u := &update{version: lines[0], sums: map[string]string{}}
	if _, ok := parseVersion(u.version); !ok {
		return nil, errors.New("the update has no version")
	}
	for _, line := range lines[1:] {
		if f := strings.Fields(line); len(f) == 2 {
			u.sums[f[1]] = f[0]
		}
	}
	return u, nil
}

func fetch(ctx context.Context, link string) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, "GET", link, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("the download page answers: %s", res.Status)
	}
	return res, nil
}

func canUpdate() bool {
	_, ok := parseVersion(version)
	return ok && updateKey != ""
}

// findUpdate returns nil if this version is the newest.
func findUpdate(ctx context.Context) (*update, error) {
	if !canUpdate() {
		return nil, errors.New("this AllDrop cannot update itself")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := fetch(ctx, releases+"/latest/download/"+updateFile)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	text, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	u, err := readUpdate(string(text), updateKey)
	if err != nil || !newer(u.version, version) {
		return nil, err
	}
	return u, nil
}

// thisProgram returns what an update replaces: the program's file, or the whole
// app on a Mac.
func thisProgram() (string, error) {
	path, err := os.Executable()
	if err == nil {
		path, err = filepath.EvalSymlinks(path)
	}
	if err != nil {
		return "", err
	}
	if app, ok := appOf(path); ok {
		// macOS can run a download from a hidden folder that nobody can change.
		if strings.Contains(app, "/AppTranslocation/") {
			return installed(), nil
		}
		return app, nil
	}
	return path, nil
}

// appOf returns the Mac app that a program is in.
func appOf(path string) (string, bool) {
	app, _, ok := strings.Cut(path, "/Contents/MacOS/")
	return app, ok && strings.HasSuffix(app, ".app")
}

// programIn returns the file to start.
func programIn(target string) string {
	if strings.HasSuffix(target, ".app") {
		return filepath.Join(target, "Contents", "MacOS", "alldrop")
	}
	return target
}

// releaseName is the name of this computer's file in a release; see build.sh.
func releaseName(target string) string {
	if strings.HasSuffix(target, ".app") {
		return "AllDrop-mac.zip"
	}
	system, arch, end := runtime.GOOS, runtime.GOARCH, ""
	switch system {
	case "darwin":
		system = "macos"
	case "windows":
		end = ".exe"
	}
	if arch == "amd64" {
		arch = "x64"
	}
	return "alldrop-" + system + "-" + arch + end
}

// versionOf asks a program for its version, which also shows that it can run.
func versionOf(program string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // a virus scanner may look first
	defer cancel()
	out, _ := exec.CommandContext(ctx, program, "-version").Output()
	v, _ := strings.CutPrefix(strings.TrimSpace(string(out)), "alldrop ")
	return v
}

// install puts the new version in the place of target. If anything fails, the
// old one stays. The returned function brings it back later.
func (u *update) install(ctx context.Context, target string, progress func(percent int)) (undo func(), err error) {
	name := releaseName(target)
	sum := u.sums[name]
	if sum == "" {
		return nil, errors.New("the new version has no program for this computer")
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return nil, err
	}
	// In the same folder, because only there is a move one single step.
	dir, err := os.MkdirTemp(filepath.Dir(target), updateDir+"*")
	if err != nil {
		return nil, err
	}
	installed := false
	defer func() {
		if !installed {
			os.RemoveAll(dir)
		}
	}()

	fresh := filepath.Join(dir, name)
	if err := download(ctx, releases+"/download/"+url.PathEscape(u.version)+"/"+name, fresh, sum, progress); err != nil {
		return nil, err
	}
	if strings.HasSuffix(name, ".zip") {
		if out, err := exec.Command("/usr/bin/ditto", "-x", "-k", fresh, dir).CombinedOutput(); err != nil {
			return nil, fmt.Errorf("%w: %s", err, out)
		}
		fresh = filepath.Join(dir, "AllDrop.app")
	}
	if v := versionOf(programIn(fresh)); v != u.version {
		return nil, errors.New("the new version does not run on this computer")
	}

	// Windows cannot delete or overwrite a running program, but can move it.
	old := filepath.Join(dir, "old")
	hadOld := exists(target)
	if hadOld {
		if err := os.Rename(target, old); err != nil {
			return nil, err
		}
	}
	undo = func() {
		os.Rename(target, fresh)
		if !hadOld || os.Rename(old, target) == nil {
			os.RemoveAll(dir)
		}
	}
	installed = true // from here on, dir may hold the only copy of the old version
	if err := os.Rename(fresh, target); err != nil {
		undo()
		return nil, err
	}
	return undo, nil
}

func download(ctx context.Context, link, to, sum string, progress func(percent int)) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	r, err := fetch(ctx, link)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	hash := sha256.New()
	var got int64
	last := -1
	for buf := make([]byte, 64<<10); err == nil; {
		var k int
		k, err = r.Body.Read(buf)
		hash.Write(buf[:k])
		if _, e := out.Write(buf[:k]); e != nil {
			err = e
		}
		if got += int64(k); got > maxProgram {
			err = errors.New("the new version is too large")
		}
		if percent := int(100 * got / max(r.ContentLength, got, 1)); percent != last && r.ContentLength > 0 {
			last = percent
			progress(percent)
		}
	}
	if err == io.EOF {
		err = nil
	}
	if err = errors.Join(err, out.Close()); err != nil {
		return err
	}
	if hex.EncodeToString(hash.Sum(nil)) != sum {
		return errors.New("the download is damaged")
	}
	return nil
}

// removeOldVersion deletes what an update left behind. On Windows, the old
// version may need a moment to end.
func removeOldVersion() {
	target, err := thisProgram()
	if err != nil {
		return
	}
	entries, _ := os.ReadDir(filepath.Dir(target))
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), updateDir) || !e.IsDir() {
			continue
		}
		for range 10 {
			if os.RemoveAll(filepath.Join(filepath.Dir(target), e.Name())) == nil {
				break
			}
			time.Sleep(time.Second)
		}
	}
}

// restartArgs repeats this run's options, but not what was only for one time.
func restartArgs() (args []string) {
	flag.Visit(func(f *flag.Flag) {
		if f.Name != "background" && f.Name != "to" {
			args = append(args, "-"+f.Name+"="+f.Value.String())
		}
	})
	return args
}

// become starts another program in the place of this one, and returns only if
// that fails. Where possible it takes over the process, so that a terminal or
// the system's autostart does not notice.
func become(program string, args []string, env ...string) error {
	env = append(os.Environ(), env...)
	if runtime.GOOS != "windows" {
		return syscall.Exec(program, append([]string{program}, args...), env)
	}
	cmd := exec.Command(program, args...)
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil
}

// preferNewerCopy continues as the copy that the shortcuts start, if that one is
// newer. Someone may still open an old download after an update.
func preferNewerCopy() {
	if copyIsNewer() {
		become(programIn(installed()), os.Args[1:])
	}
}

func copyIsNewer() bool {
	to := installed()
	if _, ok := parseVersion(version); !ok || to == "" || !exists(to) || runsFrom(to) {
		return false
	}
	return newer(versionOf(programIn(to)), version)
}

// isOlder reports whether a running AllDrop is older than this program. The
// first versions did not tell their version.
func (i instance) isOlder() bool {
	_, ok := parseVersion(version)
	return ok && (i.Version == "" || newer(version, i.Version))
}

// retire ends an older AllDrop of this user, as its own page would.
func (i instance) retire(port int, keys *store) error {
	c := http.Client{Timeout: 5 * time.Second}
	post := func(path, key, body string) (string, error) {
		r, err := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/local/%s", port, path), strings.NewReader(body))
		if err != nil {
			return "", err
		}
		r.Header.Set("X-Key", key)
		res, err := c.Do(r)
		if err != nil {
			return "", err
		}
		defer res.Body.Close()
		if res.StatusCode >= 300 {
			return "", errors.New(res.Status)
		}
		text, err := io.ReadAll(io.LimitReader(res.Body, 256))
		return string(text), err
	}
	key, err := post("open", "", keys.ticket(i.Run))
	if err == nil {
		_, err = post("quit", key, "")
	}
	return err
}

// serveUpdate answers "check" with the version that is available, or "". With
// "install" it installs that version, reports the progress line by line, and
// starts it.
func (n *node) serveUpdate(w http.ResponseWriter, r *http.Request) {
	how, _ := io.ReadAll(r.Body)
	if string(how) != "install" {
		u, err := findUpdate(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		found := struct {
			Version string `json:"version"`
		}{}
		if u != nil {
			found.Version = u.version
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(found)
		return
	}
	if !n.updating.TryLock() {
		http.Error(w, "an update is running already", http.StatusConflict)
		return
	}
	defer n.updating.Unlock()
	say := func(text any) {
		fmt.Fprintln(w, text)
		http.NewResponseController(w).Flush()
	}
	target, err := thisProgram()
	var u *update
	if err == nil {
		u, err = findUpdate(r.Context())
	}
	if err == nil && u == nil {
		err = errors.New("this is the newest version")
	}
	var undo func()
	if err == nil {
		undo, err = u.install(r.Context(), target, func(percent int) { say(percent) })
	}
	if err != nil {
		say("error " + err.Error())
		return
	}
	for n.sendingFiles() { // for other computers; this one's page checks its own
		time.Sleep(500 * time.Millisecond)
	}
	say("ok")
	time.Sleep(300 * time.Millisecond) // let the page read it
	if err := n.restart(programIn(target)); err != nil {
		undo()
		notify("The new version did not start: " + err.Error())
	}
}

func (n *node) sendingFiles() bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.hub != nil && n.hub.sending()
}
