package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// signer makes a key and returns its public part and a way to sign as sign.sh does.
func signer(t *testing.T) (public string, sign func(body, context string) string) {
	key := filepath.Join(t.TempDir(), "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("no ssh-keygen: ", err, string(out))
		}
		t.Skip("no ssh-keygen: ", err, string(out))
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(pub))[1], func(body, context string) string {
		cmd := exec.Command("ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", context)
		cmd.Stdin = strings.NewReader(body)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		return body + string(out)
	}
}

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.10.0", "v0.9.0", true}, {"v0.9.0", "v0.10.0", false}, {"v1.0.0", "v0.99.99", true}, {"v0.9.1", "v0.9.0", true},
		{"v0.9.0", "v0.9.0", false}, {"v1.0.0", "dev", false}, {"dev", "v1.0.0", false}, {"1.0.0", "v0.1.0", false},
		{"v1.0", "v0.1.0", false}, {"v1.0.-1", "v0.1.0", false}, {"", "", false},
	} {
		if newer(c.a, c.b) != c.want {
			t.Errorf("newer(%q, %q) is not %v", c.a, c.b, c.want)
		}
	}
}

func TestUpdateSignature(t *testing.T) {
	public, sign := signer(t)
	other, _ := signer(t)
	body := "v9.0.0\nabc  alldrop-linux-x64\ndef  AllDrop-mac.zip\n"
	good := sign(body, updateContext)
	u, err := readUpdate(good, public)
	if err != nil || u.version != "v9.0.0" || u.sums["AllDrop-mac.zip"] != "def" || len(u.sums) != 2 {
		t.Fatal(u, err)
	}
	for name, c := range map[string][2]string{
		"changed text":    {strings.Replace(good, "abc", "abd", 1), public},
		"changed version": {strings.Replace(good, "v9", "v8", 1), public},
		"other key":       {good, other},
		"other purpose":   {sign(body, "file"), public},
		"no signature":    {body, public},
		"no key":          {good, ""},
		"no version":      {sign("abc  x\n", updateContext), public},
		"empty":           {"", public},
	} {
		if _, err := readUpdate(c[0], c[1]); err == nil {
			t.Error("accepted: ", name)
		}
	}
}

// buildVersion builds AllDrop as a release would, with another server and key.
func buildVersion(t *testing.T, v, releases, key string) string {
	to := filepath.Join(t.TempDir(), "alldrop.exe")
	flags := fmt.Sprintf("-X main.version=%s -X main.releases=%s -X main.updateKey=%s", v, releases, key)
	if out, err := exec.Command("go", "build", "-ldflags", flags, "-o", to, ".").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	return to
}

// An update replaces the program only if everything about the new one is right.
func TestUpdate(t *testing.T) {
	public, sign := signer(t)
	files := map[string][]byte{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if data, ok := files[r.URL.Path]; ok {
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			w.Write(data)
			return
		}
		http.NotFound(w, r)
	}))
	defer s.Close()
	oldVersion, oldReleases, oldKey := version, releases, updateKey
	defer func() { version, releases, updateKey = oldVersion, oldReleases, oldKey }()
	version, releases, updateKey = "v1.0.0", s.URL, public

	program, err := os.ReadFile(buildVersion(t, "v1.1.0", s.URL, public))
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "My AllDrop.exe")
	name := releaseName(target)
	publish := func(v string, data []byte) {
		files["/latest/download/update.txt"] = []byte(sign(fmt.Sprintf("%s\n%x  %s\n", v, sha256.Sum256(data), name), updateContext))
		files["/download/"+v+"/"+name] = data
	}
	content := func() string {
		data, err := os.ReadFile(target)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	os.WriteFile(target, []byte("old"), 0o755)
	ctx := context.Background()

	for _, v := range []string{"v1.0.0", "v0.9.0"} {
		publish(v, program)
		if u, err := findUpdate(ctx); u != nil || err != nil {
			t.Error("offered ", v, u, err)
		}
	}
	quiet := func(int) {}
	fails := func(what string) {
		t.Helper()
		u, err := findUpdate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := u.install(ctx, target, quiet); err == nil || content() != "old" {
			t.Error("installed: ", what, err)
		}
		if left, _ := os.ReadDir(filepath.Dir(target)); len(left) != 1 {
			t.Error("left behind: ", left)
		}
	}
	publish("v1.1.0", program)
	files["/download/v1.1.0/"+name] = append([]byte{}, program[1:]...)
	fails("a changed program")
	publish("v1.1.0", []byte("no program"))
	fails("a program that does not run")
	publish("v1.2.0", program)
	fails("a program of another version")

	publish("v1.1.0", program)
	u, err := findUpdate(ctx)
	if err != nil || u == nil {
		t.Fatal(u, err)
	}
	last := 0
	undo, err := u.install(ctx, target, func(p int) { last = p })
	if err != nil || versionOf(target) != "v1.1.0" || last != 100 {
		t.Fatal(err, versionOf(target), last)
	}
	undo()
	if left, _ := os.ReadDir(filepath.Dir(target)); content() != "old" || len(left) != 1 {
		t.Error("the old version did not come back")
	}
}

// Only the owner's page can update, and other computers' files go first.
func TestUpdateRequest(t *testing.T) {
	n := testNode(t, "A")
	addr, _ := start(t, n)
	if c, _ := request(t, "POST", "http://"+addr+"/local/update", "install", "X-Key", "wrong"); c != 403 {
		t.Error("anyone can update: ", c)
	}
	n.restart = func(string) error { t.Error("restarted without an update"); return nil }
	if c, body := request(t, "POST", "http://"+addr+"/local/update", "install", "X-Key", n.ownerKey); c != 200 || !strings.HasPrefix(body, "error ") {
		t.Error("a test build updates: ", c, body)
	}
}

// The whole way, with real programs: a new download ends an older AllDrop that
// runs, and an update from the page continues on the same port.
func TestUpdateRunningProgram(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	public, sign := signer(t)
	files := map[string][]byte{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(files[r.URL.Path]) }))
	defer s.Close()
	home := t.TempDir()
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "AppData", "LocalAppData"} {
		t.Setenv(k, home)
	}
	const port = 37391
	keys := openStore(configPath("keys.json"))
	run := func(program string) *exec.Cmd {
		cmd := exec.Command(program, "-no-open", fmt.Sprint("-port=", port))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		go cmd.Wait()
		t.Cleanup(func() { cmd.Process.Kill() })
		return cmd
	}
	wait := func(v string) instance {
		for range 150 {
			if i := runsHere(port, keys); i.Version == v {
				return i
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatal(v, " does not run")
		return instance{}
	}

	run(buildVersion(t, "v1.0.0", s.URL, public))
	wait("v1.0.0")
	program := buildVersion(t, "v1.1.0", s.URL, public)
	run(program)
	i := wait("v1.1.0")
	// At the end, stop the last one: on Windows it is not our child.
	t.Cleanup(func() { runsHere(port, keys).retire(port, keys) })

	data, _ := os.ReadFile(buildVersion(t, "v1.2.0", s.URL, public))
	name := releaseName(program)
	files["/latest/download/update.txt"] = []byte(sign(fmt.Sprintf("v1.2.0\n%x  %s\n", sha256.Sum256(data), name), updateContext))
	files["/download/v1.2.0/"+name] = data
	base := fmt.Sprintf("http://127.0.0.1:%d/local/", port)
	_, key := request(t, "POST", base+"open", keys.ticket(i.Run))
	if c, body := request(t, "POST", base+"update", "check", "X-Key", key); c != 200 || !strings.Contains(body, `"v1.2.0"`) {
		t.Fatal(c, body)
	}
	req, _ := http.NewRequest("POST", base+"update", strings.NewReader("install"))
	req.Header.Set("X-Key", key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body) // the restart may cut the end
	res.Body.Close()
	if !strings.HasSuffix(string(body), "ok\n") {
		t.Fatalf("%q", body)
	}
	wait("v1.2.0")
	for range 50 {
		if left, _ := os.ReadDir(filepath.Dir(program)); len(left) == 1 {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Error("the old version was not removed")
}
