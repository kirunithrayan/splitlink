//go:build windows

package setup

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// TestForgetKeys removes the app's entries from a made-up user's registry
// and leaves everyone else's.
func TestForgetKeys(t *testing.T) {
	const at = `Software\SplitLinkUnitTest`
	hive, _, err := registry.CreateKey(registry.CURRENT_USER, at, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		hive.Close()
		if err := deleteTree(registry.CURRENT_USER, at); err != nil {
			t.Error(err)
		}
	})
	const app = `C:\Program Files\SplitLink\splitlink-app.exe`
	const win = `Software\Microsoft\Windows\CurrentVersion\`
	set := func(key, name, value string) {
		t.Helper()
		k, _, err := registry.CreateKey(hive, key, registry.SET_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		defer k.Close()
		if err := k.SetStringValue(name, value); err != nil {
			t.Fatal(err)
		}
	}
	has := func(key, name string) bool {
		k, err := registry.OpenKey(hive, key, registry.QUERY_VALUE)
		if err != nil {
			return false
		}
		defer k.Close()
		_, _, err = k.GetStringValue(name)
		return err == nil
	}
	mine := [][2]string{
		{win + "Run", "SplitLink"}, {win + `Explorer\StartupApproved\Run`, "SplitLink"},
		{`Software\Classes\AppUserModelId\SplitLink`, "DisplayName"}, {`Software\SplitLink`, "x"}, {`Software\SplitLink\Deep\Deeper`, "x"},
		{win + `Notifications\Settings\SplitLink`, "x"}, {`Software\Classes\CLSID\{1}\LocalServer32`, ""}, {`Software\Classes\CLSID\{2}\LocalServer32`, ""},
	}
	others := [][2]string{
		{win + "Run", "Other"}, {win + `Explorer\StartupApproved\Run`, "SplitLinkTest"},
		{`Software\Classes\AppUserModelId\SplitLinkTest`, "DisplayName"}, {`Software\SplitLinkTest`, "x"},
		{win + `Notifications\Settings\Other`, "x"}, {`Software\Classes\CLSID\{3}\LocalServer32`, ""},
	}
	for _, e := range append(mine, others...) {
		set(e[0], e[1], "x")
	}
	set(`Software\Classes\CLSID\{1}\LocalServer32`, "", app)
	set(`Software\Classes\CLSID\{2}\LocalServer32`, "", `"`+strings.ToUpper(app)+`" -Embedding`)
	set(`Software\Classes\CLSID\{3}\LocalServer32`, "", `C:\Program Files\SplitLinkTest\splitlink-app.exe`)
	for range 2 { // the second time there is nothing left to do
		if err := forgetKeys(hive, "SplitLink", app); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range mine {
		if has(e[0], e[1]) {
			t.Errorf("%s, value %q, is still there", e[0], e[1])
		}
	}
	for _, e := range others {
		if !has(e[0], e[1]) {
			t.Errorf("%s, value %q, was somebody else's", e[0], e[1])
		}
	}
}

func TestShortcut(t *testing.T) {
	at, program := filepath.Join(t.TempDir(), "Ein Käfer.lnk"), filepath.Join(t.TempDir(), "a program.exe")
	if err := os.WriteFile(program, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeShortcut(at, program, "--instance SplitLinkTest", "About it"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(at)
	if err != nil {
		t.Fatal(err)
	}
	wide := func(s string) string {
		var out strings.Builder
		for _, c := range windows.StringToUTF16(s)[:len(s)] {
			out.WriteByte(byte(c))
			out.WriteByte(byte(c >> 8))
		}
		return out.String()
	}
	for _, s := range []string{"a program.exe", "--instance SplitLinkTest", "About it"} {
		if !strings.Contains(string(b), wide(s)) {
			t.Errorf("the shortcut does not contain %q", s)
		}
	}
}

// signedFile is a program of Microsoft's with its signature inside.
func signedFile(t *testing.T) string {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(os.Getenv("ProgramFiles(x86)"), `Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe`))
	if len(files) == 0 {
		t.Skip("no signed program to test with")
	}
	return files[0]
}

// TestFetchSigned only accepts Microsoft's own, unchanged program.
func TestFetchSigned(t *testing.T) {
	good, err := os.ReadFile(signedFile(t))
	if err != nil {
		t.Fatal(err)
	}
	changed := append([]byte(nil), good...)
	changed[len(changed)/3] ^= 1
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	unsigned, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string][]byte{"/good": good, "/changed": changed, "/unsigned": unsigned, "/text": []byte("<html>sign in to this WiFi</html>")}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := answers[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	defer srv.Close()
	for _, c := range []struct{ path, by, want string }{
		{"/good", "Microsoft Corporation", ""}, {"/good", "Someone Else", "signed by"}, {"/changed", "Microsoft Corporation", "no valid signature"},
		{"/unsigned", "Microsoft Corporation", "no valid signature"}, {"/text", "Microsoft Corporation", "no valid signature"}, {"/missing", "Microsoft Corporation", "404"},
	} {
		file := filepath.Join(t.TempDir(), "x.exe")
		err := fetchSigned(context.Background(), srv.URL+c.path, file, c.by)
		if got := fmt.Sprint(err); (c.want == "") != (err == nil) || !strings.Contains(got, c.want) && c.want != "" {
			t.Errorf("%s by %s: %v, want %q", c.path, c.by, err, c.want)
		}
	}
}

func TestOpenPageRefuses(t *testing.T) {
	for _, u := range []string{"http://example.com", "file:///c:/x", `https://x" /select,c:\`, "calc.exe", ""} {
		if err := OpenPage(u); err == nil {
			t.Errorf("%q was opened", u)
		}
	}
	for _, n := range Needs {
		if !strings.HasPrefix(n.Page, "https://github.com/wiresock/") || !strings.HasSuffix(n.File, ".msi") {
			t.Errorf("%+v is not an official page", n)
		}
	}
}
