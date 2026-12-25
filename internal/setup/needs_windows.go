//go:build windows

package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"splitlink/internal/redirect"
	"splitlink/internal/service"
)

// Need is a program SplitLink works with but does not include: the driver's
// licence does not allow it, and ProxiFyre has its own setup.
type Need struct {
	Name, Version string // as tested
	File          string // on the page
	Page          string // the maker's release page
	service       string // it adds this one
	listed        string // its name in Windows' list of apps starts like this
}

// Needs lists them in the order in which to install them.
var Needs = []Need{
	{"Windows Packet Filter", "3.6.2", "Windows.Packet.Filter.3.6.2.1.x64.msi",
		"https://github.com/wiresock/ndisapi/releases/tag/v3.6.2", "ndisrd", "Windows Packet Filter"},
	{"ProxiFyre", "2.11.0", "ProxiFyre-2.11.0-win-x64.msi",
		"https://github.com/wiresock/proxifyre/releases/tag/v2.11.0", redirect.ServiceName, "ProxiFyre"},
}

// Have reports whether it is installed.
func (n Need) Have() bool { return hasService(n.service) }

func hasService(name string) bool {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(m)
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	s, err := windows.OpenService(m, p, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	windows.CloseServiceHandle(s)
	return true
}

// Removable reports whether Windows can remove it.
func (n Need) Removable() bool { return n.product() != "" }

// product finds a program's id in Windows' list of apps, which is what
// Windows Installer removes it by.
func (n Need) product() string {
	const list = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, list, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return ""
	}
	defer k.Close()
	ids, _ := k.ReadSubKeyNames(-1)
	for _, id := range ids {
		if _, err := windows.GUIDFromString(id); err != nil {
			continue
		}
		p, err := registry.OpenKey(k, id, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		name, _, _ := p.GetStringValue("DisplayName")
		p.Close()
		if strings.HasPrefix(name, n.listed) {
			return id
		}
	}
	return ""
}

// Remove removes it with Windows Installer, which shows its progress.
// restart is true if Windows has to be restarted to finish.
func (n Need) Remove() (restart bool, err error) {
	id := n.product()
	if id == "" {
		return false, fmt.Errorf("%s is not in Windows' list of installed apps", n.Name)
	}
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return false, err
	}
	err = exec.Command(filepath.Join(sys, "msiexec.exe"), "/x", id, "/passive", "/norestart").Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == int(windows.ERROR_SUCCESS_REBOOT_REQUIRED) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("Windows could not remove %s: %w", n.Name, err)
	}
	return false, nil
}

// ---- WebView2, which draws the window ----

// WebView2Page says what WebView2 is.
const WebView2Page = "https://developer.microsoft.com/microsoft-edge/webview2/"

// Microsoft's link to the small program that installs WebView2.
const webView2Setup = "https://go.microsoft.com/fwlink/p/?LinkId=2124703"

const webView2Client = `Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}`

// WebView2 returns the installed version, or "". Windows 11 comes with it.
func WebView2() string {
	for _, at := range []struct {
		root registry.Key
		key  string
	}{{registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\` + webView2Client}, {registry.CURRENT_USER, `Software\` + webView2Client}} {
		k, err := registry.OpenKey(at.root, at.key, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, _ := k.GetStringValue("pv")
		k.Close()
		if v != "" && v != "0.0.0.0" {
			return v
		}
	}
	return ""
}

// GetWebView2 downloads Microsoft's setup and runs it. The file goes to the
// program's folder, where only administrators can change it, and only runs
// if Microsoft signed it.
func GetWebView2(ctx context.Context, i service.Instance) error {
	file := filepath.Join(i.ProgramDir(), "MicrosoftEdgeWebview2Setup.exe")
	defer os.Remove(file)
	if err := fetchSigned(ctx, webView2Setup, file, "Microsoft Corporation"); err != nil {
		return err
	}
	if err := exec.CommandContext(ctx, file, "/silent", "/install").Run(); err != nil {
		return fmt.Errorf("Microsoft's setup did not work: %w", err)
	}
	if WebView2() == "" {
		return errors.New("WebView2 is still missing")
	}
	return nil
}

func fetchSigned(ctx context.Context, url, file, by string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	q, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	r, err := http.DefaultClient.Do(q)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return fmt.Errorf("the download answered %s", r.Status)
	}
	const most = 64 << 20
	b, err := io.ReadAll(io.LimitReader(r.Body, most+1))
	if err != nil {
		return err
	}
	if len(b) > most {
		return errors.New("the download is far too big")
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return err
	}
	who, err := signer(file)
	if err != nil {
		return fmt.Errorf("the download has no valid signature, so it was not started: %w", err)
	}
	if who != by {
		return fmt.Errorf("the download was signed by %q and not by %s, so it was not started", who, by)
	}
	return nil
}

// signer checks a program's signature and returns who signed it.
func signer(file string) (string, error) {
	p, err := windows.UTF16PtrFromString(file)
	if err != nil {
		return "", err
	}
	info := windows.WinTrustFileInfo{FilePath: p}
	info.Size = uint32(unsafe.Sizeof(info))
	d := windows.WinTrustData{UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice: windows.WTD_CHOICE_FILE, FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&info), StateAction: windows.WTD_STATEACTION_VERIFY}
	d.Size = uint32(unsafe.Sizeof(d))
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &d)
	defer func() {
		d.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &d)
	}()
	if err != nil {
		return "", err
	}
	dll := windows.NewLazySystemDLL("wintrust.dll")
	data, _, _ := dll.NewProc("WTHelperProvDataFromStateData").Call(uintptr(d.StateData))
	if data == 0 {
		return "", errors.New("Windows does not say who signed it")
	}
	sgnr, _, _ := dll.NewProc("WTHelperGetProvSignerFromChain").Call(data, 0, 0, 0)
	if sgnr == 0 {
		return "", errors.New("Windows does not say who signed it")
	}
	cert, _, _ := dll.NewProc("WTHelperGetProvCertFromChain").Call(sgnr, 0)
	if cert == 0 {
		return "", errors.New("Windows does not say who signed it")
	}
	// CRYPT_PROVIDER_CERT starts like this.
	c := *(**struct {
		size uint32
		cert *windows.CertContext
	})(unsafe.Pointer(&cert))
	var name [256]uint16
	windows.CertGetNameString(c.cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &name[0], uint32(len(name)))
	return windows.UTF16ToString(name[:]), nil
}
