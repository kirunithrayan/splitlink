// Command build makes everything SplitLink needs into bin: the command
// line and service (splitlink.exe), the app (splitlink-app.exe) and the
// setup that installs both (SplitLink-Setup.exe). The window's files are bundled by esbuild's Go library, so no build program
// is downloaded; React comes from npm as plain JavaScript:
//
//	npm ci --ignore-scripts    (once, in ui)
//	go run ./tools/build
package main

import (
	"archive/zip"
	"errors"
	"flag"
	"fmt"
	"image"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/evanw/esbuild/pkg/api"
	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"

	"splitlink/internal/brand"
	"splitlink/internal/setup"
)

func main() {
	log.SetFlags(0)
	onlyUI := flag.Bool("ui", false, "only bundle the window's files")
	preview := flag.Int("preview", 0, "serve the window with made-up data on this port, to work on its looks; nothing else is built")
	windows := flag.Bool("preview-setup", false, "show setup's windows, without doing anything")
	flag.Parse()
	if _, err := os.Stat("go.mod"); err != nil {
		log.Fatal("run this in SplitLink's folder")
	}
	var err error
	switch {
	case *preview != 0:
		err = serve(*preview)
	case *windows:
		err = showSetup()
	default:
		if err = bundle(filepath.Join("ui", "dist"), "bridge.ts", false); err == nil && !*onlyUI {
			err = programs()
		}
	}
	if err != nil {
		log.Fatal("error: ", err)
	}
}

// bundle writes index.html, app.js and app.css into dir.
func bundle(dir, bridge string, debug bool) error {
	if _, err := os.Stat("ui/node_modules/react"); err != nil {
		return errors.New("React is missing. Run once, in the ui folder: npm ci --ignore-scripts")
	}
	here, err := filepath.Abs("ui")
	if err != nil {
		return err
	}
	mode := `"production"`
	if debug {
		mode = `"development"`
	}
	r := api.Build(api.BuildOptions{
		AbsWorkingDir:       here,
		EntryPointsAdvanced: []api.EntryPoint{{InputPath: "src/main.tsx", OutputPath: "app"}, {InputPath: "src/style.css", OutputPath: "app"}},
		Bundle:              true,
		Outdir:              absolute(dir),
		Write:               true,
		Format:              api.FormatESModule,
		Target:              api.ES2023,
		JSX:                 api.JSXAutomatic,
		JSXDev:              false,
		Alias:               map[string]string{"bridge": "./src/" + bridge},
		External:            []string{"/wails/runtime.js"},
		Define:              map[string]string{"process.env.NODE_ENV": mode},
		MinifySyntax:        !debug, MinifyWhitespace: !debug, MinifyIdentifiers: !debug,
		LegalComments: api.LegalCommentsEndOfFile,
		LogLevel:      api.LogLevelWarning,
	})
	if len(r.Errors) > 0 {
		return errors.New("the window's files could not be bundled")
	}
	page, err := os.ReadFile("ui/src/index.html")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "index.html"), page, 0o644)
}

func absolute(p string) string {
	a, err := filepath.Abs(p)
	if err != nil {
		log.Fatal(err)
	}
	return a
}

// serve shows the window in a browser with ui/src/mock.ts behind it.
func serve(port int) error {
	dir, err := os.MkdirTemp("", "splitlink-preview")
	if err != nil {
		return err
	}
	http.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if err := bundle(dir, "mock.ts", true); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		http.ServeFile(w, r, filepath.Join(dir, "index.html"))
	})
	http.Handle("GET /", http.FileServer(http.Dir(dir)))
	at := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	log.Printf("the window with made-up data: http://%s/ (add ?scene=empty, off, drop, problem, missing, stopped or silent, and &theme=dark)", at)
	return http.ListenAndServe(at, nil)
}

func programs() error {
	const app, inst = "./cmd/splitlink-app", "./cmd/splitlink-setup"
	if err := resources(app, "SplitLink", "splitlink-app.exe", winres.AsInvoker); err != nil {
		return err
	}
	if err := resources(inst, "SplitLink Setup", "SplitLink-Setup.exe", winres.RequireAdministrator); err != nil {
		return err
	}
	const window = " -H windowsgui"
	if err := program("splitlink.exe", "./cmd/splitlink", "", ""); err != nil {
		return err
	}
	if err := program(setup.App, app, window, "production"); err != nil {
		return err
	}
	if err := program(setup.Remover, inst, window, ""); err != nil {
		return err
	}
	if err := licences(filepath.Join("bin", setup.Licences), "./cmd/splitlink", app, inst); err != nil {
		return err
	}
	if err := pack(filepath.Join(inst, "payload", "program.zip"), "splitlink.exe", setup.App, setup.Remover, setup.Licences); err != nil {
		return err
	}
	return program("SplitLink-Setup.exe", inst, window, "payload")
}

// showSetup starts a setup that only shows its windows. It needs no
// administrator rights.
func showSetup() error {
	const pkg = "./cmd/splitlink-setup"
	if err := resources(pkg, "SplitLink Setup", "setup-preview.exe", winres.AsInvoker); err != nil {
		return err
	}
	if err := program("setup-preview.exe", pkg, " -H windowsgui", "uitest"); err != nil {
		return err
	}
	c := exec.Command(filepath.Join("bin", "setup-preview.exe"))
	c.Env = append(os.Environ(), "SPLITLINK_UITEST_PREVIEW=1")
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	return c.Run()
}

func program(name, pkg, flags, tags string) error {
	out := filepath.Join("bin", name)
	c := exec.Command("go", "build", "-trimpath", "-tags", tags, "-ldflags", "-s -w"+flags, "-o", out, pkg)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s: %w", pkg, err)
	}
	fmt.Println("built", out)
	return nil
}

// pack puts files from bin into the zip file that setup carries.
func pack(to string, names ...string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	f, err := os.Create(to)
	if err != nil {
		return err
	}
	defer f.Close()
	z := zip.NewWriter(f)
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join("bin", n))
		if err != nil {
			return err
		}
		w, err := z.Create(n)
		if err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	if err := z.Close(); err != nil {
		return err
	}
	return f.Close()
}

// licences collects the licences of everything the programs contain: their
// authors ask for that.
func licences(to string, pkgs ...string) error {
	c := exec.Command("go", append([]string{"list", "-tags", "production", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}{{end}}{{end}}"}, pkgs...)...)
	c.Stderr = os.Stderr
	list, err := c.Output()
	if err != nil {
		return err
	}
	mods := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(list), "\r", "")), "\n")
	slices.Sort(mods)
	mods = append([]string{"Go " + runtime.Version() + "\t" + runtime.GOROOT()}, slices.Compact(mods)...)
	for _, js := range []string{"react", "react-dom", "scheduler"} {
		mods = append(mods, js+"\t"+filepath.Join("ui", "node_modules", js))
	}
	var b strings.Builder
	b.WriteString("SplitLink contains the following work of others. ProxiFyre, Windows Packet Filter\nand WebView2 are not part of it; they have their own setups and licences.\n")
	for _, m := range mods {
		name, dir, ok := strings.Cut(m, "\t")
		if !ok {
			continue
		}
		text, err := os.ReadFile(filepath.Join(dir, "LICENSE"))
		if err != nil {
			return fmt.Errorf("the licence of %s: %w", name, err)
		}
		fmt.Fprintf(&b, "\n%s\n%s\n\n%s\n", strings.Repeat("=", 78), name, strings.TrimSpace(string(text)))
	}
	return os.WriteFile(to, []byte(strings.ReplaceAll(strings.ReplaceAll(b.String(), "\r", ""), "\n", "\r\n")), 0o644)
}

// resources gives a program its icon, its version, and a manifest without
// which Windows would scale the window up and show old dialogs. The
// manifest also says whether Windows asks for administrator rights first.
func resources(pkg, title, name string, level winres.ExecutionLevel) error {
	const ver = brand.Version
	var rs winres.ResourceSet
	var sizes []image.Image
	for _, s := range []int{16, 20, 24, 32, 40, 48, 64, 256} {
		sizes = append(sizes, brand.Draw(s, brand.On))
	}
	icon, err := winres.NewIconFromImages(sizes)
	if err != nil {
		return err
	}
	if err := rs.SetIcon(winres.ID(1), icon); err != nil {
		return err
	}
	rs.SetManifest(winres.AppManifest{
		Identity:            winres.AssemblyIdentity{Name: strings.ReplaceAll(title, " ", "."), Version: [4]uint16{1, 0, 0, 0}},
		Description:         title,
		Compatibility:       winres.Win10AndAbove,
		ExecutionLevel:      level,
		DPIAwareness:        winres.DPIPerMonitorV2,
		UseCommonControlsV6: true,
		LongPathAware:       true,
	})
	var vi version.Info
	vi.SetFileVersion(ver)
	vi.SetProductVersion(ver)
	for k, v := range map[string]string{version.ProductName: "SplitLink", version.FileDescription: title, version.OriginalFilename: name} {
		if err := vi.Set(version.LangDefault, k, v); err != nil {
			return err
		}
	}
	rs.SetVersionInfo(vi)
	f, err := os.Create(filepath.Join(pkg, "rsrc_windows_amd64.syso"))
	if err != nil {
		return err
	}
	defer f.Close()
	return rs.WriteObject(f, winres.ArchAMD64)
}
