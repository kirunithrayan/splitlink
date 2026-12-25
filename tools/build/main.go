// Command build makes everything SplitLink needs into bin: the command
// line and service (splitlink.exe) and the app (splitlink-app.exe). The
// window's files are bundled by esbuild's Go library, so no build program
// is downloaded; React comes from npm as plain JavaScript:
//
//	npm ci --ignore-scripts    (once, in ui)
//	go run ./tools/build
package main

import (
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

	"github.com/evanw/esbuild/pkg/api"
	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"

	"splitlink/internal/brand"
)

func main() {
	log.SetFlags(0)
	onlyUI := flag.Bool("ui", false, "only bundle the window's files")
	preview := flag.Int("preview", 0, "serve the window with made-up data on this port, to work on its looks; nothing else is built")
	flag.Parse()
	if _, err := os.Stat("go.mod"); err != nil {
		log.Fatal("run this in SplitLink's folder")
	}
	var err error
	switch {
	case *preview != 0:
		err = serve(*preview)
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
	res := filepath.Join("cmd", "splitlink-app", "rsrc_windows_amd64.syso")
	if err := resources(res, brand.Version); err != nil {
		return err
	}
	for _, p := range []struct{ out, pkg, flags, tags string }{
		{"splitlink.exe", "./cmd/splitlink", "", ""},
		{"splitlink-app.exe", "./cmd/splitlink-app", " -H windowsgui", "production"},
	} {
		out := filepath.Join("bin", p.out)
		c := exec.Command("go", "build", "-trimpath", "-tags", p.tags, "-ldflags", "-s -w"+p.flags, "-o", out, p.pkg)
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			return fmt.Errorf("%s: %w", p.pkg, err)
		}
		fmt.Println("built", out)
	}
	return nil
}

// resources gives the app its icon, its version, and a manifest without
// which Windows would scale the window up and show old dialogs.
func resources(path, ver string) error {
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
		Identity:            winres.AssemblyIdentity{Name: "SplitLink", Version: [4]uint16{1, 0, 0, 0}},
		Description:         "SplitLink",
		Compatibility:       winres.Win10AndAbove,
		ExecutionLevel:      winres.AsInvoker,
		DPIAwareness:        winres.DPIPerMonitorV2,
		UseCommonControlsV6: true,
		LongPathAware:       true,
	})
	var vi version.Info
	vi.SetFileVersion(ver)
	vi.SetProductVersion(ver)
	for k, v := range map[string]string{version.ProductName: "SplitLink", version.FileDescription: "SplitLink", version.OriginalFilename: "splitlink-app.exe"} {
		if err := vi.Set(version.LangDefault, k, v); err != nil {
			return err
		}
	}
	rs.SetVersionInfo(vi)
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return rs.WriteObject(f, winres.ArchAMD64)
}
