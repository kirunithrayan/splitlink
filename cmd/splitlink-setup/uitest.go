//go:build windows && uitest

package main

import (
	"errors"
	"os"
	"strings"
	"time"

	"splitlink/internal/setup"
)

// A build with the tag uitest treats the programs named in a file as
// missing, to see what setup shows then. With SPLITLINK_UITEST_PREVIEW it
// only shows its windows and does nothing. The setup that people get never
// has the tag.
func init() {
	if os.Getenv("SPLITLINK_UITEST_PREVIEW") != "" {
		preview()
		os.Exit(0)
	}
	missing := func(name string) bool {
		b, _ := os.ReadFile(os.Getenv("SPLITLINK_UITEST_MISSING"))
		return strings.Contains(string(b), name)
	}
	haveNeed = func(n setup.Need) bool { return n.Have() && !missing(n.Name) }
	haveWebView = func() bool { return setup.WebView2() != "" && !missing("WebView2") }
}

func preview() {
	haveNeed = func(setup.Need) bool { return false }
	haveWebView = func() bool { return false }
	pretend := func(title string, err error, steps ...string) {
		e := work(title, func(say func(string)) error {
			for _, s := range steps {
				say(note("%s", s))
				time.Sleep(700 * time.Millisecond)
			}
			return err
		})
		if e != nil {
			failed("installed", e)
		}
	}
	pretend("Installing SplitLink", nil, "Copied the program to C:\\Program Files\\SplitLink", "The service runs.")
	_ = webView2()
	missing, _ := needs()
	_, _ = done(missing)
	pretend("Installing SplitLink", errors.New("this is what an error looks like"), "The service runs.")
}
