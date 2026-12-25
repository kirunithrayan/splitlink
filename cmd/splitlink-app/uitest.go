//go:build windows && uitest

package main

import (
	"log/slog"
	"os"
)

// A build with the tag uitest lets a test script read and click the window
// through a port on this computer, and logs what Wails does.
// tools/build never sets the tag.
func init() {
	if name := os.Getenv("SPLITLINK_UITEST_LOG"); name != "" {
		if f, err := os.Create(name); err == nil {
			logger = slog.New(slog.NewTextHandler(f, &slog.HandlerOptions{Level: slog.LevelDebug}))
		}
	}
	if port := os.Getenv("SPLITLINK_UITEST_PORT"); port != "" {
		browserArgs = append(browserArgs, "--remote-debugging-port="+port, "--remote-debugging-address=127.0.0.1")
	}
}
