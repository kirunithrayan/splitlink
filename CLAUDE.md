# SplitLink

An installable Windows 11 desktop app that routes any app the user chooses
through any connected network, and switches it live at any time. Go (module
`splitlink`), later Wails (Go + React) for the desktop app.

## Hard rules (from the user; never relax them)

- PROTECTED apps (games with anti-cheat) are never injected into, hooked or
  proxied. They only follow the default network. To move one, offer "Change
  default network" and warn that it also moves every unlisted app and may
  disconnect a running match.
- Ship an editable protected list, warn when an anti-cheat is found in a game's
  folder, let the user mark any app protected, and say in the UI that
  detection isn't perfect.
- If a network blocks an app, report it. No bypass, tunnel or obfuscation.
- Save original network settings before changing them. Restore them on Stop,
  on service stop, on uninstall, and on next start after a crash.
- Ask before installing any driver or downloading any binary. Use official
  release pages only and show the URL.
- Do not claim something works unless it was run and the result seen.
- Never hardcode apps. Discord, browsers and Rocket League are test cases only.
- No Claude co-author or contributor lines in commits or PRs.

## Routing model

- One network is the DEFAULT; apps without a rule use it through normal
  Windows routing, untouched. The default can change at any time.
- A rule is app -> network, app -> default, or app -> Block, plus what to do
  when its network drops: block (default) or fall back to the default network,
  never silently.
- Each managed app has its own fixed SOCKS5 port on 127.0.0.1 and keeps it on
  every route, including the default. The proxy holds a live map
  port -> route; switching changes only that map and never reloads the
  redirector. Only adding or removing a managed app may reload it.
- Switching an app: update the map atomically, close only that app's TCP and
  UDP sessions, save the rule, show the new route. If the target network is
  down, warn and keep the current route.

## Phases (stop for the user's OK after each one)

0. Read-only diagnostics. DONE (284ed7d)
1. Default network switching with save and restore. DONE (856f435)
2. Proxy engine with one port per app and live switching, with automated tests
   for TCP, UDP and interface binding. DONE (2026-12-22; first built per
   network in 7bb3ad6, then reworked to per-app ports)
3. Redirect any chosen app from the command line (ProxiFyre). Test a Discord
   voice call.
4. Rules engine, protected apps and profiles.
5. Windows service and named pipe, tested without the UI.
6. Desktop app and tray.
7. Installer. Test install, reboot, crash recovery and uninstall.

Do not start the UI until Phase 3 is proven to work.

## Working here

- Library packages hold no UI or command-line code, so the service can import
  them.
- Build: `go build -o bin/splitlink.exe ./cmd/splitlink`. Data lives in
  `bin\data` (or `SPLITLINK_HOME`).
- Unit tests: `go test -short ./...`. Live tests (internet, every connected
  network, a few MB of downloads): `go test ./...`.
- Elevated tests change real network settings:
  `go test -tags admin -count=1 -v ./cmd/splitlink/`, run through a UAC prompt
  (`Start-Process powershell -Verb RunAs`, quote paths: the folder name has a
  space). `bin\data\manual-restore-original-metrics.ps1` is the safety net.
- Measured on this machine: `SetIpInterfaceEntry` ignores
  DisableDefaultRoutes (use netsh `ignoredefaultroutes`, read it back with
  Get-NetIPInterface); the phone tether's IPv6 can open connections that carry
  no data; the tether throttles DNS bursts to 1.1.1.1 and can be as slow as
  0.3 Mbit/s; right after a heavy download its first UDP replies take ~1.7 s
  (queued data, not a switching fault); WiFi packet counters update late, so
  wait for them to settle; Windows' automatic WiFi metric moves with link speed
  (30 to 45). Compare proxy and direct traffic interleaved or at the same
  moment, never back to back.
- Live tests share adapter counters: never run two of them at the same time.
