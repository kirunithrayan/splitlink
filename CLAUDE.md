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
3. Redirect any chosen app from the command line (ProxiFyre). DONE
   (2026-12-23) with one open point: `splitlink engine --redirect` is proven
   with ordinary test programs. On a Discord call the voice session survived
   two live switches and outgoing voice went over both networks, but almost no
   incoming voice was measured (Discord's log showed nobody else in the call).
   The user chose to skip a repeat. Do not claim incoming call audio works
   until it is measured: watch `status`, UDP DOWN.
4. Rules engine and protected apps. DONE (2026-12-23): `splitlink protect`,
   `splitlink rules`, live rule changes. No profiles: the user dropped them on
   2026-12-23, so leave them out of the UI, tray and hotkeys too.
5. Windows service and named pipe, tested without the UI. DONE (2026-12-23):
   `splitlink service install|uninstall|start|stop|status`, `switch`, `start`,
   `stop`, `default set|clear`, `log`. Not tested: a reboot (Phase 7).
6. Desktop app and tray. BUILT (2026-12-25), checked with WiFi only: every
   screen, the tray menu, notifications, closing to the tray, Quit. Still to do
   with the phone connected: moving an app between two networks in the window,
   changing the default there, a network dropping while apps use it, and the
   elevated TestAdmin* tests (engine, rules and service changed since they last
   ran).
7. Installer. Test install, reboot, crash recovery and uninstall.

Do not start the UI until Phase 3 is proven to work.

## Working here

- Library packages hold no UI or command-line code, so the service can import
  them.
- Build: `npm ci --ignore-scripts` once in `ui`, then `go run ./tools/build`
  (both programs, with icon and version from `internal/brand`). It downloads no
  build program: esbuild and winres are Go libraries. `-preview 8931` serves the
  window with made-up data (`?scene=empty|off|drop|problem|missing|stopped|silent`,
  `&theme=dark`). Data lives in `bin\data` (or `SPLITLINK_HOME`).
- Unit tests: `go test -short ./...`. Live tests (internet, every connected
  network, a few MB of downloads): `go test ./...`.
- Elevated tests change real network settings:
  `go test -tags admin -count=1 -v ./cmd/splitlink/`, run through a UAC prompt
  (`Start-Process powershell -Verb RunAs`, quote paths: the folder name has a
  space). `bin\data\manual-restore-original-metrics.ps1` is the safety net.
- Measured on this machine: `SetIpInterfaceEntry` ignores
  DisableDefaultRoutes (use netsh `ignoredefaultroutes`, read it back with
  `netinfo.IgnoreDefaultRoutes`); the phone tether's IPv6 can open connections that carry
  no data; the tether throttles DNS bursts to 1.1.1.1 and can be as slow as
  0.3 Mbit/s; right after a heavy download its first UDP replies take ~1.7 s
  (queued data, not a switching fault); WiFi packet counters update late, so
  wait for them to settle; Windows' automatic WiFi metric moves with link speed
  (30 to 45). Compare proxy and direct traffic interleaved or at the same
  moment, never back to back.
- Redirector: ProxiFyre 2.11.0 with Windows Packet Filter 3.6.2.1, installed
  separately by the user (`internal/redirect` writes its configuration, runs
  its service and restores both). It reads its configuration only at start.
  It accepts an app's connection before asking our port, so a refusal by the
  proxy looks to the app like a connection that opened and broke: that is why
  managed apps get IPv4 only. If it stops, Windows' firewall blocks managed
  apps until it runs again (`internal/firewall`, see below). If SplitLink
  itself dies, its apps have no internet until the service is started again
  (Windows does that) or, without the service, until `splitlink restore`.
- Never use ProxiFyre's `includeChildren`: a managed launcher starts games.
- `internal/rules.Runner` keeps the engine and redirector in step with
  `config.json` (looked at every 0.5 s, used once it stops changing). It is
  what the service and `engine` run. A broken file never changes the rules
  and is never saved over.
- Only programs whose folder was checked for an anti-cheat are given to
  ProxiFyre, always as full paths. A rule with a bare file name covers the
  copies that were found (`foundAt`); others join when seen running. Before
  this, a game added by name was proxied for 1.3 s until it was noticed. A
  path with `*` is passed on as it is: a new folder it matches is checked
  within 2 s of its program running, so `CheckApp` refuses a bare `*` in
  folders that hold many programs.
- Compare paths without case: the PATH, the registry and running programs
  spell one path differently, and a "new" program restarts ProxiFyre.
- Do not repeat `TestFiftySwitchesNoLeaks` dozens of times at once: it uses up
  Windows' 16,384 temporary ports for two minutes and then everything fails.
- Adding or removing a managed app restarts ProxiFyre: 1.4 to 3.3 s measured.
  Managed apps are blocked for that time, except those whose route is the
  default network or whose rule allows falling back. Protected programs are
  never blocked.
- `internal/firewall` uses a dynamic WFP session: the block ends with the
  process that made it. So the runner leaves it on after a failed start, and
  whoever owns the guard decides.
- The service (`internal/service`): `Core` has no Windows service code and is
  tested through a real pipe with stand-ins. Its files are in
  `C:\Program Files\SplitLink` (program) and `C:\ProgramData\SplitLink`
  (`rules\config.json`, which the user may edit but not replace; `state`;
  `logs\service.log`). `SPLITLINK_INSTANCE=SplitLinkTest` gives a second
  installation for tests. With `SPLITLINK_HOME` set, commands never talk to a
  service.
- Uninstalling also undoes `splitlink setup`: installing copies its record
  (`system-changes.json`) from the folder the program was run from.
- The pipe takes one JSON line per connection (`internal/api` lists every
  command and which fields it may have). Never add a command that takes a path
  to read or write, or a program to run: the service is SYSTEM. An import
  sends the file's content.
- `rules.Editor` is the only code that carries out rule commands; the service
  and the command line both use it. The UI should only send `api.Request`s.
- Start-up order matters: put back what a crash left, then the firewall block,
  then the pipe, then routing. A status must never wait for a redirector
  restart (`TestStatusDoesNotWait`).
- Read Windows' network settings with `[wmisearcher]`, not the Get-Net*
  commands: 0.6 s instead of 1.8 s, and services get little time at shutdown.
- A switch resets TCP connections and moves UDP sessions in place (new
  outbound sockets, same session towards the app). Closing them instead
  leaves ProxiFyre's dead session in place for seconds.
- Redirect tests: `go test -tags admin -run
  'TestAdminRedirect|TestAdminRules|TestAdminService' ./cmd/splitlink/`
  (elevated, 65 to 100 s each, need both networks and no protected game
  running). `TestAdminService` runs the commands as a normal user and must see
  no answer over the wrong network.
- Live tests share adapter counters: never run two of them at the same time.
- The app (`cmd/splitlink-app`, Wails 3.2.0) runs as a normal user and only
  sends `api.Request`s. `internal/desktop` holds what it decides (tray lines,
  notices, state) without Wails, so it is tested without a window. `ui/src/api.ts`
  must match the Go types: `ui` has a test for it.
- Make the tray icon only after `ApplicationStarted`: Wails accepts a menu before
  the icon has its window, and then the menu never opens.
- Windows' UAC prompt drops the environment, so commands for a test installation
  need `splitlink --instance SplitLinkTest ...`.
- Driving the real window: build with `-tags production,uitest`, set
  `SPLITLINK_UITEST_PORT` (DevTools) and `SPLITLINK_UITEST_LOG`. The normal build
  opens no port; keep it that way.
- Start the app through `explorer.exe` when testing autostart or notifications:
  processes started by the Claude app write to a private copy of HKCU and AppData.
- `internal/conns` closes the IPv4 connections an app had before its rule (once
  ProxiFyre is ready, before the firewall opens). Windows has no such call for
  IPv6 or UDP. Without admin rights it answers 317, the same as "already gone",
  so the list is read again afterwards.
- Networks are pinged (1.1.1.1) only while the window is looked at.
- A temporary route is never saved: it ends 5 s after the app closes, or when
  routing stops.
- Phase 7's uninstaller must also remove, per user: the Run entry `SplitLink`;
  `HKCU\Software\Classes\AppUserModelId\SplitLink` and the `CLSID` keys whose
  `LocalServer32` is splitlink-app.exe; `HKCU\Software\SplitLink`; the
  Notifications\Settings entry; `%APPDATA%\SplitLink`, `%LOCALAPPDATA%\SplitLink`.
