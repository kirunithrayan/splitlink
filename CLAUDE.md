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
   `stop`, `default set|clear`, `log`.
6. Desktop app and tray. DONE (2026-12-25), checked in the real window with both
   networks: every screen, moving apps by dragging, from the list and from the
   tray, changing the default and back, notifications, Quit. With WiFi really
   disconnected for 9 s, an app that kept trying was refused every time and came
   back by itself.
7. Installer. DONE (2026-12-25), tested with both networks: install, update,
   uninstall with and without the rules, setup's windows, and a killed service and
   redirector. Then for real: an installation, two updates, two restarts and a Shut
   down with Fast Startup (which keeps the service running). Test programs that
   Windows starts by itself never used a wrong network; SplitLink was ready 7 and
   8 s before the first of them. Not seen yet: a restart after which the log does
   not say "cleaned up the redirector" (`redirect.stop`, fixed after the last
   restart). Never tested: the WebView2 download from Microsoft, removing the
   driver, a second Windows account, and the phone coming back after a Fast
   Startup. Sleep: the service went on by itself after three (one of over two
   hours, lid closed), but no app's traffic was measured.

After the phases: 0.7.1 (2026-12-26) keeps rules working after apps update. Measured
on the installed copy with both networks: a real Store app (winget) went online over
WiFi by its rule, and the spec's four apps at once, both ways round, for 15 s each:
Edge and a UDP voice app on one network, curl on the other, an app without a rule on
the default. The adapters' counters agreed: the 10 and 25 MB came in over curl's
network, 0.5 to 0.6 MB over the other.

Do not start the UI until Phase 3 is proven to work.

## Working here

- Library packages hold no UI or command-line code, so the service can import
  them.
- Build: `npm ci --ignore-scripts` once in `ui`, then `go run ./tools/build`
  (both programs, `uninstall.exe`, `licences.txt` and `SplitLink-Setup.exe`, with
  icon and version from `internal/brand`). It downloads no
  build program: esbuild and winres are Go libraries. `-preview 8931` serves the
  window with made-up data (`?scene=empty|off|drop|problem|unseen|missing|stopped|silent|lost`,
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
- Intel's Connectivity Performance Suite (on this PC) moves connections that are
  bound to WiFi by their address alone onto the default network, where they hang.
  `ifbind` also sets `IP_UNICAST_IF`, and those are left alone (3 of 3 measured).
  Always use `ifbind`, also in tests. Do not stop or remove Intel's suite.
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
  within 2 s, whether its program runs or not, so `CheckApp` refuses a bare `*`
  in folders that hold many programs.
- Updates: a rule is saved with `config.AnyVersion(path)`, which leaves the
  version in folder names open (Store apps, `app-1.2.3`, `2.4.1`). Before this, a
  rule for a full path did nothing after such an update and nobody was told.
  `Runner.findPrograms` looks for the programs of these rules on the disk every
  2 s (0.1 ms each), so a new version is checked for an anti-cheat and known to
  the firewall before it starts. Gone for a minute (`lostAfter`): `NotFound` in
  the status, and the app tells the user once (`Settings.Lost`). Adding it again
  under the same name takes the rule over (`Editor.add`).
- Apps that show pages through WebView2 load them with `msedgewebview2.exe`, which
  several apps share. Measured once: a rule for the app left its page on the default
  network, a rule for WebView2 moved it. `includeChildren` stays forbidden.
- One program, one rule: `AddApp` and `Normalize` refuse rules that overlap,
  because ProxiFyre uses the first entry that matches and the firewall would use
  both. In a ProxiFyre path, `*` and `?` stay inside one folder's name and nothing
  else is special, not even `[ ]`.
- Compare paths without case: the PATH, the registry and running programs
  spell one path differently, and a "new" program restarts ProxiFyre.
- Do not repeat `TestFiftySwitchesNoLeaks` dozens of times at once: it uses up
  Windows' 16,384 temporary ports for two minutes and then everything fails.
- Adding or removing a managed app restarts ProxiFyre: 1.4 to 4.9 s measured.
  Managed apps are blocked for that time, except those whose route is the
  default network or whose rule allows falling back. Protected programs are
  never blocked.
- `internal/firewall` uses a dynamic WFP session: the block ends with the
  process that made it. So the runner leaves it on after a failed start, and
  whoever owns the guard decides.
- ProxiFyre notices a network 0.1 to 0.15 s after programs can use it. Before
  this was handled, a blocked app got 40 answers through in three tries. So
  managed apps (except those that may use the default network) are always blocked,
  except on networks where the driver says that ProxiFyre gets what programs send:
  `redirect.Networks` reads that (flag 1 of an adapter's mode; it changes
  nothing), `Runner.follow` keeps the block in step. If Windows' own network stays
  unnoticed, the redirector is restarted once, then the status says so (`unseen`).
  Not tested with a VPN. `TestAdminNewNetwork` turns the other network off and on
  four times: nothing slipped out, other sessions paused 0.4 s at most, and the app
  on that network was back 1 to 2.3 s after it had an address again.
- ProxiFyre lets a packet pass if it cannot find its program (the socket was
  closed right after sending), and then everything from the same port for 2 s
  (`process_lookup.h`, `socks_local_router.h`; no setting changes it). A blocked
  program that used one UDP port twice within 2 s got 12 of 12 answers. So a strict
  app without a network of its own (rule Block, or its network is down) is kept
  offline by `internal/firewall`, not by the proxy: `Runner.enforce`. For an app on
  another network than the default nothing can: below WFP both look the same. Never
  add a rule for programs ProxiFyre cannot name; protected games would match it.
- Attempts of offline apps never reach the engine. Windows' firewall reports them
  (`firewall.Attempts`), and `Engine.Refused` logs and tells them as before.
- Memory that Windows gets by address inside a structure must not be on a stack:
  Go moves stacks. Helpers that pass pointers as `uintptr` need
  `//go:uintptrescapes`.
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
- When Windows shuts down it refuses to stop other services or to say whether they
  run (error 1115), and PowerShell's WMI query fails, but the restore needs both. So the service does
  without them then: `service.ErrShutdown`, `Manager.RestoreAtShutdown`, and
  `redirect.stop` leaves ProxiFyre to Windows. Otherwise every restart counts as
  a crash, and putting things back costs 2 s before the firewall block at the next
  start. A restart clears our network settings by itself (active store only).
- Read Windows' network settings with `[wmisearcher]`, not the Get-Net*
  commands: 0.6 s instead of 1.8 s, and services get little time at shutdown.
- A switch resets TCP connections and moves UDP sessions in place (new
  outbound sockets, same session towards the app). Closing them instead
  leaves ProxiFyre's dead session in place for seconds.
- Redirect tests: `go test -tags admin -run
  'TestAdminFirstAnswers|TestAdminRedirect|TestAdminRules|TestAdminUpdate|TestAdminService'
  ./cmd/splitlink/` (elevated, 45 to 100 s each, need both networks and no
  protected game running). `TestAdminService` runs the commands as a normal user and must see
  no answer over the wrong network.
- Both networks lose UDP for seconds at times. Measured: 9 of 113 exchanges over
  the phone got no answer to four tries in 6 s, asked directly and through the
  proxy at the same moments. So elevated tests ask each network directly all the
  time (`startControl`), and `ask` repeats a question only if the test itself got no
  answers either. Once (2026-12-25) both managed apps got no UDP answer over WiFi
  in their first 4 s, cause unknown; not seen again in the next 12 starts.
- Live tests share adapter counters: never run two of them at the same time. Count
  a download from before its connection opens: up to 2 MB were seen waiting in the
  PC's memory, so the app can read more in a moment than the adapter counts then.
- Do not run two `go test ./internal/rules` at the same time: both use the ports
  from 10801. The same goes for `./internal/service` (ports from 21821).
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
- Setup (`cmd/splitlink-setup`, `internal/setup`) is our own Go program with
  Windows' task dialogs, so no installer tool is needed. The same source without
  the tag `payload` is the uninstaller. `--quiet`, `--instance NAME`,
  `--keep-both` (setup), `--delete-rules` (uninstaller). Its .syso asks for
  administrator rights, so keep tests out of `cmd/splitlink-setup`: a test program
  there could not start.
- Setup never includes or downloads ProxiFyre or its driver (the driver's licence
  gives no right to pass it on): it opens the makers' pages and waits. WebView2 is
  only downloaded after a yes, and only run if Microsoft signed it.
- What the app leaves per user is removed by `internal/setup/user_windows.go`, with
  that user's rights. If the app or Wails starts to write somewhere new, add it
  there and to `mine` in `TestAdminSetup`.
- `TestAdminSetup` runs `bin\SplitLink-Setup.exe`: build first. Start it through
  `explorer.exe`, or the app writes to the Claude app's private AppData, which it
  notices and skips.
- `go run ./tools/build -preview-setup` shows setup's windows without doing
  anything. A build with `-tags payload,uitest` treats the programs named in the
  file `SPLITLINK_UITEST_MISSING` as missing. Windows' accessibility tree leaves
  out the title of some of these windows: follow them by order, not by text.
