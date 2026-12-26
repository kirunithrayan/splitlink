# SplitLink

You can be connected to WiFi and your phone's data at the same time, but
Windows pushes almost everything through just one of them. SplitLink lets you
choose. One app goes over WiFi, another goes over your phone, and you can swap
them while they're running.

I'm building it because I wanted to use both connections at once and decide for
myself which app gets which.

It has a window, a tray icon and a proper installer, and it moves normal apps
that know nothing about proxies. There's no ready-made download yet, so you build
the setup file yourself. It's two commands.

## What it does

- shows your networks, with ping and packet loss for each one
- changes which network Windows uses by default, and puts your settings back
  afterwards
- gives each app its own local proxy port, for both TCP and UDP
- moves one app to another network without touching the others, whether or not
  the app has a proxy setting
- has a window and a tray icon where you move apps between networks
- runs in the background as a Windows service, so it keeps going when you close
  the window and starts with Windows
- keeps your rules in one file you can read and edit, and uses changes while
  it's running
- copies your rules to another PC
- refuses games it recognises as having anti-cheat, and lets you protect others
- installs from one file, and takes everything back out when you remove it

I tried it on a Discord call. The call stayed connected when I switched networks
twice, and Discord was back within about three seconds each time. My own voice
went out on both networks, but hardly any sound came in during that test, so I
haven't confirmed that you'd keep hearing the other person.

I've only tested it on my own Windows 11 PC, with WiFi and a phone plugged in
over USB. If you try it on something else, open an issue and tell me how it
went.

## Getting it running

You'll need Windows 11, [Git](https://git-scm.com/downloads),
[Go](https://go.dev/dl/) 1.27.5 or newer and [Node.js](https://nodejs.org/) (I
use version 24; it's only needed to fetch React). You'll also want two networks
connected, otherwise there's nothing to choose between.

```powershell
git clone https://github.com/kirunithrayan/splitlink.git
cd splitlink\ui
npm ci --ignore-scripts
cd ..
go run ./tools/build
.\bin\SplitLink-Setup.exe
```

The last line starts the setup. You can copy that one file to another PC too. It
isn't signed, so Windows may warn you about it there. Click **More info**, then
**Run anyway**, if you trust where you got it.

Setup asks for permission once, because it adds a Windows service. It puts
SplitLink in `C:\Program Files\SplitLink`, in the Start menu and in Windows' list
of installed apps. After that it works without administrator rights, but only from
the Windows account that was signed in when you installed it.

Windows usually drops WiFi when you plug in a cable or a phone. Leave the box
ticked and setup tells Windows to keep both. Removing SplitLink puts that setting
back.

If the PC doesn't have WebView2, the part of Windows that draws the window, setup
offers to download it from Microsoft. Windows 11 normally has it.

To move normal apps you also need two free programs from the same author. I'm not
allowed to include the driver, so setup asks if you want them, opens their pages
and waits until they're there. Install them in this order:

1. [Windows Packet Filter](https://github.com/wiresock/ndisapi/releases/tag/v3.6.2),
   a network driver: `Windows.Packet.Filter.3.6.2.1.x64.msi`
2. [ProxiFyre](https://github.com/wiresock/proxifyre/releases/tag/v2.11.0),
   which uses it: `ProxiFyre-2.11.0-win-x64.msi`

Those are the versions I tested. The driver is free for personal use. Its
installer also adds the author's certificate to Windows' trusted publishers, and
uninstalling it doesn't take that out again.

To update, build again and run the new setup. It keeps your rules. For the few
seconds that takes, your apps use the default network.

## The app

Every network is a line, and your apps are the stops on it. Drag an app to another
line and it moves there straight away. You can also click it and pick from a list.
Drop it on **Blocked** to keep it offline.

- **Home** has the on/off switch, and the speed, ping and packet loss of each
  network.
- **Apps** is where you add apps, from the ones running now or by choosing an
  `.exe`. Tick several to move them together.
- **Networks** lets you give a network a nickname and choose the default one.
- **Settings** has the theme, starting with Windows, your protected programs,
  import and export, the log, and a button that puts your original network settings
  back.

When you pick a network you can tick the box to keep it only until the app closes.
After that the app goes back to its normal rule.

Closing the window leaves an icon next to the clock. Windows may hide it behind the
**^** arrow. Right-click it to move an app or turn routing on or off without opening
the window. If you choose Quit, it asks whether routing should stop too. If you keep
it, or if the app crashes, your apps stay where you put them.

It sends a Windows notification when a network drops or comes back, when a rule
blocks an app, when an app doesn't reconnect after you moved it, and when it can't
find an app any more. You can turn those off.

While you're looking at the window, it pings 1.1.1.1 through each network to measure
the ping and packet loss. It stops when you close or minimise it.

Everything below can be done in the app too. The commands are there if you prefer
typing. They work from the folder you built in. If you only have the installed
copy, use `& "C:\Program Files\SplitLink\splitlink.exe"` instead of
`.\bin\splitlink.exe`.

## Picking a network for an app

First, see what your networks are called:

```powershell
.\bin\splitlink.exe network
```

Add an app and say where it should go. I'm using `curl` here because it's
already on your PC and easy to test with:

```powershell
.\bin\splitlink.exe app add Curl curl.exe --route WiFi
```

The name alone is enough if SplitLink can find the program. If it can't, the app
stays on your default network until SplitLink sees it running and has checked
its folder for an anti-cheat. The full path always works.

Some apps get a new folder with every update, like Discord and everything from the
Microsoft Store. If the folder's name has a version number in it, SplitLink makes
the rule cover every version. If yours changes in another way, put a `*` in the
part that changes, like `"C:\Tools\build-*\tool.exe"`.

Now see which network it uses:

```powershell
curl.exe https://1.1.1.1/cdn-cgi/trace
```

Look for the `ip=` line. That's the public address of the network you picked.

Now the fun part. Try any of these, then run the `curl` command again:

```powershell
.\bin\splitlink.exe switch Curl Ethernet
.\bin\splitlink.exe switch Curl default
.\bin\splitlink.exe switch Curl block
```

Only that app is touched. Everything else carries on. To move several at once,
put commas between them: `switch Curl,Discord WiFi`. To move one only until it
closes, use `switch --temporary Curl WiFi`.

`status` shows where every app's traffic goes right now, and `log` shows what
SplitLink has been doing.

If an app was already open when you added it, SplitLink closes the connections it
had, and the app connects again on its network. Windows can't close IPv6
connections this way, so if an app still seems to be on the old network, restart
it.

If an app's network goes down, the app is blocked until it comes back, so it
never quietly ends up on the wrong one. If you'd rather it used the default
network in the meantime, add `--on-down fallback`:

```powershell
.\bin\splitlink.exe app route Curl WiFi --on-down fallback
```

Need everything back to normal for a while? `stop` puts all your settings back
and leaves Windows alone, even after a restart, until you type `start`.

## Your rules file

`splitlink rules` tells you where it is and checks it for you. With the service
it's `C:\ProgramData\SplitLink\rules\config.json`. You can open it in Notepad, and
you can write a network's name in it, like `"route": "WiFi"`. Save it and
SplitLink uses it about a second later. If you make a mistake, it tells you,
keeps the rules it had and leaves your file alone.

To take your rules to another PC:

```powershell
.\bin\splitlink.exe rules export my-rules.json
.\bin\splitlink.exe rules import my-rules.json
```

If a network has a different name there, add `--map "WiFi=Wi-Fi 2"`. Importing
never adds a protected game and never takes anything off your protected list.

## Protecting your games

Some anti-cheats could see redirecting as tampering, so SplitLink leaves games
alone. It comes with a list of known ones and looks for anti-cheat files next to
every program before it touches it. It can still miss one. If you have a game
that isn't on the list, add it:

```powershell
.\bin\splitlink.exe protect add MyGame.exe
```

A protected program always stays on your default network, even if you've given it
a rule. `protect` shows the list, and `protect check "C:\path\to\game.exe"` tells
you what SplitLink thinks of a program and why.

You can take a name off the list with `protect remove`, but think twice. If the
game does use an anti-cheat, redirecting it could get you banned.

## Changing the default network

This moves every app you haven't given a rule, and your protected games too. If
you're in a match, it may disconnect you.

```powershell
.\bin\splitlink.exe default set WiFi
.\bin\splitlink.exe default clear
```

The second one lets Windows choose again. Your original settings are saved
before anything is touched. They go back when you clear it, when the service
stops and when you uninstall. If the service crashes, Windows starts it again
and it cleans up first.

## Without the service

You don't have to install anything. Open a terminal as administrator, run this and
leave it open:

```powershell
.\bin\splitlink.exe engine --redirect
```

You can type `switch Curl Ethernet` straight into that window. Your rules are
then in `bin\data\config.json`, and `default set` lasts until you press Ctrl+C.

If Windows drops WiFi when you plug a phone in, run `.\bin\splitlink.exe setup`
once as administrator. It writes down the old setting, and `setup --undo` puts it
back.

Don't want the driver either? Leave out `--redirect` and you don't need
administrator rights, but then you have to point the app's own SOCKS5 setting at
the port the engine shows.

## The other commands

| Command | What it's for |
|---|---|
| `diag` | See adapters and routes. Add `--probe` for ping and loss. |
| `network` | List networks, or name one: `network name <network> <nickname>` |
| `app` | List your apps, or use `app add`, `app route` and `app remove` |
| `switch` | Move one or more apps to another network |
| `protect` | See or change the programs SplitLink never touches |
| `rules` | Check your rules file, or `rules export` and `rules import` |
| `status` | See your networks and where each app's traffic goes |
| `log` | See what happened. Add `--follow` to keep watching |
| `stop`, `start` | Put everything back, or use your rules again |
| `default set`, `default clear` | Choose the default network, or let Windows choose |
| `service` | `service install`, `uninstall`, `start`, `stop` (administrator) or `status` |
| `check` | Prove that each network really carries its own traffic |
| `engine` | Run without the service. Add `--redirect` to move normal apps (administrator) |
| `restore` | Put settings back after a crash, if the service isn't running (administrator) |
| `setup` | Keep several networks connected. `--undo` reverses it (administrator) |

`splitlink help` has every option. One warning: `check` downloads about 2 MB on
each network, so on mobile data you may want `check --download 0`.

## Things to know before you use it

**Don't add games that use anti-cheat.** SplitLink refuses the ones it
recognises, by name or by the anti-cheat files next to them, but it won't catch
every game. Protect the ones it misses yourself.

**The driver sees all your traffic while redirecting is on.** That includes
games, even though SplitLink leaves them alone. I found nothing saying
anti-cheats mind, and nothing saying they don't. If you'd rather not risk it,
run `splitlink stop` before you play.

**Adding or removing an app interrupts the others.** ProxiFyre has to restart,
which took one to five seconds here. SplitLink blocks your other managed apps for
that moment, so they don't slip onto the wrong network, and then they reconnect.
Apps you allowed to fall back use the default network instead. Switching an app
doesn't do any of this.

**Managed apps only use IPv4.** On a network without IPv6 their connections
would open and then break, so SplitLink turns IPv6 off for them everywhere.

**Your local network isn't redirected.** Printers and other devices at home stay
reachable, even for an app you've blocked.

**If ProxiFyre crashes, your apps go offline for a moment.** SplitLink notices
it at once, blocks them and restarts it, which took about two seconds here.

**A new network takes a moment.** ProxiFyre needs about a tenth of a second to
notice that a network has connected. SplitLink keeps your managed apps off it until
then, so none of them slips past its rule.

**The odd packet can take the wrong network.** If ProxiFyre can't tell which app
sent a packet, for example because the app closed that connection in the same
instant, it lets the packet through as if there were no rule. So a single packet of
an app that's on one network can leave through your default one. That can't happen
to an app you've blocked, or one whose network is down. Windows' own firewall
keeps those offline.

**Only connections your app opens itself are moved.** If another computer connects
to your app, as with torrents, the answers go back the way it came.

**Some apps load their content through Microsoft Edge WebView2.** WhatsApp is one.
WebView2 is a program of its own that several apps share, so a rule for the app
doesn't move that part. Add `msedgewebview2.exe` too and it moves, for every app
that uses it. If the app is running when you add it, the window tells you.

**A rule for WiFi means any WiFi.** If your laptop joins another one, the apps you
put on WiFi go along, even if it's your phone's hotspot.

**I haven't tried it with a VPN.** ProxiFyre may not notice every kind. If it
doesn't, your managed apps are blocked while the VPN is on, except those you
allowed to use the default network, and SplitLink says so.

**A few other things I haven't tried.** Setup downloading WebView2, the uninstaller
taking out ProxiFyre and the driver, and a PC that several people sign in to. My
laptop has slept three times with SplitLink on, and it carried on by itself
afterwards. I didn't measure which network the apps used in the first seconds after
waking up.

**Right after a restart, an app could be faster than SplitLink.** The service starts
with Windows. In two restarts here it was ready at least seven seconds before the
first app that starts by itself, and nothing slipped past it. On another PC that
could be closer. After **Shut down** there's no race if Fast Startup is on, as it
usually is: SplitLink is still running when you turn the PC back on.

**DNS usually uses your default network.** Most apps ask Windows to look names
up, and Windows sends that through the default one. The connection itself still
goes where you picked.

**Switching cuts the app's connections.** Most apps should reconnect by
themselves, but a download or a call has to be able to pick itself back up.

**It won't get around blocks.** If a network blocks an app, SplitLink tells you
and leaves it there.

## If something goes wrong

**I can't find the window.** Look for the icon next to the clock, or behind the
**^** arrow. Starting the app again also brings the window back.

**Setup stops with an error.** It undoes what it had done. Click the arrow in its
window to see how far it got. If it says a folder is there already, look at what's
in it, move it away and try again.

**The app says the service isn't installed.** Click **Install service**, or run
setup again.

**It only shows one network.** Connect the second one. If WiFi disappears when
you plug your phone in, run setup again with the box ticked.

**An app says "Program not found".** It isn't where its rule says, so the rule does
nothing and the app uses your default network. If an update moved it, add it again
under the same name and it keeps its settings. If you removed the app, remove it
from SplitLink too.

**An app has no internet.** Run `status`. It says if a network is down, if
ProxiFyre isn't running or if there's a mistake in your rules file. `log` has
the details. To get everything online quickly, run `stop`.

**It says the service isn't running.** Run `service start` as administrator. If
it won't stay up, the reason is in `C:\ProgramData\SplitLink\logs\service.log`.

**Your internet is acting up and the service is gone.** Run `restore` as
administrator.

**Windows won't open the setup or `splitlink.exe`.** It might be Smart App Control,
which can block programs that aren't signed. Windows has no way to allow just one
of them.

**`check` prints a NETWORK line.** That's a limit of the network. It happens
without SplitLink too.

## Removing it

Open Windows Settings, go to **Apps > Installed apps**, find SplitLink and choose
**Uninstall**. It closes the app, stops the service, puts your network settings
back the way they were and removes everything setup added. If it can't put your
settings back, it says so and removes nothing.

It keeps your rules for next time unless you tick **Delete my rules and settings
too**. Then it asks whether ProxiFyre and the driver should go as well. Other
programs may use them, so keep them if you're not sure. The uninstaller itself is
deleted the next time Windows restarts, because a program can't delete itself while
it's running.

If more than one Windows account used the app, each of the others keeps its own
small settings folder in `%APPDATA%\SplitLink` and `%LOCALAPPDATA%\SplitLink`.

If you only used `engine`, close its window, run `setup --undo` if you had run
`setup`, and delete the folder you built it in.

## Working on the code

```powershell
go test -short ./...
go test ./...
```

To work on how the window looks, run `go run ./tools/build -preview 8931` and open
`http://localhost:8931`. It uses made-up apps and networks, so nothing on your PC
changes. The app itself never opens a port like that. `go run ./tools/build
-preview-setup` shows the setup's windows without installing anything.

The first test command is quick and works offline. The second one uses every network
you're connected to and downloads a few MB on each. The tests that change real
network settings only run as administrator, with `-tags admin`.

## Licence

I haven't picked one yet.
