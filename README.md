# SplitLink

You can be connected to WiFi and your phone's data at the same time, but
Windows pushes almost everything through just one of them. SplitLink lets you
choose. One app goes over WiFi, another goes over your phone, and you can swap
them while they're running.

I'm building it because I wanted to use both connections at once and decide for
myself which app gets which.

**It isn't finished yet.** It has a window and a tray icon now, and it moves
normal apps that know nothing about proxies. There's no installer, so you have to
build it yourself.

## Where it's at

Working:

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

Still to come:

- an installer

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
.\bin\splitlink.exe diag --probe
```

That makes two programs in `bin`: `splitlink-app.exe` is the window, and
`splitlink.exe` is the service and the commands. Keep them together. The last
command just looks at your networks. It doesn't change anything.

Windows sometimes drops WiFi when you plug a phone in. If that happens to you,
run this once as administrator. It tells Windows to keep both, and it writes
down the old setting so you can undo it later.

```powershell
.\bin\splitlink.exe setup
```

To move normal apps you also need two free programs from the same author. I
don't include them, so get them from their own pages and install them in this
order:

1. [Windows Packet Filter](https://github.com/wiresock/ndisapi/releases/tag/v3.6.2),
   a network driver: `Windows.Packet.Filter.3.6.2.1.x64.msi`
2. [ProxiFyre](https://github.com/wiresock/proxifyre/releases/tag/v2.11.0),
   which uses it: `ProxiFyre-2.11.0-win-x64.msi`

Those are the versions I tested. The driver is free for personal use. Its
installer also adds the author's certificate to Windows' trusted publishers, and
uninstalling it doesn't take that out again.

Now open `bin\splitlink-app.exe` and click **Install service**. Windows asks for
permission once. If you'd rather type it, run this in a terminal opened **as
administrator**:

```powershell
.\bin\splitlink.exe service install
```

Either way it copies `splitlink.exe` to `C:\Program Files\SplitLink` and starts it.
You only need administrator rights for this part. After that it works without
them, but only from the Windows account that was signed in when you installed it.
If you build a newer version later, run the command again to update it.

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
blocks an app, and when an app doesn't reconnect after you moved it. You can turn
those off.

While you're looking at the window, it pings 1.1.1.1 through each network to measure
the ping and packet loss. It stops when you close or minimise it.

Everything below can be done in the app too. The commands are there if you prefer
typing.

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
its folder for an anti-cheat. The full path always works. Some apps, like
Discord, change folder with every update, so put a `*` in the part that changes:
`"C:\Users\*\AppData\Local\Discord\app-*\Discord.exe"`.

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

You don't have to install it. Open a terminal as administrator, run this and
leave it open:

```powershell
.\bin\splitlink.exe engine --redirect
```

You can type `switch Curl Ethernet` straight into that window. Your rules are
then in `bin\data\config.json`, and `default set` lasts until you press Ctrl+C.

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
which took one to four seconds here. SplitLink blocks your other managed apps for
that moment, so they don't slip onto the wrong network, and then they reconnect.
Apps you allowed to fall back use the default network instead. Switching an app
doesn't do any of this.

**Managed apps only use IPv4.** On a network without IPv6 their connections
would open and then break, so SplitLink turns IPv6 off for them everywhere.

**Your local network isn't redirected.** Printers and other devices at home stay
reachable, even for an app you've blocked.

**If ProxiFyre crashes, your apps go offline for a moment.** SplitLink notices
it at once, blocks them and restarts it, which took about two seconds here.

**Right after you sign in, an app can be faster than SplitLink.** The service
starts with Windows, but an app that opens before it's ready can begin on the
default network. I haven't tested that part properly yet.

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

**The app says the service isn't installed.** Click **Install service**.

**It only shows one network.** Connect the second one. If WiFi disappears when
you plug your phone in, run `setup` as administrator.

**An app has no internet.** Run `status`. It says if a network is down, if
ProxiFyre isn't running or if there's a mistake in your rules file. `log` has
the details. To get everything online quickly, run `stop`.

**It says the service isn't running.** Run `service start` as administrator. If
it won't stay up, the reason is in `C:\ProgramData\SplitLink\logs\service.log`.

**Your internet is acting up and the service is gone.** Run `restore` as
administrator.

**Windows won't open `splitlink.exe`.** It might be Smart App Control, which
can block programs you built yourself because they aren't signed.

**`check` prints a NETWORK line.** That's a limit of the network. It happens
without SplitLink too.

## Removing it

If you turned on "Start with Windows", turn it off in the app's settings first.
Then quit the app and run this as administrator:

```powershell
.\bin\splitlink.exe service uninstall --delete-rules
```

That stops the service, puts your network settings back, undoes `setup` and
removes everything it installed. Leave out `--delete-rules` if you want to keep
your rules for later. Then delete the folder you built it in, and the app's own
settings in `%APPDATA%\SplitLink` and `%LOCALAPPDATA%\SplitLink`. A few small
registry entries for its notifications stay behind. The installer will take care of
those.

If you never installed the service, close the engine window and run `setup
--undo` instead.

If you installed ProxiFyre and Windows Packet Filter, remove them in Windows
Settings under **Apps > Installed apps**, ProxiFyre first.

## Working on the code

```powershell
go test -short ./...
go test ./...
```

To work on how the window looks, run `go run ./tools/build -preview 8931` and open
`http://localhost:8931`. It uses made-up apps and networks, so nothing on your PC
changes. The app itself never opens a port like that.

The first test command is quick and works offline. The second one uses every network
you're connected to and downloads a few MB on each. The tests that change real
network settings only run as administrator, with `-tags admin`.

## Licence

I haven't picked one yet.
