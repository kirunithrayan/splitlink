# SplitLink

You can be connected to WiFi and your phone's data at the same time, but
Windows pushes almost everything through just one of them. SplitLink lets you
choose. One app goes over WiFi, another goes over your phone, and you can swap
them while they're running.

I'm building it because I wanted to use both connections at once and decide for
myself which app gets which.

**It isn't finished yet.** Right now it's a command-line tool. It can move
normal apps that know nothing about proxies, but there's no window, no tray icon
and no installer.

## Where it's at

Working:

- shows your networks, with ping and packet loss for each one
- changes which network Windows uses by default, and puts your settings back
  afterwards
- gives each app its own local proxy port, for both TCP and UDP
- moves one app to another network without touching the others, whether or not
  the app has a proxy setting
- keeps your rules in one file you can read and edit, and uses changes while
  it's running
- copies your rules to another PC
- refuses games it recognises as having anti-cheat, and lets you protect others

Still to come:

- running in the background as a Windows service
- a proper desktop app with a tray icon and an installer

I tried it on a Discord call. The call stayed connected when I switched networks
twice, and Discord was back within about three seconds each time. My own voice
went out on both networks, but hardly any sound came in during that test, so I
haven't confirmed that you'd keep hearing the other person.

I've only tested it on my own Windows 11 PC, with WiFi and a phone plugged in
over USB. If you try it on something else, open an issue and tell me how it
went.

## Getting it running

You'll need Windows 11, [Git](https://git-scm.com/downloads) and
[Go](https://go.dev/dl/) 1.27.5 or newer. You'll also want two networks
connected, otherwise there's nothing to choose between.

```powershell
git clone https://github.com/kirunithrayan/splitlink.git
cd splitlink
go build -o bin/splitlink.exe ./cmd/splitlink
.\bin\splitlink.exe diag --probe
```

That last command just looks at your networks. It doesn't change anything.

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

Now open a terminal **as administrator**, start the engine and leave the window
open:

```powershell
.\bin\splitlink.exe engine --redirect
```

Open a second window and run:

```powershell
curl.exe https://1.1.1.1/cdn-cgi/trace
```

Look for the `ip=` line. That's the public address of the network you picked.

Now the fun part. Go back to the engine window and type any of these, then run
the `curl` command again:

```text
switch Curl Ethernet
switch Curl default
switch Curl block
```

Only that app is touched. Everything else carries on. SplitLink also tells you
how long the app took to start receiving again.

If an app was already open when you started the engine, restart it. Until then it
keeps its old connections.

You can also add, change or remove apps from another window while the engine
runs, for example with `app route Curl Ethernet`. It picks that up in about a
second.

Don't want the driver? Leave out `--redirect` and you don't need administrator
rights either, but then you have to point the app's own SOCKS5 setting at the
port the engine shows.

If an app's network goes down, the app is blocked until it comes back, so it
never quietly ends up on the wrong one. If you'd rather it used the default
network in the meantime, type `ondown Curl fallback`.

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

## Your rules file

Everything is in `bin\data\config.json`. You can open it in Notepad, and you can
write a network's name in it, like `"route": "WiFi"`. Save it and the engine uses
it. If you make a mistake, SplitLink tells you, keeps the rules it had and leaves
your file alone. `splitlink rules` checks it for you.

To take your rules to another PC:

```powershell
.\bin\splitlink.exe rules export my-rules.json
.\bin\splitlink.exe rules import my-rules.json
```

If a network has a different name there, add `--map "WiFi=Wi-Fi 2"`. Importing
never adds a protected game and never takes anything off your protected list.

## Changing the default network

This moves every app you haven't given a rule, so it needs an administrator
window:

```powershell
.\bin\splitlink.exe default set WiFi
```

Press Ctrl+C when you're done and your original settings go back. They're saved
before anything is touched. If SplitLink got closed before it could do that, run
this:

```powershell
.\bin\splitlink.exe restore
```

## The other commands

| Command | What it's for |
|---|---|
| `diag` | See adapters and routes. Add `--probe` for ping and loss. |
| `network` | List networks, or name one: `network name <network> <nickname>` |
| `app` | List your apps, or use `app add`, `app route` and `app remove` |
| `protect` | See or change the programs SplitLink never touches |
| `rules` | Check your rules file, or `rules export` and `rules import` |
| `engine` | Run the ports and switch apps live. Add `--redirect` to move normal apps (administrator) |
| `check` | Prove that each network really carries its own traffic |
| `default set` | Change the default network until you stop it (administrator) |
| `restore` | Put settings back after a crash (administrator) |
| `status` | See which network new connections use |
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
stop the engine before you play.

**Adding or removing an app interrupts the others.** ProxiFyre has to restart,
which took one to four seconds here. In that time your other managed apps
reconnect and can use the default network, whatever their rules say. Switching
an app doesn't do this.

**Managed apps only use IPv4.** On a network without IPv6 their connections
would open and then break, so SplitLink turns IPv6 off for them everywhere.

**Your local network isn't redirected.** Printers and other devices at home stay
reachable, even for an app you've blocked.

**There's a short gap if ProxiFyre crashes.** SplitLink warns you and restarts
it, which took under two seconds here, but until then your apps use the default
network.

**DNS usually uses your default network.** Most apps ask Windows to look names
up, and Windows sends that through the default one. The connection itself still
goes where you picked.

**Switching cuts the app's connections.** Most apps should reconnect by
themselves, but a download or a call has to be able to pick itself back up.

**It won't get around blocks.** If a network blocks an app, SplitLink tells you
and leaves it there.

## If something goes wrong

**It only shows one network.** Connect the second one. If WiFi disappears when
you plug your phone in, run `setup` as administrator.

**An app has no internet.** Check that the engine window is still open, then
type `status` in it. If the engine crashed, its apps stay offline on purpose so
they don't end up on the wrong network. Run `restore` as administrator.

**Your internet is acting up after a crash.** Run `restore` as administrator.

**Windows won't open `splitlink.exe`.** It might be Smart App Control, which
can block programs you built yourself because they aren't signed.

**`check` prints a NETWORK line.** That's a limit of the network. It happens
without SplitLink too.

## Removing it

Type `quit` in the engine window. Then run `restore` and `setup --undo` as
administrator, and delete the folder. Your settings live in `bin\data`, so they
go with it.

If you installed ProxiFyre and Windows Packet Filter, remove them in Windows
Settings under **Apps > Installed apps**, ProxiFyre first.

## Working on the code

```powershell
go test -short ./...
go test ./...
```

The first one is quick and works offline. The second one uses every network
you're connected to and downloads a few MB on each. The tests that change real
network settings only run as administrator, with `-tags admin`.

## Licence

I haven't picked one yet.
