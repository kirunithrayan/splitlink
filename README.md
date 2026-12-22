# SplitLink

You can be connected to WiFi and your phone's data at the same time, but
Windows pushes almost everything through just one of them. SplitLink lets you
choose. One app goes over WiFi, another goes over your phone, and you can swap
them while they're running.

I'm building it because I wanted to use both connections at once and decide for
myself which app gets which.

**It isn't finished yet.** Right now it's a command-line tool, and it only works
with programs that have their own SOCKS5 proxy setting. It can't take a normal
app like Discord and move it for you. That's the next thing I'm working on.

## Where it's at

Working:

- shows your networks, with ping and packet loss for each one
- changes which network Windows uses by default, and puts your settings back
  afterwards
- gives each app its own local proxy port, for both TCP and UDP
- moves one app to another network without touching the others

Still to come:

- moving any app automatically, with no proxy setting needed
- profiles, and a list of games it should never touch because of anti-cheat
- a proper desktop app with a tray icon and an installer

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

It gets its own port, and that port never changes. Now start the engine and
leave the window open (you don't need to be administrator for this):

```powershell
.\bin\splitlink.exe engine
```

Point the app's SOCKS5 setting at the port it shows you. With `curl`, open a
second window and run:

```powershell
curl.exe -x socks5h://127.0.0.1:10801 https://1.1.1.1/cdn-cgi/trace
```

Look for the `ip=` line. That's the public address of the network you picked.

Now the fun part. Go back to the engine window and type any of these, then run
the `curl` command again:

```text
switch Curl Ethernet
switch Curl default
switch Curl block
```

Only that app gets disconnected and reconnected. Everything else carries on.

If an app's network goes down, the app is blocked until it comes back, so it
never quietly ends up on the wrong one. If you'd rather it used the default
network in the meantime, type `ondown Curl fallback`.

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
| `engine` | Run the ports and switch apps live |
| `check` | Prove that each network really carries its own traffic |
| `default set` | Change the default network until you stop it (administrator) |
| `restore` | Put settings back after a crash (administrator) |
| `status` | See which network new connections use |
| `setup` | Keep several networks connected. `--undo` reverses it (administrator) |

`splitlink help` has every option. One warning: `check` downloads about 2 MB on
each network, so on mobile data you may want `check --download 0`.

## Things to know before you use it

**Don't add games that use anti-cheat.** SplitLink should never touch them, but
it can't spot them for you yet, so that part is up to you.

**DNS can still use your default network.** If an app hands the name to
SplitLink, it's looked up on the network you picked. If the app asks Windows
instead, the lookup may go out through the default one.

**Switching cuts the app's connections.** Most apps should reconnect by
themselves, but a download or a call has to be able to pick itself back up.

**It won't get around blocks.** If a network blocks an app, SplitLink tells you
and leaves it there.

## If something goes wrong

**It only shows one network.** Connect the second one. If WiFi disappears when
you plug your phone in, run `setup` as administrator.

**An app has no internet.** Check that the engine window is still open, then
type `status` in it.

**Your internet is acting up after a crash.** Run `restore` as administrator.

**Windows won't open `splitlink.exe`.** It might be Smart App Control, which
can block programs you built yourself because they aren't signed.

**`check` prints a NETWORK line.** That's a limit of the network. It happens
without SplitLink too.

## Removing it

There's no installer, so there isn't much to remove. Run `restore` and then
`setup --undo` as administrator, and delete the folder. Your settings live in
`bin\data`, so they go with it.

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
