# VibeServe

TFTP, syslog and a folder over HTTP, all off when you close it.

The field engineer's server kit for firmware upgrades, config pushes and turn-ups, in one window:

- **TFTP server** with the options devices ask for (block size, window size, timeout, transfer
  size), for firmware and configs.
- **Syslog receiver** over UDP and TCP, reading RFC 5424, RFC 3164 and the vendors' variants, with
  a filter, Pause and an optional daily log file. It listens to the local network only and takes
  at most 5,000 messages a second.
- **HTTP folder server** for one folder: listings, downloads with resume, and uploads when you
  turn them on.

Each server has its own switch, port and address to listen on, and a log of who fetched or sent
what. Every server stops when the window closes; nothing runs as a service, and no DHCP or DNS
server is in here to surprise a customer's network.

## What it touches on your PC

- **One root folder** for TFTP and HTTP, `%USERPROFILE%\VibeServe` unless you pick another. Every
  request goes through one path check: nothing outside the root, no hidden or system files, and a
  link or junction that leads out is refused before a byte is sent.
- **Writes are off** at every start, each with its own switch. When on, they only create new files
  (an existing name is refused), and a failed transfer removes only its own temporary file.
  Because an existing name is refused, someone allowed to upload can tell that a hidden file of
  that name exists, though never read it.
- **Windows Firewall:** a per-user app can't add a firewall rule itself. Turning on the first
  server offers one Windows prompt for a short-lived helper that adds allow rules for VibeServe's
  own ports, for your local subnet only and on Private networks only, and removes them again when
  the servers stop or the app closes. Say no and the servers still run; other devices may just be
  blocked. While no Private network is active (a Public network such as a cafe's Wi-Fi), the
  servers listen on this PC only, unless a firewall rule of your own lets their ports in. The app itself never
  runs elevated. The helper is this same program, VibeServe.exe, started again with
  administrator rights. The Windows prompt shows its publisher. Check it before you agree. It
  also works when a standard user types an administrator's name and password (or PIN) at the
  Windows prompt.
- Its settings live in `%APPDATA%\com.tedkj.vibeserve`. The daily syslog files, when you turn
  them on, go to `%LOCALAPPDATA%\com.tedkj.vibeserve\syslog` or a folder you pick. Its settings
  and syslog folders are never served, even when they sit inside the root folder. The two are
  kept out by where they are when the root is opened. So don't rename the root folder while a
  server runs, or pick it through a second name (a network path to this PC), when one of them
  is inside it.
- **Portable:** run from a USB stick (or with a file named `portable` next to the exe) it keeps
  its settings and syslog files in `VibeServe-data` beside the exe instead, and its root folder,
  unless you pick another, is `VibeServe-shared` beside the exe (outside `VibeServe-data`, so the
  settings are never served). A copy on the drive that holds Windows or your AppData folder is
  never taken for a stick: only a file named `portable` makes it portable. A root or log folder
  on the stick itself is remembered without its
  drive letter, so it still works when the stick gets another letter on the next PC. It writes
  nothing to the PC's profile or registry. What stays on the PC: the firewall rules the servers
  ask for, while they run (a rule left behind, by a power cut for example, is offered for removal the next time VibeServe
  runs on that PC, so one left on a PC the stick never comes back to stays there), and what
  Windows records of every program run (Prefetch, recent-programs lists). The command line's
  `firewall allow` refuses a VibeServe.exe on a stick: a lasting rule for a path on a stick would
  also let in any other program put there later. It refuses a portable copy outside your user
  folder (`C:\Tools`, say) for the same reason, since other accounts can often write there. On a
  stick that cannot be written, the settings it finds there are used and changes last until
  VibeServe closes.
- **Uninstalling** removes the two exes, the licence files, the Start menu shortcut and the entry
  in Installed apps. Your settings (`%APPDATA%\com.tedkj.vibeserve`), the syslog files
  (`%LOCALAPPDATA%\com.tedkj.vibeserve`, or the folder you picked) and the root folder with
  everything in it stay. So do firewall rules that the command line's `firewall allow` added
  (group `VibeWare VibeServe`): start VibeServe once before you uninstall, and it offers to
  remove them. A `VibeServe-data` folder beside the exe stays too, and the uninstaller says where
  it is. Delete those folders if you want them gone.

## What it connects to

Nothing on its own: it listens for the devices that talk to it, on the addresses and ports you
turn on. The one request it makes itself is About's "Check this install", when you press it: that
fetches the signed release list from getvibeware.com to compare your copy with the published
release. The signature part of that check stays offline, so it does not ask whether the signing
certificate was revoked. It compares each file with the signed release list instead. An old copy
of that list can hide that a newer version exists. It cannot make a changed file pass. To check
the installer's code signature, Windows itself may fetch certificates from
Windows Update and Certum (who issued the certificate).

## From a script or an AI agent

`VibeServe-cli.exe`, installed beside `VibeServe.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeServe`), is VibeServe for scripts and AI agents: a console program
that answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command
line), so `$x = & VibeServe-cli.exe status` in PowerShell waits for it and captures the answer.
`VibeServe-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibeServe can use it from that alone. Every answer says whether the command line
ran `elevated` (it never elevates itself; only `firewall allow` needs a shell you already
elevated). `--out
<file.json>` also writes the document to a file, on every outcome but a wrong command line; it is
refused before any work when its name does not end in `.json`, when its folder does not exist,
when it would land in VibeServe's own data folders, the root folder or the log folder (an output
in the root would be served to the network), elevated also in Windows, Program Files or a Startup
folder, or when a file is already there (unless `--overwrite`). A refusal carries a word in
`error.state`, never advice.

It never serves. It makes, binds and listens on no socket, sends nothing over the network and
asks the window nothing: it reads what the window left, and changes what you could change in the
window's settings. Turning the servers on, the write switches, the firewall's prompt, and the
window's live syslog table, TFTP and HTTP logs stay in the window.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `status [--limit 31] [--private]` | Whether the window is serving now and on what (which of its processes hold the TFTP, syslog and HTTP ports, on which addresses, from Windows' own tables), what Windows Firewall lets in for `VibeServe.exe` (the window's own judgement, `reach`, and whether its rule is active), the root folder and whether it can be served, and the syslog files; global IPv6 addresses masked unless `--private` |
| `path <request> [--limit 100]` | What a device asking for that name would get, by TFTP and by HTTP: resolved under the root by the servers' own validator and open, never leaving it; a file's size, time and type, or a folder's listing, never a byte of content |
| `syslog [--day 2026-11-23 \| --since 22:00] [--severity warning] [--source 10.0.0.1] [--match text] [--limit 50] [--full] [--max 110s]` | The syslog files the window wrote, newest first, filtered as its syslog tab filters, repeats from one source collapsed to one row with a count |
| `settings set <key> <value>` | One of the window's settings, as its controls set it: `root`, `log-folder`, `log-to-file`, `tftp-port`, `http-port`, `syslog-port`, `tftp-bind`, `http-bind`, `syslog-bind`, `syslog-udp`, `syslog-tcp` |
| `firewall allow <tftp\|syslog\|http> [--port N] [--udp\|--tcp]` | In a shell you already elevated (as the account the window runs as): the rules the window's firewall prompt adds (VibeServe.exe only, the local subnet, Private networks), tagged with the running window |

`settings set` judges a value as the window's controls do (a root the window would not serve, an
address this PC does not have, syslog on neither UDP nor TCP are refused with a word) and writes
it into the window's `prefs.json` under the lock the window's own settings store takes, so neither
drops the other's change; an open window keeps its own settings until it starts again. With Log to
file on, `syslog` has files to read. `firewall allow` takes the port from its own line only (never
from a file), refuses unless the shell is elevated (`needs_admin`) or a window runs to own the
rules (`window_not_running`) or the shell runs as another account than the window
(`other_account`), and never asks for administrator rights itself. The rules stay after the
window closes, unless that window's own firewall prompt was allowed too: its helper removes every
rule tagged with the window, these included, when the window closes, and where they differ from
the servers it runs. Rules left over are found by the next window to start, which offers to
remove them, and Windows then asks for administrator rights.

The root and the log folder come from the window's settings (`settings set` writes them there),
never from an argument of `status`, `path` or `syslog`; one you saved on a network share is read
there because you saved it. `path` takes the name as a TFTP
client sends it, or an HTTP path with its %-escapes decoded; a link (symbolic link or junction) on
the way is named and never followed, and a file kept only in the cloud is never opened. Syslog
lines are written by anyone on your network (one UDP packet with any source address is a line):
every field is given as the window stored it (control characters as `\xNN`, never decoded; any
invisible character, such as a bidi override or a zero-width space, written as `\u{202e}` with
`escaped: true`, so nothing hides), capped (message 512 characters, 8 192 with `--full`), UDP rows are marked `spoofable`,
and `summary` speaks only in counts, times, severities and source addresses. A log holds whatever
your devices sent, passwords in config dumps included. It reads at most 2 GiB per call and stops at
`--max` (110 s by default; then `partial`, with what was read). A day's file it could not read (kept
only in the cloud, or held by another program) makes the answer `partial` too, state
`files_not_read`. It reads only what the window logged to file: Log to file is off by default.

A real run against a test folder (its path shortened), trimmed where it says `...`:

```text
> VibeServe-cli.exe path /c9300-universalk9.bin
{
  "app": "vibeserve",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "path",
  "ok": true,
  "result": {
    "summary": "A file of 1.0 MB, served by TFTP and by HTTP.",
    "request": "/c9300-universalk9.bin",
    "name": "/c9300-universalk9.bin",
    "refused": null,
    "root": {
      "path": "C:\\Users\\me\\VibeServe",
      "saved": true,
      "on_share": false,
      "state": "ok",
      "detail": null
    },
    "found": {
      "kind": "file",
      "bytes": 1150000,
      "modified": "2026-11-24T13:09:30.739+01:00"
    },
    "miss": null,
    "miss_detail": null,
    "tftp": {
      "answer": "served",
      "why": null
    },
    "http": {
      "answer": "served",
      "why": null,
      "type": "application/octet-stream",
      "download": true
    }
  }
}

> VibeServe-cli.exe syslog
{
  ...
  "result": {
    "summary": "1 000 006 messages in the last 24 hours from 4 sources (10.0.0.66, 10.0.0.2, 10.0.0.3, ...), received between 2026-11-23 22:00 and 2026-11-24 12:39; 1 000 003 at warning or worse. 7 rows after repeats were collapsed; 7 listed.",
    ...
    "rows": [
      ...
      {
        "first": "2026-11-23T22:00:00.000+01:00",
        "last": "2026-11-23T22:01:39.999+01:00",
        "count": 1000000,
        "source": "10.0.0.66",
        "transport": "udp",
        "spoofable": true,
        "facility": "user",
        "severity": "warning",
        "device_time": "",
        "host": "",
        "app": "flood",
        "procid": "",
        "msgid": "",
        "sd": "",
        "message": "same text every time",
        "cut": [],
        "escaped": false
      }
    ],
    "rows_total": 7,
    "more": false,
    ...
  }
}
```

It never opens a window or a dialog, never asks for administrator rights itself, changes the
window's settings only through `settings set` and adds a firewall rule only through `firewall
allow` in an already-elevated shell, never starts a program and never checks for updates. It
does not serve files or receive logs: that stays the window's.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeserve/releases) or
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeServe.exe, VibeServe-cli.exe and the uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (right-click › Properties › Digital Signatures). Compare the installer's SHA-256
with the one in `SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeServe_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeServe_<version>_x64-portable.zip`, on the same release page:
the same two signed exes with a file named `portable` beside them, and no installer. Unzip it
anywhere and start `VibeServe.exe`; it keeps what it saves in `VibeServe-data` next to the exe.
Its SHA-256 is in `SHA256SUMS.txt` as well.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins version 1.99.1, and
rustup picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibeserve.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of DECISIONS in comments point to
the author's own notes, which are not published. The command line's shared plumbing (`cli_guard`
and `cli_core`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every VibeWare app. Not every app uses
every part of it. `cargo audit` reports 0 vulnerabilities and a handful of "unmaintained" notices
for crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeServe_<version>_x64-setup.exe`, and the portable zip beside it. It
needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). Use it, change it, share it. If you hand out a changed
version, or run one as a service for other people, you share your changes under the same license.
Slint is used under its GPLv3 option, as published (`vendor/README.md` says why the patched copy
it once carried is gone).

Made in Norway by Ted K. Johansen.
