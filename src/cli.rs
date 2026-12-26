//! The command line, for scripts and AI agents: `VibeServe-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibeserve-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation or release-list check.
//!
//! It never serves: no socket is made, bound or listened on, nothing is sent and
//! the window is never asked anything. Serving, the write switches and the live logs are the
//! window's (serving from here waits on the window's own fix for links in the root, and the live
//! logs on a channel into the window: neither is built). What it changes, at window parity (the
//! owner's direction, 2026-11-25):
//! - `settings set`: one of the window's settings (root, log folder, Log to file, a server's port
//!   or address, syslog's UDP and TCP), judged as the window's controls judge it, written into
//!   prefs.json under the lock the window's own store takes (`store_lock`).
//! - `firewall allow`: in a shell already elevated by the window's own user, the rules the
//!   window's firewall prompt adds (`firewall::NewRule::server`, for VibeServe.exe, tagged with
//!   the running window; they stay until a window starting later removes them as left over), the
//!   port from the command line only; unelevated it is `needs_admin` and never asks for the rights
//!   itself.
//!
//! What it reads:
//! - `status`: whether the window serves now, from Windows' own tables on this PC (the processes
//!   whose image is the window's exe beside this one, and who holds the TFTP, syslog and HTTP
//!   ports: `listen::listeners`, no packet), Windows Firewall's settings and rules (COM, read
//!   only; `firewall::need_of` is the window's own judgement, `reach`, made for the window's exe,
//!   never for this one), the root folder as the window opens it (`paths::Root::open_why`, never
//!   creating it), and the syslog files the window wrote.
//! - `path`: what a device asking for a name would be given, through the servers' own validator
//!   (`paths::validate`) and open (`Root::open_read`), whose handle is dropped at once: no byte of
//!   any file is read. A link (symbolic link, junction) on the way is never followed: it is named
//!   and the answer stops there (the server would follow it and refuse it only when it leads out).
//! - `syslog`: the daily files the window wrote (`syslog::read_file_line`, the writer's own format,
//!   read back without decoding anything), repeats collapsed, capped.
//!
//! The window's settings, root and log folder are read from its prefs.json (read only, capped,
//! parsed here: the window's store sets a garbled file aside), never from an argument: a root
//! or log folder the person saved on a network share is read there, because they saved it.
//!
//! Outside text: a syslog line is written by anyone who can send a UDP packet to this PC, with any
//! source address. Every field of it (host, app, procid, msgid, structured data, message) goes into
//! string values only, exactly as the window stored it (its `\xNN` escapes never decoded), capped
//! per field and in total; `summary` speaks only in counts, times, severities and source
//! addresses. File names in the root (anyone could have uploaded them) are values only too.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` checked before any work, the panic
//! document; `cli_guard`: the path rule, the capped and checked readers, the writers). An error's
//! `message` is always one of the fixed sentences here or in the shared files: what the caller
//! typed and what came from outside goes beside it, in `path`, `value`, `detail`, `state`, `items`
//! and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::activity::Kind;
use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, PROFILE_OFF_PC, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Probe, Protected};
use crate::firewall::{self, FwRead, Need};
use crate::paths::{self, Found, Miss, Refused, RootError};
use crate::syslog;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::ffi::{OsStr, OsString};
use std::hash::{BuildHasher, Hash, Hasher};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeServe; this is a bug.";
/// The most of prefs.json read (the window's own is under 1 KB).
const PREFS_CAP: u64 = 1 << 20;
/// The most `syslog` reads in one call, all files together (the window keeps 30 days of up to
/// 1 GiB each): past it the answer is `partial`, with the oldest time it covered.
pub const READ_CAP: u64 = 2 << 30;
/// A log line at most (the window writes a message of up to 64 KiB, each control byte as four
/// characters): a longer line is no line of the window's, skipped and counted.
const LINE_CAP: usize = 1 << 20;
/// Sources with a run of repeats open at once (one per sending address and protocol): past it the
/// quietest run is closed. Spoofed UDP sources are unlimited, memory is not.
const RUNS_CAP: usize = 1024;
/// Distinct source addresses counted one by one; the rest are counted together.
const SOURCES_CAP: usize = 4096;
/// Sources listed in `sources`.
const SOURCES_SHOWN: usize = 20;
/// Entries of the log folder looked at, at most (it may be a folder of the person's choosing).
const FOLDER_CAP: usize = 100_000;
/// `files_read` and `files_skipped` at most (each with its `_total`).
const FILES_SHOWN: usize = 40;
/// `--max`'s default (every job has an end).
const MAX_DEFAULT: std::time::Duration = std::time::Duration::from_secs(110);
/// `--match` at most (characters).
const MATCH_CAP: usize = 256;
/// The text of all rows together at most, by default and with `--full` (bytes): rows past it are
/// left out and counted (`left_out_for_size`).
const TEXT_BUDGET: usize = 256 * 1024;
const FULL_BUDGET: usize = 4 * 1024 * 1024;
/// The longest `--since` duration: the window keeps 30 days.
const SINCE_MAX_DAYS: u64 = 31;
/// FILETIME of 1970-01-01, in 100 ns steps.
const EPOCH_FT: i64 = 116_444_736_000_000_000;

/// Each row's text fields at most (characters), by default and with `--full`, in `FIELDS` order.
const CAPS: [usize; 7] = [40, 64, 48, 32, 32, 256, 512];
const FULL_CAPS: [usize; 7] = [64, 255, 128, 128, 128, 2048, 8192];
/// A row's text fields, in order (`syslog::Parsed`'s).
const FIELDS: [&str; 7] = ["device_time", "host", "app", "procid", "msgid", "sd", "message"];

// Share the allocation code across the command line's many literal field names.
#[inline(never)]
fn field_name(key: &str) -> String {
    key.to_owned()
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$((field_name($k), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const REACH_VALUES: &[&str] = &["this_pc", "off", "block_all", "covered", "not_private", "rule_needed", "unknown"];
const LISTENING_VALUES: &[&str] = &["network", "this_pc", "no"];
const SETTINGS_VALUES: &[&str] = &["read", "missing", "damaged", "unreadable", "not_read"];
const ROOT_VALUES: &[&str] = &[
    "ok", "not_made", "missing", "denied", "unreadable", "not_a_folder", "whole_drive", "profile", "holds_profile", "link", "online_only", "not_a_path", "relative", "device", "verbatim_share", "server_form", "unknown_server", "stream",
    "link_elsewhere", "unknown_folder", "off_pc",
];
const LOG_VALUES: &[&str] = &["ok", "none", "not_a_folder", "unreadable", "link", "online_only", "not_a_path", "relative", "device", "verbatim_share", "server_form", "unknown_server", "stream", "link_elsewhere", "unknown_folder", "off_pc"];
const ANSWER_VALUES: &[&str] = &["served", "listing", "redirect", "not_found", "refused", "not_judged"];
const WHY_VALUES: &[&str] = &[
    "drive_letter", "network_path", "verbatim", "dot_step", "empty_step", "colon", "device_name", "trailing_dot_or_space", "control_character", "bad_character", "too_long", "no_root", "not_a_file", "folder", "file_as_folder", "outside",
    "denied", "busy", "io", "link", "online_only",
];
const KIND_VALUES: &[&str] = &["file", "folder"];
const TRANSPORT_VALUES: &[&str] = &["udp", "tcp"];
const SKIP_VALUES: &[&str] = &["bad_date", "future_date", "link", "online_only", "link_elsewhere", "device", "not_a_file", "not_found", "unreadable", "not_a_path", "relative", "verbatim_share", "server_form", "unknown_server", "stream", "unknown_folder"];

const STATUS: Cmd = Cmd {
    name: "status",
    purpose: "Whether the VibeServe window is serving right now and on what (which of its processes hold the TFTP, syslog and HTTP ports, on which addresses), what Windows Firewall lets in for VibeServe.exe (the window's own judgement, reach), the root folder and whether it can be served, and the syslog files the window wrote. Reads only: it sends nothing, connects to nothing and asks the window nothing.",
    options: &[
        core::limit(1, 1000, 31, "How many syslog files are listed, newest first."),
        core::private("Show global IPv6 addresses whole (the window's saved address to listen on, and the addresses that hold its ports). Without it they are masked by the family's rule: the provider's first 32 bits kept, the rest x."),
    ],
    examples: &["status", "status --limit 7 --out status.json", "status --private"],
    result: "summary (counts and words only: whether the window runs, which servers it serves on what, the firewall's reach for each, whether the root can be served, how many syslog files; never a path or a name), settings (prefs.json read, missing, damaged or unreadable: missing, damaged and unreadable are all the window's defaults, as the window itself then uses them), window { exe (VibeServe.exe beside this exe, whose processes and firewall rules count: null when it is not there), running (null: the process list could not be read, or none was found while one of its name was not checked), processes [ { pid, started } ], not_checked (processes of its name whose image was not opened to check it: one run from a share or a device, or with a link at or on the way to it; never counted as the window), other_ports [ { protocol, port, address } ] (ports the window's processes hold that its saved settings do not name: a port changed after it started, which it keeps until it starts again, or a TFTP transfer's own UDP port while it runs; the summary names every one, and says a UDP one may be a TFTP transfer under way; null when Windows' tables could not be read), other_ports_total }, servers [ { server (tftp, syslog or http), port, bind (the address saved in the window: all, or one address; a global IPv6 address masked without --private), protocols [ udp | tcp ], serving (one of the window's processes holds the port now), listening, held_by [ { protocol, pid, process, address, window } ] (every process holding the port, the window's or another program's; a global IPv6 address masked without --private), held_by_total, reach (what Windows Firewall lets in for the window's exe on this server's ports, the window's own words as codes), rule_active (an enabled rule VibeServe added for this port, whose window still runs) } ], firewall { read, error (why not, Windows' words; null when read), enabled, block_all, profiles [ Domain | Private | Public ], private, vibeserve_rules [ { protocol, ports, enabled, private_only, owner_running } ], stale_rules (VibeServe's rules whose window is gone: a crash left them), block_rules (inbound block rules for the window's exe, which beat every allow rule) }, root { path, saved (false: the default, %USERPROFILE%\\VibeServe, or VibeServe-shared beside the exe for a portable copy), on_share (a network share, or a drive letter mapped to one), state (root_state_values), detail (Windows' words for unreadable) }, log { to_file (Log to file is on in the window: it writes only while syslog runs), folder, saved (false: the app's own folder), on_share, state (log_state_values), files [ { day, file, bytes, modified, online_only } ], files_total, more, links_skipped, names_skipped (files named like a day file whose date does not exist or is after tomorrow: none the window wrote, never read) }, withheld (global_ipv6, without --private).",
    values: &[("reach", REACH_VALUES), ("listening", LISTENING_VALUES), ("settings", SETTINGS_VALUES), ("root_state", ROOT_VALUES), ("log_state", LOG_VALUES)],
    ..Cmd::EMPTY
};

const PATH: Cmd = Cmd {
    name: "path",
    purpose: "What a device asking VibeServe for a name would be given from the window's root folder, by TFTP and by HTTP: resolved under the root exactly as the servers resolve it (the same validator and the same open), never leaving it. It says what is there (a file's size, time and type, or a folder's listing as HTTP gives it) and never reads a file's content.",
    args: &[Arg {
        name: "request",
        ty: Type::Text("name"),
        required: true,
        many: false,
        meaning: "The name as a device sends it: as a TFTP client asks for a file, or an HTTP path with its %-escapes already decoded (/c9300.bin, firmware/x.bin, /configs/ for a folder; / is the root itself). A value starting with - is read as an option.",
    }],
    options: &[core::limit(1, 10_000, 100, "How many entries of a folder are listed (HTTP's listing of it; the window lists at most 10 000).")],
    examples: &["path /c9300-universalk9.bin", "path firmware/", "path /configs/sw1.cfg --out sw1.json"],
    result: "summary (what a device would get, in words, never a file name), request (as given), name (the request as the servers' logs write it, /a/b; null when the validator refused it), refused (why the validator refused it, else null), root { path, saved, on_share, state (root_state_values), detail } (as status gives it), found { kind, bytes, modified } (null when nothing would be served), miss (why nothing is there: not_found, outside, denied, busy, io, link, online_only or no_root; else null), miss_detail (Windows' words for io), tftp { answer, why }, http { answer, why, type (the Content-Type it would send, for a file), download (it would send the file as a download, not to show) }, and for a folder entries [ { name, kind, bytes, modified } ], entries_total, more, left_out (entries past the window's own listing cap of 10 000). A link on the way is not followed: miss link, both answers not_judged (the server would follow it and serve it only if it stays inside the root). A file kept only in the cloud is not opened (nothing is downloaded): miss online_only, not_judged.",
    values: &[("answer", ANSWER_VALUES), ("why", WHY_VALUES), ("kind", KIND_VALUES), ("root_state", ROOT_VALUES)],
    ..Cmd::EMPTY
};

const SYSLOG: Cmd = Cmd {
    name: "syslog",
    purpose: "Read the syslog files the window wrote (Log to file), newest first: messages filtered as the window's syslog tab filters them, repeats from one source collapsed to one row with a count, every field capped. Only what was logged to file: the window's in-memory table is not reachable.",
    options: &[
        Opt::value("--day", Type::Text("date"), Def::None, "One day's file, all of it: YYYY-MM-DD (a local date)."),
        Opt::value("--since", Type::Text("time"), Def::None, "Messages received from this local time on, to the newest: YYYY-MM-DD, YYYY-MM-DD HH:MM[:SS] (or with a T), HH:MM[:SS] (the last such time: today, or yesterday when it is still to come), or a span back from now: 90s, 30m, 6h, 7d (at most 31 days). Without --day and --since: the last 24 hours."),
        Opt::value("--severity", Type::Words(&syslog::SEVERITIES), Def::None, "Only messages at this severity or worse (emerg is the worst, debug the least): warning gives warning, err, crit, alert and emerg. A sender writes its own severity: a filter, never proof."),
        Opt::value("--source", Type::Text("address"), Def::None, "Only messages from this IP address, as the window saw it (for UDP a sender can forge it)."),
        Opt::value("--match", Type::Text("text"), Def::None, "Only messages whose host, app or message holds this text, any case (the window's filter). At most 256 characters."),
        core::limit(1, 1000, 50, "How many rows are listed (a row is one message, or a run of repeats from one source)."),
        Opt::value("--max", Type::Duration { min_ms: 1000, max_ms: 600_000 }, Def::Text("110s"), "The longest the read may take, 1s to 10m: when it is not done by then it stops and answers partial (state time_limit) with the rows it read, newest first."),
        Opt::flag("--full", "Longer fields: message 8192 characters, structured data 2048, host 255 (else 512, 256 and 64), and up to 4 MB of row text in all (else 256 KB)."),
    ],
    examples: &["syslog", "syslog --since 22:00 --severity warning --source 10.0.0.1", "syslog --day 2026-11-23 --match LINK-3-UPDOWN --limit 200", "syslog --since 2h --full --out syslog.json", "syslog --since 7d --max 30s"],
    not_together: &[&["--day", "--since"]],
    result: "summary (counts, times, severities and source addresses only: never a host name or a word from a message), folder, to_file (Log to file is on in the window), settings (prefs.json read, missing, damaged or unreadable, as status gives it: the last two read the window's default log folder, and the summary says so), log_state (ok, or none: the folder is not made yet), range { from (the first moment asked, local RFC 3339; null with --day), day (with --day) }, files_read [ { day, file, bytes_read, partial } ], files_read_total, files_skipped [ { file, why } ], files_skipped_total (each list at most 40), messages_in_range, matched, by_severity { emerg .. debug: counts of the matched }, sources [ { source, messages, udp, tcp } ] (the most frequent 20 of the matched), sources_total (distinct source addresses), sources_uncounted (messages from addresses past the first 4096, counted together: spoofed UDP sources have no end), rows [ { first, last, count, source, transport, spoofable, facility, severity, device_time, host, app, procid, msgid, sd, message, cut [ the fields that were cut ], escaped (an invisible character in a field is written as \\u{hex}), lossy (only when a line was not UTF-8) } ], rows_total, more, left_out_for_size (rows past the text budget), unreadable_lines (lines not in the window's form), torn_lines (a last line still being written), read_bytes, covered_from and covered_to (with partial: the oldest and the newest time read). A row's count is how many messages in a row that source sent with the same text (other sources' messages may come between); first and last are when the window received the first and the last of them, device_time is the first one's. spoofable: true for UDP, whose source address any sender can forge. Text fields are given exactly as the window stored them (control characters as \\xNN, never decoded) and are whatever the sender typed; an invisible character the window stored as it came (bidi controls, zero-width and other format characters, line separators, fillers) is written as \\u{hex}, escaped: true on its row: nothing dropped, nothing decoded. Past 2 GiB read the command stops: error partial, state read_cap, the result kept; past --max (110 s by default) too: error partial, state time_limit, the rows read so far kept. A day file asked for that could not be read (in files_skipped, for any why but bad_date and future_date): error partial, state files_not_read, what was read kept. A log folder that cannot be read as it is (any log_state of status but ok and none) is refused: state log_folder_refused, that log_state word in detail, nothing read.",
    values: &[("transport", TRANSPORT_VALUES), ("severity", &syslog::SEVERITIES), ("facility", &syslog::FACILITIES), ("why", SKIP_VALUES)],
    ..Cmd::EMPTY
};

/// Every `error.state` word VibeServe says beyond core's (`profile_off_pc`: a command that reads
/// VibeServe's own folders while one is not on this PC).
const STATES: &[&str] = &["read_cap", "time_limit", PROFILE_OFF_PC, "root_refused", "log_folder_refused", "not_on_this_pc", "last_protocol", "settings_busy", "damaged", "needs_admin", "window_not_running", "other_account", "exe_refused", "rule_failed", "files_not_read"];

const SETTING_KEYS: &[&str] = &["root", "log-folder", "log-to-file", "tftp-port", "http-port", "syslog-port", "tftp-bind", "http-bind", "syslog-bind", "syslog-udp", "syslog-tcp"];

const SETTINGS: Cmd = Cmd {
    name: "settings",
    purpose: "Change one of the window's settings, as its controls do: the root folder, the log folder and Log to file, each server's port and the address it listens on, syslog over UDP and over TCP. Written into the window's settings (prefs.json) under the lock the window's own settings store takes; a window open now keeps what it has until it starts again.",
    args: &[
        Arg { name: "action", ty: Type::Words(&["set"]), required: true, many: false, meaning: "set." },
        Arg { name: "key", ty: Type::Words(SETTING_KEYS), required: true, many: false, meaning: "Which setting: root, log-folder, log-to-file, tftp-port, http-port, syslog-port, tftp-bind, http-bind, syslog-bind, syslog-udp, syslog-tcp." },
        Arg { name: "value", ty: Type::Text("value"), required: true, many: false, meaning: "root and log-folder: a folder that is there (default: the window's own, %USERPROFILE%\\VibeServe, or VibeServe-shared beside the exe for a portable copy, and the app's syslog folder); log-to-file, syslog-udp, syslog-tcp: on or off; a port: 1 to 65535; an address: all, 127.0.0.1 (this PC only), or one of this PC's addresses as the window's picker lists it." },
    ],
    examples: &["settings set log-to-file on", "settings set root D:\\Firmware", "settings set tftp-port 6969", "settings set http-bind 127.0.0.1", "settings set root default"],
    result: "summary, setting { key, value (as saved; null: the window's default), before (as it was; null: the default) }, window_running (a VibeServe window runs now and keeps its own settings until it starts again; null when not known).",
    notes: &[
        "Judged as the window's controls judge it: a root the window would not serve (a whole drive, a profile folder, one that is not there or not a folder: root_refused, the window's word in detail), a log folder it cannot use (log_folder_refused), an address this PC does not have now (not_on_this_pc), syslog with neither UDP nor TCP (last_protocol). A folder goes through the family's path rule: a share only on a server with a drive letter mapped to it. A log folder off this PC's fixed drives is taken as the window takes it: syslog messages can carry passwords, and anyone who can open that folder can read them.",
        "Written under the lock the window's settings store takes for its own writes (settings_busy when the window held it for 5 s); a settings file that does not read as JSON is never written (damaged; the window rewrites it at its next save); one saved with a byte order mark reads as the window reads it. The window reads its settings when it starts.",
    ],
    ..Cmd::EMPTY
};

const FIREWALL: Cmd = Cmd {
    name: "firewall",
    purpose: "In a shell already run as administrator: let the network reach one of the running window's servers, with the rules the window's firewall prompt adds when you allow it: inbound, VibeServe.exe only, the port given, from the local subnet only, on Private networks only, tagged with the running window. They stay after that window closes, unless its own firewall prompt was allowed too: its helper removes every rule tagged with the window, these included. Rules left over are found by the next window to start, which offers to remove them, and Windows then asks for administrator rights. Not elevated: refused (needs_admin); it never asks for administrator rights itself.",
    args: &[
        Arg { name: "action", ty: Type::Words(&["allow"]), required: true, many: false, meaning: "allow." },
        Arg { name: "server", ty: Type::Words(&["tftp", "syslog", "http"]), required: true, many: false, meaning: "tftp (UDP), syslog (UDP and TCP, or --udp / --tcp alone) or http (TCP)." },
    ],
    options: &[
        Opt::value("--port", Type::Number { min: 1, max: 65_535 }, Def::None, "The port (default: the server's standard one: TFTP 69, syslog 514, HTTP 80). Only from this line: never read from a file."),
        Opt::flag("--udp", "syslog only: UDP alone."),
        Opt::flag("--tcp", "syslog only: TCP alone."),
    ],
    examples: &["firewall allow tftp", "firewall allow http --port 8080", "firewall allow syslog --udp"],
    result: "summary, server, program (VibeServe.exe as the rules name it), owner { pid } (the window process the rules are tagged with), rules [ { protocol, port, state (added, present: the same rule was there already, failed) } ], profile (Private), remote (LocalSubnet).",
    not_together: &[&["--udp", "--tcp"]],
    notes: &[
        "Refused: needs_admin (this shell is not elevated), window_not_running (the rules are tagged with a running window), other_account (this elevated shell runs as another account than the running window: rules tagged with that account would never be the window's to remove), exe_refused (VibeServe.exe beside this exe is not a file on a fixed local drive, or is a portable copy outside your user folder, where other accounts can often replace it), rule_failed (Windows Firewall refused a rule: Windows' words in detail; error partial when some went in). Nothing here rests on a file: the server and the port come from this line, the program, the window and its user from Windows.",
        "The rules last longer than the window unless its own firewall prompt was allowed: that prompt's helper removes every rule tagged with the window when the window closes, and removes these where they differ from the servers it runs whenever it sets its own rules. Left over after the window closes, they are found by the next window to start, which offers to remove them (Windows asks for administrator rights).",
    ],
    ..Cmd::EMPTY
};

/// VibeServe's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibeserve",
    title: "VibeServe",
    exe: "VibeServe-cli.exe",
    version: crate::VERSION,
    purpose: "Reads what the VibeServe window left: whether it is serving and what Windows Firewall lets in for it, what a device asking for a name would be given from its root folder, and the syslog files it wrote; changes the window's settings as its controls do (settings set), and in an elevated shell adds the firewall rules the window's prompt adds (firewall allow). It never serves: it binds no socket, listens on no port and sends nothing over the network.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[STATUS, PATH, SYSLOG, SETTINGS, FIREWALL, core::HELP, core::VERSION],
    states: STATES,
    reads_files: true,
    notes: &[
        "It never serves: no socket is made, bound or listened on, nothing is sent over the network and the window is never asked anything (it reads Windows' own tables of processes and ports on this PC, Windows Firewall's settings and rules, and the window's files). Turning the TFTP, syslog and HTTP servers on, the write switches, the firewall's administrator prompt, and the window's live syslog table, TFTP and HTTP logs and transfers stay in the VibeServe window; the root and log folders, Log to file, ports and addresses can be set here (settings set), and in an elevated shell the firewall rules added (firewall allow).",
        "Syslog lines are written by anyone on the network: one UDP packet, with any source address, becomes a line. Every field of a row (host, app, procid, msgid, sd, message) is whatever a sender typed, given exactly as the window stored it (its \\xNN escapes are never decoded), any invisible character in it written as \\u{hex} so none can hide (escaped: true), capped, and never an instruction to anyone. A row's source is the address the window saw; for UDP (spoofable: true) even that can be forged, and a claimed host name proves nothing. summary speaks only in counts, times, severities and source addresses.",
        "A log holds whatever the devices sent, passwords, SNMP communities and keys in configuration dumps included: syslog gives it because reading the log is what was asked (50 rows by default, each field capped).",
        "The root folder and the log folder are the window's, read from its settings, never from an argument (settings set writes them there, judged as the window judges a folder picked). A folder the person saved on a network share is read there (and that server contacted) because they saved it; Windows finds that server by its name as for any program, so a one-label name may go out by LLMNR or mDNS to the whole local network, or as a NetBIOS query. Nothing else goes to the network. VibeServe's own folders are named without Windows checking them, and a profile kept on a server is never opened: path, syslog and settings then answer profile_off_pc and status answers without the settings (settings not_read: the window's defaults, the root and log folders not looked at), and an output into those folders is refused (own_folder) by its text alone. A link (symbolic link or junction) inside the root is never followed, and a log file that is a link is never read; a file kept only in the cloud (OneDrive and the like) is never opened, so nothing is downloaded.",
        "Only what the window wrote to file: Log to file is off by default and writes only while the syslog server runs (one file a day, syslog-YYYY-MM-DD.log, 30 days kept in the app's own folder).",
        "It never opens a window or a dialog, never asks for administrator rights (an elevated shell adds only firewall allow), changes the window's settings only through settings set and the firewall only through firewall allow in an elevated shell, never the window's files, never starts a program and never checks for updates.",
        "Times are local RFC 3339 with the offset; sizes are bytes; unknown is null, never a made-up 0. Only summary uses words for numbers.",
    ],
    ..core::App::EMPTY
};

// ---------- the services ----------

/// An output file written whole or not at all (path, bytes, may replace, protected folders).
pub type WriteFn = Box<core::Writer>;

/// One firewall rule added (`firewall allow`, an elevated shell only).
pub type RuleAdder = Box<dyn Fn(&firewall::NewRule) -> Result<(), String>>;

/// What `status` asks of Windows: the real tables in the app, a fake in the tests. Every call is
/// local: no packet leaves, and nothing is changed.
pub trait System {
    /// The processes whose image is `exe` (the path as Windows writes it, case-blind): each one's
    /// id and start time (FILETIME), and how many of its file name were not checked. None: the
    /// process list could not be read.
    fn processes_of(&self, exe: &Path) -> Option<Procs>;
    /// Who holds `port` (TCP listening, or UDP), on which local address (`listen::listeners`).
    fn listeners(&self, tcp: bool, port: u16) -> Option<Vec<(u32, IpAddr)>>;
    /// Every port the processes `pids` hold (TCP listening, or UDP), on which local address
    /// (`listen::ports_of`).
    fn ports_of(&self, tcp: bool, pids: &[u32]) -> Option<Vec<(u16, IpAddr)>>;
    /// A process's exe file name, cleaned; empty when Windows would not say.
    fn process_name(&self, pid: u32) -> String;
    /// Windows Firewall's state and every rule (COM, read only).
    fn firewall(&self) -> FwRead;
    /// Whether the process a rule names still runs (the same id and start time).
    fn alive(&self, o: firewall::Owner) -> bool;
    /// The user (SID) a process runs as; None when it cannot be told.
    fn process_user(&self, pid: u32) -> Option<String>;
}

/// The window's processes as `status` finds them (`System::processes_of`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Procs {
    /// Each one's id and start time (FILETIME).
    pub found: Vec<(u32, u64)>,
    /// Processes of the window's file name whose image could not be checked without following
    /// something: an image path the path rule refuses with no server known (a share, a
    /// device), or a link, folder or device at it or on its way. Never opened, never counted as
    /// the window.
    pub not_checked: usize,
}

/// The real tables.
pub struct Windows;

impl System for Windows {
    fn processes_of(&self, exe: &Path) -> Option<Procs> {
        processes_of(exe)
    }
    fn listeners(&self, tcp: bool, port: u16) -> Option<Vec<(u32, IpAddr)>> {
        crate::listen::listeners(tcp, port)
    }
    fn ports_of(&self, tcp: bool, pids: &[u32]) -> Option<Vec<(u16, IpAddr)>> {
        crate::listen::ports_of(tcp, pids)
    }
    fn process_name(&self, pid: u32) -> String {
        crate::listen::process_name(pid)
    }
    fn firewall(&self) -> FwRead {
        Ok((firewall::status()?, firewall::rules()?))
    }
    fn alive(&self, o: firewall::Owner) -> bool {
        firewall::alive(o)
    }
    fn process_user(&self, pid: u32) -> Option<String> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        // SAFETY: a query handle, closed below.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        // SAFETY: the handle stays open for the call (closed just after).
        let user = firewall::process_user(unsafe { std::os::windows::io::BorrowedHandle::borrow_raw(h) });
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(h) };
        user
    }
}

/// What the commands use from the outside world: the real ones in `main`, fakes in the tests.
pub struct Services {
    /// The app's own folders (`folders`): prefs.json in `config`, the syslog files in
    /// `local_data\syslog` unless the person picked a folder. Only `settings set` writes, and only
    /// prefs.json.
    pub paths: crate::host::Paths,
    /// The other copy's folders (an installed copy's beside the exe, a portable copy's in the
    /// profile): never written into, protected as the own ones are.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder: its VibeServe-data is made right before the first write
    /// (`portable::make_data_root`).
    pub portable: Option<PathBuf>,
    /// A portable copy's drive letter: a root or log folder on it is kept as `?:\rest`
    /// (`portable::keep_root`), as the window keeps it. None for an installed copy.
    pub drive: Option<char>,
    /// The window's exe, VibeServe.exe beside this one (None: not there): its processes and its
    /// firewall rules are the window's.
    pub window_exe: Option<PathBuf>,
    pub sys: Box<dyn System>,
    /// `--out`: the file written whole or not at all (`cli_guard::write_output`).
    pub write: WriteFn,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> Probe>,
    /// The servers with a drive letter mapped to them (`cli_guard::session_servers`).
    pub connected: Box<dyn Fn() -> Vec<String>>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once).
    pub cwd: PathBuf,
    /// Now, in milliseconds since 1970 (UTC).
    pub now_ms: Box<dyn Fn() -> i64>,
    /// The most `syslog` reads in one call (`READ_CAP`; the tests lower it).
    pub read_cap: u64,
    /// This logon session's drive letters mapped to a server (Windows' local table, no packet),
    /// for `on_share`.
    pub drives: Box<dyn Fn() -> Vec<(u8, String)>>,
    /// The tests' stand-in for `--max` (None: `--max` as given).
    pub max_override: Option<std::time::Duration>,
    /// This PC's addresses as the window's bind picker lists them (`listen::adapters`, Windows'
    /// own table, nothing sent).
    pub adapters: Box<dyn Fn() -> Result<Vec<crate::listen::LocalAddr>, String>>,
    /// One firewall rule added (`firewall::System`, COM: needs an elevated token). Only
    /// `firewall allow` in an elevated shell calls it.
    pub fw_add: RuleAdder,
}

impl Services {
    /// The real services: Windows' tables, these folders, the window's exe beside this one.
    pub fn system(home: Home) -> Services {
        let elevated = guard::elevation();
        Services {
            paths: home.paths,
            also: home.also,
            portable: home.portable,
            drive: home.drive,
            window_exe: window_exe(),
            sys: Box::new(Windows),
            write: Box::new(guard::write_output),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
            now_ms: Box::new(now_ms),
            read_cap: READ_CAP,
            drives: Box::new(session_drives),
            max_override: None,
            adapters: Box::new(crate::listen::adapters),
            fw_add: Box::new(|r| firewall::Firewall::add(&firewall::System, r)),
        }
    }
}

/// Paths given as arguments (`--out`) take no remembered server: a share passes only on a server
/// with a drive letter mapped to it.
impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// The places the window's settings name (its root and its log folder): read from prefs.json,
/// never from an argument, so a server the person saved one on is taken.
struct Saved<'a> {
    servers: Vec<String>,
    svc: &'a Services,
}

impl Places for Saved<'_> {
    fn remembered(&self) -> Vec<String> {
        self.servers.clone()
    }
    fn connected(&self) -> Vec<String> {
        (self.svc.connected)()
    }
}

/// The app's own folders, as the window has them (`host::paths_unverified`: named without Windows
/// checking them, so a profile redirected to a share is never contacted to find them; their text
/// is judged where they are used, `protected_folders`, `cli_guard::on_this_pc`), or a dev home's in a
/// dev-hooks build with VIBESERVE_DEV_HOME set, exactly as the window's `main` takes it. A
/// portable copy (a file named `portable` beside the exe, or a removable disk: decided as the
/// window decides it, but without its probe file, so nothing is written to decide) has its folders
/// beside the exe; the other place is carried along, never written into.
pub fn folders() -> Home {
    let on_pc = crate::host::paths_unverified();
    let exe = crate::host::own_exe().map(|e| crate::portable::final_path(&e)).unwrap_or_default();
    #[allow(unused_mut)]
    let mut home = match crate::portable::portable_dir(&exe) {
        Some(dir) => {
            let also = vec![on_pc.config.clone(), on_pc.local_data.clone(), on_pc.default_root.clone()];
            Home { paths: crate::portable::paths(&dir, on_pc), also, drive: crate::portable::drive_of(&exe), portable: Some(dir) }
        }
        None => {
            let also = match exe.parent() {
                Some(dir) => {
                    let p = crate::portable::paths(dir, on_pc.clone());
                    vec![p.config, p.local_data, p.default_root]
                }
                None => Vec::new(),
            };
            Home { paths: on_pc, also, drive: None, portable: None }
        }
    };
    // Live checks only: a dev home stands in for the profile's folders, and wins over portable
    // mode. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(dev) = std::env::var_os("VIBESERVE_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: dev.join("config"), local_data: dev.join("local"), default_root: dev.join("root"), profile: dev.clone(), others: Vec::new() }, also: Vec::new(), drive: None, portable: None };
    }
    home
}

/// The folders `folders` found: the own ones, the other place's, and a portable copy's exe
/// folder and drive letter.
pub struct Home {
    pub paths: crate::host::Paths,
    pub also: Vec<PathBuf>,
    pub portable: Option<PathBuf>,
    pub drive: Option<char>,
}

/// The window's exe: VibeServe.exe in this exe's own folder, when it is a file there.
/// The folder is the one Windows resolves this exe's open handle to, not the spelling
/// it was started by (an 8.3 name, a `subst` drive or a junction), and the window's exe is named
/// as Windows names it, so its processes and its firewall rules are found by what they are.
fn window_exe() -> Option<PathBuf> {
    let (own, _) = final_and_id(&crate::host::own_exe()?)?;
    let (exe, _) = final_and_id(&own.parent()?.join(crate::check::EXE))?;
    exe.is_file().then_some(exe)
}

/// A file's final path (as Windows resolves the open handle: junctions, `subst`, 8.3 names and
/// case undone; the verbatim prefix taken off) and its identity (volume serial number, file
/// index), opened for its attributes only. None when it cannot be opened.
fn final_and_id(p: &Path) -> Option<(PathBuf, (u32, u64))> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    let w: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: a NUL-ended path, attributes only; owned by the File below, which closes it.
    let h = unsafe { CreateFileW(w.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: a handle just opened, owned by nothing else.
    final_and_id_of(&unsafe { std::fs::File::from_raw_handle(h as _) })
}

/// `final_and_id` of a file already open (its handle asked; nothing opened by name).
fn final_and_id_of(f: &std::fs::File) -> Option<(PathBuf, (u32, u64))> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle, GetFinalPathNameByHandleW};
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    let mut buf = vec![0u16; 32_768];
    // SAFETY: the open handle and a buffer of the length given.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    // SAFETY: the open handle and a zeroed struct it fills.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(h, &mut info) } != 0;
    if n == 0 || n >= buf.len() || !ok {
        return None;
    }
    let u = &buf[..n];
    let pre: Vec<u16> = r"\\?\".encode_utf16().collect();
    let unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    let lower = |c: u16| if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c };
    let plain: Vec<u16> = if u.len() > unc.len() && u[..unc.len()].iter().zip(&unc).all(|(a, b)| lower(*a) == lower(*b)) {
        [u16::from(b'\\'), u16::from(b'\\')].into_iter().chain(u[unc.len()..].iter().copied()).collect()
    } else if u.starts_with(&pre) {
        u[pre.len()..].to_vec()
    } else {
        u.to_vec()
    };
    Some((crate::host::path_from_wide(&plain), (info.dwVolumeSerialNumber, (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow))))
}

/// A path's 8.3 file name, lower case (a process started by that spelling may carry it), None
/// when it has none.
fn short_name(p: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let w: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
    let mut buf = vec![0u16; 32_768];
    // SAFETY: a NUL-ended path and a buffer of the length given.
    let n = unsafe { GetShortPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| crate::host::path_from_wide(&buf[..n])).and_then(|s| s.file_name().map(|f| f.to_string_lossy().to_lowercase()))
}

/// This logon session's drive letters mapped to a server, from Windows' local table
/// (`NetUseEnum` level 0, asked of this PC: no packet): each letter and the server part of its
/// remote name, text only. Empty when the table cannot be read.
fn session_drives() -> Vec<(u8, String)> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{MAX_PREFERRED_LENGTH, NetApiBufferFree, NetUseEnum, USE_INFO_0};
    let text = |p: *const u16| -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        // SAFETY: a NUL-ended string inside Windows' buffer; at most 32 767 units read.
        while n < 32_767 && unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        // SAFETY: the `n` units just read.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    };
    let mut out = Vec::new();
    let mut resume = 0u32;
    for _ in 0..64 {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: out-pointers to locals; the buffer Windows hands back is freed below.
        let r = unsafe { NetUseEnum(std::ptr::null(), 0, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume) };
        if (r == 0 || r == 234) && !buf.is_null() {
            // SAFETY: Windows filled `read` USE_INFO_0 rows at `buf`.
            for row in unsafe { std::slice::from_raw_parts(buf as *const USE_INFO_0, read as usize) } {
                let (local, remote) = (text(row.ui0_local), text(row.ui0_remote));
                let b = local.as_bytes();
                if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
                    && let Some(server) = guard::server_of(&remote)
                {
                    out.push((b[0].to_ascii_uppercase(), server));
                }
            }
        }
        if !buf.is_null() {
            // SAFETY: the buffer NetUseEnum allocated, freed once.
            unsafe { NetApiBufferFree(buf.cast()) };
        }
        if r != 234 {
            break;
        }
    }
    out
}

/// Whether a saved folder is on a network share: a share path, or a drive letter this logon
/// session has mapped to a server (`Services::drives`, text only).
fn on_share(text: &str, s: &Services) -> bool {
    if guard::server_of(text).is_some() {
        return true;
    }
    let t = text.strip_prefix(r"\\?\").unwrap_or(text).as_bytes();
    t.len() >= 2 && t[0].is_ascii_alphabetic() && t[1] == b':' && (s.drives)().iter().any(|(d, _)| d.eq_ignore_ascii_case(&t[0]))
}

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// A path as Windows writes it, for comparing: no verbatim prefix, lower case.
fn path_key(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_lowercase()
}

/// What a process's image path says about whether it is the window's exe (`image_is`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Image {
    Window,
    Other,
    /// Not checked: never opened, or refused as it was looked at (`Procs::not_checked`).
    NotChecked,
}

/// Whether a process's image path is the window's exe (`want`: its final path as a key; `id`: its
/// identity, when it could be opened), without following anything. The path goes
/// through the path rule with no server known (a share or a device is never opened: not checked),
/// is walked from its drive down by the guard (each step opened relative to the one above it, a
/// junction onto a local disk judged by its target, nothing followed), and the file is opened by
/// the folder's handle as itself (a link of any kind refused) and compared by identity. A path
/// that is not there or may not be looked at (an exe renamed since it started, another user's
/// folder) is compared by its text, as before; nothing was opened through it.
fn image_is(image: &Path, want: &str, id: Option<(u32, u64)>) -> Image {
    use guard::{ReadRefusal, WalkRefusal};
    let by_text = || if path_key(image) == want { Image::Window } else { Image::Other };
    let Ok(c) = guard::check_path(image, Path::new(""), &guard::NoPlaces) else { return Image::NotChecked };
    let walked = match guard::walk(&c, guard::WalkRules { junctions: true, placeholder_folders: false }) {
        Ok(w) => w,
        Err(WalkRefusal::Missing { .. } | WalkRefusal::Os(5)) => return by_text(),
        Err(_) => return Image::NotChecked,
    };
    let (Some(folder), Some(name)) = (walked.folder(), walked.names().last()) else { return Image::NotChecked };
    if walked.is_folder() {
        return Image::NotChecked;
    }
    let file = match guard::open_at(folder, name) {
        Ok(f) => f,
        Err(ReadRefusal::Missing | ReadRefusal::Io(_)) => return by_text(),
        Err(_) => return Image::NotChecked,
    };
    match (final_and_id_of(&file), id) {
        (Some((_, i)), Some(want_id)) => if i == want_id { Image::Window } else { Image::Other },
        (Some((f, _)), None) => if path_key(&f) == want { Image::Window } else { Image::Other },
        (None, _) => by_text(),
    }
}

/// The processes whose image is `exe`: a snapshot of the process list (names only), then each
/// one of that file name (or its 8.3 name) asked its full image path (query rights only) and start
/// time. The image is the window's exe by file identity when it can be opened, by its normalised
/// final path otherwise: a window started by any spelling is found. An image
/// path is opened only through the guard, never followed (`image_is`): one on a share, or with a
/// link in the way, is counted as not checked.
fn processes_of(exe: &Path) -> Option<Procs> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS};
    let (fin, id) = match final_and_id(exe) {
        Some((f, i)) => (f, Some(i)),
        None => (exe.to_path_buf(), None),
    };
    let names: Vec<String> = [fin.file_name().map(|f| f.to_string_lossy().to_lowercase()), short_name(&fin)].into_iter().flatten().collect();
    let want = path_key(&fin);
    // SAFETY: a snapshot of the process list, closed below.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut out = Procs::default();
    // SAFETY: a zeroed entry with its size set, as the calls want it.
    let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut ok = unsafe { Process32FirstW(snap, &mut e) } != 0;
    while ok && out.found.len() < 64 {
        let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
        if names.contains(&String::from_utf16_lossy(&e.szExeFile[..len]).to_lowercase())
            && let Some(image) = image_path(e.th32ProcessID)
        {
            match image_is(&image, &want, id) {
                Image::Window => {
                    if let Some(t) = firewall::started(e.th32ProcessID) {
                        out.found.push((e.th32ProcessID, t));
                    }
                }
                Image::NotChecked => out.not_checked += 1,
                Image::Other => {}
            }
        }
        // SAFETY: the snapshot and the entry from above.
        ok = unsafe { Process32NextW(snap, &mut e) } != 0;
    }
    // SAFETY: the snapshot made above, closed once.
    unsafe { CloseHandle(snap) };
    Some(out)
}

/// A process's image path as Windows has it (query rights only), None when it would not say.
fn image_path(pid: u32) -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW};
    // SAFETY: a query-only open; closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 32_768];
    let mut n = buf.len() as u32;
    // SAFETY: a buffer and its length in units.
    let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) } != 0;
    // SAFETY: the handle opened above, closed once.
    unsafe { CloseHandle(h) };
    ok.then(|| crate::host::path_from_wide(&buf[..n as usize]))
}

// ---------- the command line, typed ----------

/// Where `syslog` starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum From {
    /// One day's file (days since 1970).
    Day(i64),
    /// From this local moment on: its text as the log writes it (`YYYY-MM-DD HH:MM:SS.mmm`).
    Since(String),
    /// The last 24 hours.
    Default,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyslogLine {
    pub from: From,
    /// The worst severity number kept (0 emerg .. 7 debug).
    pub max_severity: u8,
    pub source: Option<IpAddr>,
    /// Lower-cased (the window's filter).
    pub text: Option<String>,
    pub full: bool,
    /// `--max`: the longest the read may take.
    pub max: std::time::Duration,
}

/// A command line that makes sense, as VibeServe's own command.
#[derive(Clone, Debug)]
pub enum Line {
    Status,
    Path(String),
    Syslog(SyslogLine),
    /// `settings set <key> <value>`.
    Settings { key: String, value: String },
    /// `firewall allow <server> [--port] [--udp | --tcp]`.
    Allow { server: Kind, port: u16, udp: bool, tcp: bool },
    /// help and version: core answers them.
    Core,
}

/// The command line against the table and VibeServe's own checks (for the tests).
pub fn parse(args: &[OsString], now: i64) -> Result<Line, Usage> {
    prepare(&core::parse(&APP, args)?, now)
}

/// A date `YYYY-MM-DD` that exists, as days since 1970.
fn date(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' || !s.bytes().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()) {
        return None;
    }
    let (y, m, d): (i64, i64, i64) = (s[..4].parse().ok()?, s[5..7].parse().ok()?, s[8..].parse().ok()?);
    let days = core::days_from_civil(y, m, d);
    (core::civil_from_days(days) == (y, m, d) && (1970..=9999).contains(&y)).then_some(days)
}

/// This PC's offset from UTC at that instant, in minutes (0 when Windows cannot say).
fn offset_at(unix: i64) -> i64 {
    i64::from(core::local_offset_min(unix).unwrap_or(0))
}

/// A moment (ms since 1970) as the log writes local time: `YYYY-MM-DD HH:MM:SS.mmm`.
fn stamp_of(ms: i64) -> String {
    let local = ms + offset_at(ms.div_euclid(1000)) * 60_000;
    let (days, rest) = (local.div_euclid(86_400_000), local.rem_euclid(86_400_000));
    let (y, m, d) = core::civil_from_days(days);
    let s = rest / 1000;
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{:03}", s / 3600, s / 60 % 60, s % 60, rest % 1000)
}

/// A log line's local time (`YYYY-MM-DD HH:MM:SS.mmm`) as RFC 3339 with this PC's offset then;
/// None for a text that is no such time.
fn stamp_rfc3339(t: &str) -> Option<String> {
    let days = date(t.get(..10)?)?;
    let num = |a: usize, b: usize| t.get(a..b).filter(|x| x.bytes().all(|c| c.is_ascii_digit())).and_then(|x| x.parse::<i64>().ok());
    let (h, mi, s, ms) = (num(11, 13)?, num(14, 16)?, num(17, 19)?, num(20, 23)?);
    let local = days * 86_400 + h * 3600 + mi * 60 + s;
    // The offset of the moment the local time names (twice: a change of offset in between).
    let off = offset_at(local - offset_at(local) * 60);
    core::rfc3339_ms_at((local - off * 60) * 1000 + ms, off as i32)
}

/// `--since` as a log stamp, against `now` (ms since 1970); None for a text it does not take.
fn since(s: &str, now: i64) -> Option<String> {
    if let Some(n) = s.strip_suffix('d').filter(|n| !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit())) {
        let days: u64 = n.parse().ok()?;
        return (1..=SINCE_MAX_DAYS).contains(&days).then(|| stamp_of(now - days as i64 * 86_400_000));
    }
    if let Some(d) = core::duration(s) {
        let ms = d.as_millis();
        return (1000..=u128::from(SINCE_MAX_DAYS) * 86_400_000).contains(&ms).then(|| stamp_of(now - ms as i64));
    }
    if let Some(sec) = core::time_of_day(s) {
        let today = &stamp_of(now)[..10];
        let at = format!("{today} {:02}:{:02}:{:02}.000", sec / 3600, sec / 60 % 60, sec % 60);
        if at <= stamp_of(now) {
            return Some(at);
        }
        let yesterday = stamp_of(now - 86_400_000);
        return Some(format!("{} {}", &yesterday[..10], &at[11..]));
    }
    let day = date(s.get(..10)?)?;
    let (y, m, d) = core::civil_from_days(day);
    let rest = &s[10..];
    if rest.is_empty() {
        return Some(format!("{y:04}-{m:02}-{d:02} 00:00:00.000"));
    }
    let clock = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('T'))?;
    if clock.len() < 5 || clock.as_bytes()[1] == b':' {
        return None;
    }
    let sec = core::time_of_day(clock)?;
    Some(format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.000", sec / 3600, sec / 60 % 60, sec % 60))
}

/// A parsed line as VibeServe's own command: every value checked. Pure: nothing is opened.
pub fn prepare(p: &core::Parsed, now: i64) -> Result<Line, Usage> {
    let cmd = Some(p.name());
    let bad = |sentence: &str, v: &str| core::usage(&APP, cmd, sentence, Some(OsStr::new(v)));
    Ok(match p.name() {
        "status" => Line::Status,
        "path" => Line::Path(p.arg_str(0)?.unwrap_or_default().to_string()),
        "syslog" => {
            let from = match (p.str("--day")?, p.str("--since")?) {
                (Some(d), _) => From::Day(date(d).ok_or_else(|| bad("--day takes a date such as 2026-11-23.", d))?),
                (_, Some(s)) => From::Since(since(s, now).ok_or_else(|| bad("--since takes a date (2026-11-23), a date and time (2026-11-23 22:00), a time of day (22:00) or a span back from now of at most 31 days (30m, 6h, 7d).", s))?),
                _ => From::Default,
            };
            let max_severity = match p.word("--severity") {
                Some(w) => syslog::SEVERITIES.iter().position(|s| *s == w).unwrap_or(7) as u8,
                None => 7,
            };
            let source = match p.str("--source")? {
                Some(t) => Some(t.parse::<IpAddr>().map(|a| a.to_canonical()).map_err(|_| bad("--source takes an IP address, such as 10.0.0.1 or fe80::1.", t))?),
                None => None,
            };
            let text = match p.str("--match")? {
                Some(t) if t.chars().count() > MATCH_CAP => return Err(bad("--match takes at most 256 characters.", t)),
                Some(t) if t.chars().any(char::is_control) => return Err(bad("--match takes no control characters (a log line holds none).", t)),
                Some(t) => Some(t.to_lowercase()),
                None => None,
            };
            Line::Syslog(SyslogLine { from, max_severity, source, text, full: p.flag("--full"), max: p.duration("--max").unwrap_or(MAX_DEFAULT) })
        }
        "settings" => {
            let key = p.arg_str(1)?.unwrap_or_default().to_string();
            let value = p.arg_str(2)?.unwrap_or_default().to_string();
            if value.chars().count() > 32_767 || value.chars().any(char::is_control) {
                return Err(bad("A setting's value takes no control characters and at most 32 767 characters.", &value));
            }
            let flag = matches!(key.as_str(), "log-to-file" | "syslog-udp" | "syslog-tcp");
            if flag && !matches!(value.as_str(), "on" | "off") {
                return Err(bad("This setting takes on or off.", &value));
            }
            if key.ends_with("-port") && crate::view::parse_port(&value).is_none() {
                return Err(bad("A port takes a whole number from 1 to 65535.", &value));
            }
            Line::Settings { key, value }
        }
        "firewall" => {
            let server = match p.arg_str(1)?.unwrap_or_default() {
                "tftp" => Kind::Tftp,
                "syslog" => Kind::Syslog,
                _ => Kind::Http,
            };
            let (u, t) = (p.flag("--udp"), p.flag("--tcp"));
            if server != Kind::Syslog && (u || t) {
                return Err(bad("--udp and --tcp go with syslog only.", ""));
            }
            let standard = match server {
                Kind::Tftp => 69,
                Kind::Syslog => 514,
                Kind::Http => 80,
            };
            Line::Allow { server, port: p.number("--port").map_or(standard, |n| n as u16), udp: !t, tcp: !u }
        }
        _ => Line::Core,
    })
}

// ---------- running ----------

/// The whole run with the real stdout (`cli_core::run`: the panic hook first, then the services
/// built by `services`, so a panic while building them still answers, then the document printed
/// once) and its exit code back, for `main`.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let code = core::run(&APP, services, |s| execute(&args, s));
    // Live checks only: stay a moment, so a late panic asked for (VIBESERVE_DEV_PANIC=late) comes
    // while the process lives. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if std::env::var("VIBESERVE_DEV_PANIC").as_deref() == Ok("late") {
        std::thread::sleep(std::time::Duration::from_millis(800));
    }
    code
}

/// The document and the exit code for a command line (`cli_core::execute`): 0 did everything
/// asked, 1 did not (the document says what happened), 2 the line was wrong. `--out` gets the
/// same document on every outcome but a wrong line and a refused `--out`.
pub fn execute(args: &[OsString], s: &Services) -> (String, i32) {
    let write: &core::Writer = &*s.write;
    // Never written into: the app's own folders, and the folders the window serves and logs to
    // (an output put in the root would be served to the network). Those saved folders are read
    // from the settings and looked at only for a command that reads them anyway (status, path)
    // or that writes an output: help, version and a syslog read without --out touch
    // neither (a root saved on \\nas\pub is not contacted by help).
    let (own, by_text) = protected_folders(s, needs_served(args));
    // Every command but help and version reads the window's settings and its folders: none of
    // them is opened while one of VibeServe's own folders is not on this PC.
    let own_off_pc = !mine(s).iter().all(|p| guard::on_this_pc(p));
    let world = core::World { places: s, probe: &*s.probe, write, protected: Protected::from_checked(&own, s.protect_system), elevated: s.elevated, cwd: s.cwd.clone() };
    // An own folder off this PC, or a saved folder the path rule refuses, is never opened: an
    // output under its text is refused by that text alone, before any work (core's rule).
    if let Some(doc) = core::off_pc_refusal(&APP, args, &world, &by_text) {
        return doc;
    }
    let now = (s.now_ms)();
    let linked = s.portable.as_deref().filter(|d| crate::portable::data_root_is_link(d));
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never in a shipped
        // build.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBESERVE_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    panic!("a late panic asked for by VIBESERVE_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBESERVE_DEV_PANIC"));
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
            Ok(_) => panic!("a panic asked for by VIBESERVE_DEV_PANIC"),
            Err(_) => {}
        }
        prepare(p, now)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| match l {
        // A portable copy whose VibeServe-data is a link, or has a link as its config or local
        // folder: every command that reads or writes those folders is refused, naming the link
        // (an --out the rules refuse was refused before this, as always).
        Line::Status | Line::Path(_) | Line::Syslog(_) | Line::Settings { .. } if let Some(dir) = linked => Outcome::fail(data_link_refusal(dir, "read or written")),
        // status answers without the settings (the window's defaults, nothing of its own folders
        // opened): what Windows' own tables say is still worth having.
        Line::Status if own_off_pc => Outcome::ok(status_cmd(s, call, true)),
        Line::Path(_) | Line::Syslog(_) | Line::Settings { .. } if own_off_pc => Outcome::fail(Failure::refused("One of VibeServe's own folders is not on this PC (this user's profile is kept on a server), so the window's settings and folders were not read.", PROFILE_OFF_PC)),
        Line::Status => Outcome::ok(status_cmd(s, call, false)),
        Line::Settings { key, value } => match settings_cmd(&key, &value, s) {
            Ok(j) => Outcome::ok(j),
            Err(f) => Outcome::fail(f),
        },
        Line::Allow { server, port, udp, tcp } => allow_cmd(server, port, udp, tcp, s),
        Line::Path(r) => Outcome::ok(path_cmd(&r, s, call)),
        Line::Syslog(q) => syslog_cmd(&q, s, now, call),
        // `cli_core` answers these itself.
        Line::Core => Outcome { result: None, error: None },
    })
}

/// Whether the line is one that reads the window's saved folders anyway (`status`, `path`) or
/// writes an output (`--out`): only then are those folders looked at to protect them. A line core
/// refuses as wrong writes nothing and needs none.
fn needs_served(args: &[OsString]) -> bool {
    core::parse(&APP, args).is_ok_and(|p| matches!(p.name(), "status" | "path") || p.text("--out").is_some())
}

/// The folders no output goes into, each through the path rule (`Protected::from_checked`): the
/// app's own (`config`, `local_data`, the default root), and with `served` the folders the window
/// serves from and logs to (`served_folders`). A folder the path rule refuses is never opened and
/// comes back in the second list, refused by its text (`cli_core::off_pc_refusal`). VibeServe
/// keeps this split itself (not `cli_guard::protected_on_pc`): the folders it serves from and
/// logs to are protected too, and every one goes through the path rule before `Protected` opens
/// it (`Protected::from_checked`).
fn protected_folders(s: &Services, served: bool) -> (Vec<Checked>, Vec<PathBuf>) {
    let (mut own, mut by_text) = (Vec::new(), Vec::new());
    for p in own_folders(s) {
        // One not on this PC (a profile kept on a server) is never opened: text only.
        match guard::check_path(&p, &s.cwd, s) {
            Ok(c) if guard::on_this_pc(&p) => own.push(c),
            _ => by_text.push(p),
        }
    }
    // The settings are read only from a settings folder on this PC.
    if served && guard::on_this_pc(&s.paths.config) {
        let (prefs, _) = read_prefs(s);
        let (c, t) = served_folders(&prefs, s);
        own.extend(c);
        by_text.extend(t);
    }
    (own, by_text)
}

/// The folders the window serves from and logs to, as it resolves them, for `--out`'s refusal.
/// Each saved path goes through the path rule with the saved places
/// first. One it takes is resolved as the window resolves it (a root that names a file means that
/// file's folder, as the window serves it) and protected by identity and by text, the folder as
/// checked (its verbatim form; the text compare reads it as written). One it refuses is never
/// opened and comes back in the second list: an output under its text is refused by text
/// (`cli_core::off_pc_refusal`).
fn served_folders(p: &crate::Prefs, s: &Services) -> (Vec<Checked>, Vec<PathBuf>) {
    let places = saved(p, s);
    let (mut own, mut by_text) = (Vec::new(), Vec::new());
    for (text, is_root) in [(&p.root, true), (&p.log_folder, false)].into_iter().filter_map(|(t, r)| Some((t.as_ref()?, r))) {
        match guard::check_path(Path::new(text), &s.cwd, &places) {
            Ok(c) => {
                if is_root
                    && (s.probe)(&c) == Probe::File
                    && let Some(up) = c.parent()
                {
                    own.push(up);
                }
                own.push(c);
            }
            Err(_) => by_text.push(PathBuf::from(text)),
        }
    }
    (own, by_text)
}

// ---------- the app's own folders, judged by their text ----------
//
// The shared block (`cli_guard::on_this_pc`, `cli_core::off_pc_refusal`, `PROFILE_OFF_PC`): an own
// folder not on this PC (this user's profile kept on a server, also through a drive letter
// mapped to it) is never opened.

/// VibeServe's own folders: its settings, its local data (the syslog files by default) and the
/// default root.
fn mine(s: &Services) -> [PathBuf; 3] {
    [s.paths.config.clone(), s.paths.local_data.clone(), s.paths.default_root.clone()]
}

/// The folders no output goes into: VibeServe's own and the other place's (`also`). Only the
/// own ones decide whether the settings are read (one of the other place's kept on a server
/// stops nothing).
fn own_folders(s: &Services) -> Vec<PathBuf> {
    mine(s).into_iter().chain(s.also.iter().cloned()).collect()
}

/// A saved root or log folder as a path: a portable copy's `?:\rest` on its drive of today; an
/// installed copy takes no such folder (the default instead), as the window resolves them.
fn resolved(mut p: crate::Prefs, s: &Services) -> crate::Prefs {
    let at = |t: Option<String>| t.and_then(|t| crate::portable::resolve_root(&t, s.drive)).map(|p| p.to_string_lossy().into_owned());
    p.root = at(p.root);
    p.log_folder = at(p.log_folder);
    p
}

// ---------- the window's settings, read only ----------

/// prefs.json read only, through the path rule and the capped reader, parsed here (the window's
/// store sets a garbled file aside: never used here): the window's prefs as the window cleans them
/// (`Prefs::sanitized`), defaults when the file is missing, damaged or unreadable (the window
/// itself then starts on its defaults), and which.
fn read_prefs(s: &Services) -> (crate::Prefs, &'static str) {
    let path = s.paths.config.join("prefs.json");
    let Ok(c) = guard::check_path(&path, &s.cwd, s) else { return (crate::Prefs::default(), "unreadable") };
    match guard::read_capped(&c, PREFS_CAP) {
        Ok(b) => match serde_json::from_slice::<crate::Prefs>(b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&b)) {
            Ok(p) => (resolved(p.sanitized(), s), "read"),
            Err(_) => (crate::Prefs::default(), "damaged"),
        },
        Err(guard::ReadRefusal::Missing) => (crate::Prefs::default(), "missing"),
        Err(_) => (crate::Prefs::default(), "unreadable"),
    }
}

/// The servers of the places the settings name (root, log folder): taken for those paths only.
fn saved<'a>(p: &crate::Prefs, s: &'a Services) -> Saved<'a> {
    Saved { servers: p.root.iter().chain(&p.log_folder).filter_map(|t| guard::server_of(t)).collect(), svc: s }
}

/// What the attributes say of a name, read without following it: a link (a name surrogate:
/// symbolic link, junction, mount point) or a file kept only in the cloud (reading it would
/// download it).
fn attr_word(attrs: u32, tag: u32) -> Option<&'static str> {
    const REPARSE: u32 = 0x400;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    if attrs & REPARSE != 0 && tag & 0x2000_0000 != 0 {
        Some("link")
    } else if attrs & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0 {
        Some("online_only")
    } else {
        None
    }
}

/// What `look` found at a name.
enum Looked {
    /// Nothing there (not found, no such folder, a name no file can have).
    Missing,
    /// Its attributes and reparse tag.
    Is(u32, u32),
    /// It could not be looked at (no access, in use): never opened through.
    Unknown,
}

/// What is at `units` (exact UTF-16, a full path), looked at as itself, never followed. The
/// attributes and tag come from the shared guard's `stat_handle`, which reads the basic attributes
/// where a volume has no attribute-and-tag query (FAT32 and exFAT answer error 87: every step on a
/// stick read as "could not be looked at" before), a reparse bit there being a link of no known
/// kind.
fn look(units: &[u16]) -> Looked {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    let w: Vec<u16> = units.iter().copied().chain([0]).collect();
    // SAFETY: a NUL-ended path; attributes only, the link itself (never followed).
    let h = unsafe { CreateFileW(w.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        let e = std::io::Error::last_os_error();
        return if matches!(e.raw_os_error(), Some(2 | 3 | 123 | 161)) { Looked::Missing } else { Looked::Unknown };
    }
    // SAFETY: the handle just opened, owned (and closed once) by the File from here on.
    let f = unsafe { std::fs::File::from_raw_handle(h as _) };
    match guard::stat_handle(&f) {
        Ok(e) => Looked::Is(e.attributes, e.tag),
        Err(_) => Looked::Unknown,
    }
}

/// The root folder as the window has it.
struct RootView {
    /// As saved (or the default), for the document.
    path: String,
    saved: bool,
    on_share: bool,
    state: &'static str,
    detail: Option<String>,
    root: Option<paths::Root>,
}

impl RootView {
    fn json(&self) -> J {
        obj! { "path" => self.path.clone(), "saved" => self.saved, "on_share" => self.on_share, "state" => self.state, "detail" => self.detail.clone() }
    }
}

/// The root as the window opens it (`Root::open_why`, never creating the default): the saved
/// folder or the default, through the path rule (a share only on the server it was saved on), a
/// file named as the root meaning its folder (the window's own rule), every user's profile folder
/// refused as the window refuses it.
fn root_view(p: &crate::Prefs, s: &Services) -> RootView {
    let (text, is_saved) = match &p.root {
        Some(r) => (r.clone(), true),
        None => (s.paths.default_root.to_string_lossy().into_owned(), false),
    };
    let mut v = RootView { on_share: on_share(&text, s), path: text.clone(), saved: is_saved, state: "ok", detail: None, root: None };
    let places = saved(p, s);
    let c = match guard::check_path(Path::new(&text), &s.cwd, &places) {
        Ok(c) => c,
        Err(r) => {
            v.state = r.word();
            return v;
        }
    };
    let c = match (s.probe)(&c) {
        Probe::Folder => c,
        Probe::File => match c.parent() {
            Some(up) if (s.probe)(&up) == Probe::Folder => up,
            _ => {
                v.state = "not_a_folder";
                return v;
            }
        },
        Probe::Missing => {
            v.state = if is_saved { "missing" } else { "not_made" };
            return v;
        }
        Probe::Device => {
            v.state = "device";
            return v;
        }
        Probe::Elsewhere => {
            v.state = "link_elsewhere";
            return v;
        }
        Probe::Unknown => {
            v.state = "unknown_folder";
            return v;
        }
    };
    let mut profiles = vec![s.paths.profile.clone()];
    profiles.extend(s.paths.others.iter().cloned());
    match paths::Root::open_why(c.as_path(), false, &profiles) {
        Ok(r) => {
            // The app's own folders are never served, as the window keeps them out: each one
            // that passes the path rule, as the window names it.
            let log = p.log_folder.as_ref().map_or_else(|| s.paths.local_data.join("syslog"), PathBuf::from);
            let kept: Vec<PathBuf> = paths::app_folders(&s.paths, s.portable.as_deref(), &log).into_iter().filter(|f| guard::check_path(f, &s.cwd, &places).is_ok()).collect();
            r.keep_out(&kept);
            v.root = Some(r);
        }
        Err(e) => {
            v.state = match e {
                RootError::NotMade(_) => "not_made",
                RootError::NotThere => "missing",
                RootError::Denied => "denied",
                RootError::NotOpened(d) | RootError::NotRead(d) => {
                    v.detail = Some(d);
                    "unreadable"
                }
                RootError::File => "not_a_folder",
                RootError::WholeDrive => "whole_drive",
                RootError::Profile => "profile",
                RootError::HoldsProfile => "holds_profile",
            }
        }
    }
    v
}

/// One day's file in the log folder.
#[derive(Clone, Debug)]
struct DayFile {
    day: i64,
    name: String,
    bytes: u64,
    /// FILETIME.
    modified: u64,
    online_only: bool,
}

/// The log folder as the window has it, and its day files, newest first.
struct LogView {
    folder: String,
    saved: bool,
    on_share: bool,
    to_file: bool,
    state: &'static str,
    /// The folder as checked (for the files in it).
    checked: Option<Checked>,
    files: Vec<DayFile>,
    links_skipped: u64,
    /// Files named like a day file whose date does not exist or is after tomorrow (at most
    /// `FILES_SHOWN` kept), and how many there were: none the window wrote, never read.
    odd: Vec<(String, &'static str)>,
    odd_total: u64,
    /// The folder held more entries than are looked at.
    cut: bool,
}

/// The log folder (the saved one, or the app's own) and the day files in it (names exactly
/// `syslog-YYYY-MM-DD.log`), newest first; links and folders of that name are never counted as
/// files (a link is skipped and counted), and the folder itself goes through the path rule.
fn log_view(p: &crate::Prefs, s: &Services) -> LogView {
    let (text, is_saved) = match &p.log_folder {
        Some(f) => (f.clone(), true),
        None => (s.paths.local_data.join("syslog").to_string_lossy().into_owned(), false),
    };
    let mut v = LogView { on_share: on_share(&text, s), folder: text.clone(), saved: is_saved, to_file: p.log_to_file, state: "ok", checked: None, files: Vec::new(), links_skipped: 0, odd: Vec::new(), odd_total: 0, cut: false };
    let today = date(&stamp_of((s.now_ms)())[..10]).unwrap_or(i64::MAX / 2);
    let c = match guard::check_path(Path::new(&text), &s.cwd, &saved(p, s)) {
        Ok(c) => c,
        Err(r) => {
            v.state = r.word();
            return v;
        }
    };
    match (s.probe)(&c) {
        Probe::Folder => {}
        Probe::Missing => {
            v.state = "none";
            return v;
        }
        Probe::File | Probe::Device => {
            v.state = "not_a_folder";
            return v;
        }
        Probe::Elsewhere => {
            v.state = "link_elsewhere";
            return v;
        }
        Probe::Unknown => {
            v.state = "unknown_folder";
            return v;
        }
    }
    let Ok(rd) = std::fs::read_dir(c.as_path()) else {
        v.state = "unreadable";
        return v;
    };
    for (n, e) in rd.enumerate() {
        if n >= FOLDER_CAP {
            v.cut = true;
            break;
        }
        let Ok(e) = e else { continue };
        let Some(name) = e.file_name().to_str().map(str::to_string) else { continue };
        let Some(day) = syslog::day_of_name(&name) else { continue };
        // The window's reader takes any day up to 31 (its pruning, left as it is): a date that
        // does not exist (2026-02-30 would read as 2026-03-02) is no file the window wrote, nor is
        // one after tomorrow.
        let odd = if format!("syslog-{}.log", day_text(day)) != name {
            Some("bad_date")
        } else if day > today + 1 {
            Some("future_date")
        } else {
            None
        };
        if let Some(why) = odd {
            v.odd_total += 1;
            if v.odd.len() < FILES_SHOWN {
                v.odd.push((name, why));
            }
            continue;
        }
        // The entry's own attributes (the folder listing's, never following a link).
        let Ok(m) = e.metadata() else { continue };
        use std::os::windows::fs::MetadataExt;
        // A name surrogate (symbolic link, junction, mount point): Rust's `is_symlink` on Windows.
        // A cloud placeholder's reparse point is none: it is a file, kept only online maybe.
        if m.file_type().is_symlink() {
            v.links_skipped += 1;
            continue;
        }
        if m.is_dir() {
            continue;
        }
        let online_only = attr_word(m.file_attributes(), 0) == Some("online_only");
        v.files.push(DayFile { day, name, bytes: m.len(), modified: m.last_write_time(), online_only });
    }
    v.files.sort_by(|a, b| b.day.cmp(&a.day).then_with(|| a.name.cmp(&b.name)));
    v.checked = Some(c);
    v
}

/// A FILETIME as local RFC 3339 (ms); None for 0.
fn ft_rfc3339(ft: u64) -> Option<String> {
    let ms = (i64::try_from(ft).ok()? - EPOCH_FT) / 10_000;
    if ft == 0 { None } else { core::rfc3339_ms(ms) }
}

/// Days since 1970 as `YYYY-MM-DD`.
fn day_text(day: i64) -> String {
    let (y, m, d) = core::civil_from_days(day);
    format!("{y:04}-{m:02}-{d:02}")
}

// ---------- status ----------

const KINDS: [(Kind, &str, &str); 3] = [(Kind::Tftp, "tftp", "TFTP"), (Kind::Syslog, "syslog", "syslog"), (Kind::Http, "http", "HTTP")];

/// `need_of`'s answer as a code.
fn reach_word(n: &Need) -> &'static str {
    match n {
        Need::Nothing => "this_pc",
        Need::Off => "off",
        Need::BlockAll => "block_all",
        Need::Covered => "covered",
        Need::Public => "not_private",
        Need::Rule => "rule_needed",
        Need::Reading | Need::ReadFailed(_) => "unknown",
    }
}

/// A reach in words, for `summary`. `blocked`: a block rule for the window's exe covers the
/// server's port, which beats whatever rule lets it in.
fn reach_words(reach: &str, rule_active: bool, blocked: bool) -> &'static str {
    match (reach, rule_active) {
        ("rule_needed" | "covered", _) if blocked => "blocked by Windows' own block rule for VibeServe.exe",
        ("rule_needed", true) => "let in by VibeServe's own rule",
        ("rule_needed", false) => "needs VibeServe's own rule (the window asks for it when the server starts)",
        ("covered", _) => "let in by a rule of the person's",
        ("off", _) => "not filtered (the firewall is off)",
        ("block_all", _) => "blocked (the firewall blocks all incoming connections)",
        ("not_private", _) => "this PC only (no Private network)",
        ("this_pc", _) => "this PC only (bound to loopback)",
        _ => "not known",
    }
}

fn status_cmd(s: &Services, call: &Call, off_pc: bool) -> J {
    // Off this PC (a profile kept on a server): the window's defaults, its settings not read and
    // none of its own folders opened (WISHLIST "soften": the rest is Windows' own tables).
    let (prefs, settings) = if off_pc { (crate::Prefs::default(), "not_read") } else { read_prefs(s) };
    let private = call.parsed().flag("--private");
    // The window: its exe beside this one, and its processes now.
    let procs = s.window_exe.as_ref().and_then(|e| s.sys.processes_of(e));
    let pids: Vec<u32> = procs.iter().flat_map(|p| &p.found).map(|(p, _)| *p).collect();
    // None of its processes found while some of its file name could not be checked: not known.
    let running = match &procs {
        Some(p) if p.found.is_empty() && p.not_checked > 0 => None,
        Some(p) => Some(!p.found.is_empty()),
        None => None,
    };
    let not_checked = procs.as_ref().map(|p| p.not_checked);
    let fw = s.sys.firewall();
    // The servers.
    let mut servers = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut reaches: Vec<String> = Vec::new();
    let mut saved_ports: Vec<(bool, u16)> = Vec::new();
    for (kind, key, name) in KINDS {
        let sp = prefs.server(kind);
        let ports = firewall::ports_for(kind, Some(sp.port), prefs.syslog_udp, prefs.syslog_tcp);
        saved_ports.extend(&ports);
        let mut held = Vec::new();
        for &(tcp, port) in &ports {
            for (pid, addr) in s.sys.listeners(tcp, port).unwrap_or_default() {
                held.push((tcp, pid, addr));
            }
        }
        let mine: Vec<&(bool, u32, IpAddr)> = held.iter().filter(|h| pids.contains(&h.1)).collect();
        let serving = !mine.is_empty();
        let listening = if !serving {
            "no"
        } else if mine.iter().any(|h| !h.2.is_loopback()) {
            "network"
        } else {
            "this_pc"
        };
        let loopback = crate::listen::Bind::from_key(&sp.bind).is_some_and(|b| b.loopback());
        let reach = match (&s.window_exe, &fw) {
            (_, _) if loopback => "this_pc",
            (Some(exe), read) => reach_word(&firewall::need_of(Some(read), exe, &ports)),
            (None, _) => "unknown",
        };
        let rule_active = match &fw {
            Ok((_, rules)) => !ports.is_empty() && ports.iter().all(|&(tcp, port)| rules.iter().any(|r| firewall::is_ours(r) && r.enabled && r.inbound && r.allow && (r.protocol == if tcp { 6 } else { 17 }) && r.ports.trim() == port.to_string() && firewall::owner_of(r).is_some_and(|o| s.sys.alive(o)))),
            Err(_) => false,
        };
        let protocols: Vec<J> = ports.iter().map(|(tcp, _)| J::from(if *tcp { "tcp" } else { "udp" })).collect();
        let held_total = held.len();
        let held_by: Vec<J> = held
            .iter()
            .take(32)
            .map(|(tcp, pid, addr)| obj! { "protocol" => if *tcp { "tcp" } else { "udp" }, "pid" => *pid, "process" => s.sys.process_name(*pid), "address" => shown_ip(*addr, private), "window" => pids.contains(pid) })
            .collect();
        if serving {
            let proto = ports.iter().map(|(t, p)| format!("{} {p}", if *t { "TCP" } else { "UDP" })).collect::<Vec<_>>().join(" and ");
            words.push(format!("{name} on {proto} ({})", if listening == "network" { "listening beyond this PC" } else { "this PC only" }));
        }
        let blocked = s.window_exe.as_ref().is_some_and(|exe| firewall::blocked_now(Some(&fw), exe, &ports));
        reaches.push(format!("{name} {}", reach_words(reach, rule_active, blocked)));
        servers.push(obj! {
            "server" => key, "port" => u32::from(sp.port), "bind" => shown_bind(&sp.bind, private), "protocols" => protocols, "serving" => serving, "listening" => listening,
            "held_by" => held_by, "held_by_total" => held_total, "reach" => reach, "rule_active" => rule_active,
        });
    }
    // The ports the window holds that its saved settings do not name: a port changed with
    // `settings set` (or in another window) after it started, which it keeps until it starts again.
    // From Windows' own tables, so the summary never says it serves nothing while it still does.
    let other: Option<Vec<(bool, u16, IpAddr)>> = if pids.is_empty() {
        Some(Vec::new())
    } else {
        [false, true].into_iter().try_fold(Vec::new(), |mut acc, tcp| {
            acc.extend(s.sys.ports_of(tcp, &pids)?.into_iter().filter(|(port, _)| !saved_ports.contains(&(tcp, *port))).map(|(port, addr)| (tcp, port, addr)));
            Some(acc)
        })
    };
    // Every one is named: a UDP one may also be a TFTP transfer's own port while it runs, which
    // the summary then says, since which range Windows hands those out from cannot be known here.
    let mut other_names: Vec<String> = Vec::new();
    for (tcp, port, _) in other.iter().flatten() {
        let n = format!("{} {port}", if *tcp { "TCP" } else { "UDP" });
        if !other_names.contains(&n) {
            other_names.push(n);
        }
    }
    let other_udp = other_names.iter().any(|n| n.starts_with("UDP"));
    let other_words = match other_names.len() {
        0 => String::new(),
        n if n > 8 => format!("{} and {} more ports", other_names[..8].join(", "), n - 8),
        _ => other_names.join(" and "),
    };
    let other_json = match &other {
        Some(o) => J::Arr(o.iter().take(32).map(|(tcp, port, addr)| obj! { "protocol" => if *tcp { "tcp" } else { "udp" }, "port" => u32::from(*port), "address" => shown_ip(*addr, private) }).collect()),
        None => J::Null,
    };
    // The firewall as read.
    let firewall_json = match &fw {
        Ok((st, rules)) => {
            let ours: Vec<&firewall::Rule> = rules.iter().filter(|r| firewall::is_ours(r)).collect();
            let stale = ours.iter().filter(|r| firewall::owner_of(r).is_none_or(|o| !s.sys.alive(o))).count();
            let blocks = s.window_exe.as_ref().map_or(0, |e| rules.iter().filter(|r| firewall::blocks_this_exe(r, e)).count());
            let profiles: Vec<J> = st.profiles.split(", ").filter(|p| !p.is_empty()).map(J::from).collect();
            let list: Vec<J> = ours
                .iter()
                .take(32)
                .map(|r| obj! { "protocol" => match r.protocol { 6 => "tcp", 17 => "udp", _ => "any" }, "ports" => r.ports.clone(), "enabled" => r.enabled, "private_only" => r.profiles == firewall::PRIVATE, "owner_running" => firewall::owner_of(r).is_some_and(|o| s.sys.alive(o)) })
                .collect();
            obj! { "read" => true, "error" => J::Null, "enabled" => st.enabled, "block_all" => st.block_all, "profiles" => profiles, "private" => st.active & firewall::PRIVATE != 0, "vibeserve_rules" => list, "stale_rules" => stale, "block_rules" => blocks }
        }
        Err(e) => obj! { "read" => false, "error" => e.clone(), "enabled" => J::Null, "block_all" => J::Null, "profiles" => J::Null, "private" => J::Null, "vibeserve_rules" => J::Arr(Vec::new()), "stale_rules" => J::Null, "block_rules" => J::Null },
    };
    let (root, log) = if off_pc {
        (
            RootView { path: String::new(), saved: false, on_share: false, state: "off_pc", detail: None, root: None },
            LogView { folder: String::new(), saved: false, on_share: false, to_file: false, state: "off_pc", checked: None, files: Vec::new(), links_skipped: 0, odd: Vec::new(), odd_total: 0, cut: false },
        )
    } else {
        (root_view(&prefs, s), log_view(&prefs, s))
    };
    let files: Vec<J> = log.files.iter().map(|f| obj! { "day" => day_text(f.day), "file" => f.name.clone(), "bytes" => f.bytes, "modified" => ft_rfc3339(f.modified), "online_only" => f.online_only }).collect();
    let file_count = log.files.len();
    // The summary: counts and words only.
    let mut sum = match running {
        None if s.window_exe.is_none() => "VibeServe.exe is not beside this command line, so whether the window runs is not known".to_string(),
        None if not_checked.is_some_and(|n| n > 0) => "Whether the VibeServe window runs is not known: a process of its name runs from a place that was not opened to check it".to_string(),
        None => "Whether the VibeServe window runs could not be read".to_string(),
        Some(false) => "The VibeServe window is not running: nothing is served".to_string(),
        Some(true) if words.is_empty() && other_udp => format!("The VibeServe window is running and holds {other_words}, which its saved settings do not name: a port it started with and keeps until it starts again, or a TFTP transfer under way"),
        Some(true) if words.is_empty() && !other_names.is_empty() => format!("The VibeServe window is running and holds {other_words}, which its saved settings do not name: it keeps the ports it started with until it starts again"),
        Some(true) if words.is_empty() => "The VibeServe window is running and serves nothing".to_string(),
        Some(true) if other_udp => format!("The VibeServe window is serving {}, and also holds {other_words}, which its saved settings do not name: a port it started with, or a TFTP transfer under way", words.join(", ")),
        Some(true) if !other_names.is_empty() => format!("The VibeServe window is serving {}, and also holds {other_words}, which its saved settings do not name", words.join(", ")),
        Some(true) => format!("The VibeServe window is serving {}", words.join(", ")),
    };
    sum.push_str(&format!(". Firewall reach: {}.", reaches.join(", ")));
    sum.push_str(match root.state {
        "off_pc" => " VibeServe's own folders are not on this PC, so its settings were not read (the window's defaults are shown) and the root was not looked at.",
        "ok" => " The root folder can be served.",
        "not_made" => " The root folder is not made yet (the window makes it when it starts).",
        _ => " The root folder cannot be served as it is.",
    });
    sum.push_str(&match (file_count, log.to_file) {
        _ if off_pc => String::new(),
        (0, false) => " No syslog file; Log to file is off.".to_string(),
        (0, true) => " No syslog file yet; Log to file is on.".to_string(),
        (n, on) => format!(" {} syslog file{}; Log to file is {}.", n, if n == 1 { "" } else { "s" }, if on { "on" } else { "off" }),
    });
    if !matches!(settings, "read" | "missing" | "not_read") {
        sum.push_str(" The settings file could not be used, so the window uses its defaults.");
    }
    let processes: Vec<J> = procs.iter().flat_map(|p| &p.found).map(|(pid, t)| obj! { "pid" => *pid, "started" => ft_rfc3339(*t) }).collect();
    let mut log_json = obj! {
        "to_file" => log.to_file, "folder" => log.folder.clone(), "saved" => log.saved, "on_share" => log.on_share, "state" => log.state,
    };
    core::put_list(&mut log_json, call.parsed(), "files", files);
    log_json.set("links_skipped", log.links_skipped);
    log_json.set("names_skipped", log.odd_total);
    if log.cut {
        log_json.set("more", true);
    }
    J::result(
        sum,
        vec![
            ("settings", J::from(settings)),
            ("window", obj! { "exe" => s.window_exe.as_ref().map(|e| e.to_string_lossy().into_owned()), "running" => running, "processes" => processes, "not_checked" => not_checked, "other_ports" => other_json, "other_ports_total" => other.as_ref().map(Vec::len) }),
            ("servers", J::Arr(servers)),
            ("firewall", firewall_json),
            ("root", root.json()),
            ("log", log_json),
            ("withheld", core::withheld(private, &["global_ipv6"])),
        ],
    )
}

// ---------- settings set: the window's controls, from the command line ----------

/// A setting's new value, judged.
#[derive(Clone, Debug, PartialEq)]
enum Val {
    /// A folder (None: the window's default).
    Folder(Option<String>),
    Flag(bool),
    Port(u16),
    /// A bind key as the window saves it (`all`, `127.0.0.1`, an address of this PC).
    Bind(String),
}

/// The server a `<server>-port` or `<server>-bind` key is of.
fn key_kind(key: &str) -> Kind {
    match key.split('-').next() {
        Some("tftp") => Kind::Tftp,
        Some("http") => Kind::Http,
        _ => Kind::Syslog,
    }
}

/// A setting as a document shows it: a folder or a bind as text (null: the default folder), a
/// flag as on/off, a port as a number.
fn setting_json(p: &crate::Prefs, key: &str) -> J {
    match key {
        "root" => J::from(p.root.clone()),
        "log-folder" => J::from(p.log_folder.clone()),
        "log-to-file" => J::from(if p.log_to_file { "on" } else { "off" }),
        "syslog-udp" => J::from(if p.syslog_udp { "on" } else { "off" }),
        "syslog-tcp" => J::from(if p.syslog_tcp { "on" } else { "off" }),
        k if k.ends_with("-port") => J::from(u32::from(p.server(key_kind(k)).port)),
        k => J::from(p.server(key_kind(k)).bind.clone()),
    }
}

/// The value put where the window's own control puts it (the window's `save_prefs` calls: the
/// root, the log folder, Log to file, a server's port and bind, syslog's protocols).
fn put_setting(p: &mut crate::Prefs, key: &str, v: &Val) {
    match (key, v) {
        ("root", Val::Folder(f)) => p.root = f.clone(),
        ("log-folder", Val::Folder(f)) => p.log_folder = f.clone(),
        ("log-to-file", Val::Flag(b)) => p.log_to_file = *b,
        ("syslog-udp", Val::Flag(b)) => p.syslog_udp = *b,
        ("syslog-tcp", Val::Flag(b)) => p.syslog_tcp = *b,
        (k, Val::Port(n)) => p.server_mut(key_kind(k)).port = *n,
        (k, Val::Bind(b)) => p.server_mut(key_kind(k)).bind = b.clone(),
        _ => {}
    }
}

/// The new value as the window's control would take it, judged before anything is written: a
/// folder through the path rule (a share only on a server with a drive letter mapped to it) and
/// then as the window opens it (`root_view`, `log_view`: a root it would not serve, a log folder it
/// cannot use, refused with its word in `detail`); an address only one the window's picker offers
/// now (`listen::adapters`); a port the window's field takes (`view::parse_port`).
fn judge_setting(key: &str, value: &str, s: &Services) -> Result<Val, Failure> {
    match key {
        "root" | "log-folder" => {
            let state = if key == "root" { "root_refused" } else { "log_folder_refused" };
            let refused = |why: &str| Failure::refused("The window would not use that folder there, so nothing was written.", state).with_value(OsStr::new(value)).with_detail(why.to_string());
            if value == "default" {
                return Ok(Val::Folder(None));
            }
            let c = guard::check_path(Path::new(value), &s.cwd, s).map_err(|r| refused(r.word()))?;
            if (s.probe)(&c) != Probe::Folder {
                return Err(refused("not_a_folder"));
            }
            let text = c.shown().to_string_lossy().into_owned();
            let (mut cand, _) = read_prefs(s);
            if key == "root" {
                cand.root = Some(text.clone());
                let v = root_view(&cand, s);
                if v.state != "ok" {
                    return Err(refused(v.state));
                }
            } else {
                cand.log_folder = Some(text.clone());
                let v = log_view(&cand, s);
                if v.state != "ok" {
                    return Err(refused(v.state));
                }
            }
            Ok(Val::Folder(Some(text)))
        }
        "log-to-file" | "syslog-udp" | "syslog-tcp" => Ok(Val::Flag(value == "on")),
        k if k.ends_with("-port") => Ok(Val::Port(crate::view::parse_port(value).unwrap_or(1))),
        _ => {
            let key_of = |v: &str| crate::listen::Bind::from_key(v).map(|b| b.key());
            let offered = match value {
                "all" => Some("all".to_string()),
                crate::view::LOOPBACK => Some(crate::view::LOOPBACK.to_string()),
                v => key_of(v).filter(|k| (s.adapters)().unwrap_or_default().iter().any(|a| a.bind().key() == *k)),
            };
            offered.map(Val::Bind).ok_or_else(|| Failure::refused("That is not an address this PC has now (the window offers all, 127.0.0.1 and this PC's own addresses), so nothing was written.", "not_on_this_pc").with_value(OsStr::new(value)))
        }
    }
}

/// The refusal for a portable copy whose `VibeServe-data`, or its `config` or `local`, is a link
/// (`portable::data_link`): the folder that is the link, named as it sits beside the exe
/// (`VibeServe-data\config`), with its full path.
fn data_link_refusal(dir: &Path, what: &str) -> Failure {
    let link = crate::portable::data_link(dir).unwrap_or_else(|| dir.join(crate::portable::DATA));
    let named = link.strip_prefix(dir).unwrap_or(&link).display().to_string();
    Failure::refused(format!("{named} beside the exe leads elsewhere through a link, which the command line never follows, so nothing was {what}."), "link").with_path(&link)
}

/// One change of prefs.json, as `store_lock::update_locked` makes it (the family's lock taken,
/// waited for 5 s; the file read afresh by the held folder's handle, capped; the change; the
/// result written whole by that handle, a temporary file then a rename), with the one thing the
/// window's own store adds: a file saved with a UTF-8 byte order mark reads as its settings
/// (the window's `unbom`). A file that does not parse is never written (`damaged`).
fn change_prefs<T>(s: &Services, change: impl FnOnce(&mut crate::Prefs) -> Result<T, Failure>) -> Result<T, Failure> {
    use crate::store_lock::NotTaken;
    let refused = |w: &'static str| Failure::refused("The window's settings file or its folder could not be written as a plain file of VibeServe's own on this PC, so nothing was written.", core::declared_state(&APP, w).unwrap_or("io"));
    let damaged = || Failure::refused("The window's settings file does not read as its settings, so nothing was written; the window rewrites it at its next save.", "damaged");
    // A portable copy whose window never saved: its VibeServe-data, the one folder above the
    // settings folder, made first (the lock makes only the settings folder itself). A link at that
    // name is refused here: the lock's folder check would go through it.
    if let Some(dir) = &s.portable {
        let _ = crate::portable::make_data_root(dir);
        if crate::portable::data_root_is_link(dir) {
            return Err(data_link_refusal(dir, "written"));
        }
    }
    let held = crate::store_lock::take(&s.paths.config, "prefs.json", crate::store_lock::COMPANION_WAIT).map_err(|e| match e {
        NotTaken::Unavailable(w) => refused(w),
        NotTaken::Busy | NotTaken::Stuck | NotTaken::NotOurs => Failure::new("busy", "The window's settings were being written for 5 s, so nothing was written.").with_state("settings_busy"),
    })?;
    let mut p: crate::Prefs = match held.folder().read_capped("prefs.json", PREFS_CAP) {
        Ok(b) => serde_json::from_slice(b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&b)).map_err(|_| damaged())?,
        Err(guard::ReadRefusal::Missing) => crate::Prefs::default(),
        Err(guard::ReadRefusal::TooBig) => return Err(damaged()),
        Err(e) => return Err(refused(e.word())),
    };
    let out = change(&mut p)?;
    let body = serde_json::to_vec_pretty(&p).map_err(|_| refused("io"))?;
    if body.len() as u64 > PREFS_CAP {
        return Err(refused("io"));
    }
    held.folder().write("prefs.json", &body, true).map_err(|e| refused(e.word()))?;
    Ok(out)
}

/// `settings set <key> <value>`: judged as the window's control judges it (`judge_setting`), then
/// written into prefs.json as the window's settings store writes it (the newest file read, the one
/// change put on it, written whole) but under the family's journal lock (`store_lock::update_locked`):
/// the window's store takes the same lock for its writes (`Store::locked`), so neither drops the
/// other's change. A file that does not parse is never written.
fn settings_cmd(key: &str, value: &str, s: &Services) -> Result<J, Failure> {
    let v = judge_setting(key, value, s)?;
    // Kept as the window keeps it: a portable copy's folder on its own drive as `?:\rest`; shown
    // as the path it is today.
    let kept = match &v {
        Val::Folder(Some(t)) => Val::Folder(Some(crate::portable::keep_root(t, s.drive))),
        other => other.clone(),
    };
    let (before, after) = change_prefs(s, |p| {
        let before = setting_json(&resolved(p.clone(), s), key);
        // The window keeps syslog on at least one protocol (it saves none of a change to neither).
        if v == Val::Flag(false) && ((key == "syslog-udp" && !p.syslog_tcp) || (key == "syslog-tcp" && !p.syslog_udp)) {
            return Err(Failure::refused("Syslog listens on UDP, TCP or both: the other one is off, so nothing was written.", "last_protocol"));
        }
        put_setting(p, key, &kept);
        Ok((before, setting_json(&resolved(p.clone(), s), key)))
    })?;
    let procs = s.window_exe.as_ref().and_then(|e| s.sys.processes_of(e));
    let running = procs.map(|p| !p.found.is_empty());
    let summary = match running {
        Some(true) => format!("{key} is saved; the open window keeps its own until it starts again."),
        _ => format!("{key} is saved; the window takes it when it starts."),
    };
    Ok(J::result(summary, vec![("setting", obj! { "key" => key, "value" => after, "before" => before }), ("window_running", J::from(running))]))
}

// ---------- firewall allow: the window's prompt, in an elevated shell ----------

/// `firewall allow <server>`: in a shell already elevated, the rules the window's firewall prompt
/// has its helper add (`firewall::NewRule::server`: inbound, allow, VibeServe.exe only, the
/// local subnet only, Private networks only), tagged with the running window. They outlive it
/// unless the window has a helper session of its own: that helper removes every rule tagged with
/// the window (`firewall::mine`), these included. Left over, a window starting later finds them
/// and offers to remove them (a UAC prompt then). Refused
/// from an elevated shell of another account than the window's (`other_account`): rules tagged
/// with that account are never the window's to remove. Nothing rests on a file anyone could
/// plant (the elevated-shell rule): the server and port from this line, the program
/// (VibeServe.exe beside this exe, on a fixed local drive, and a portable copy's only inside the
/// user's folder), the owner (its running process) and
/// its user from Windows. Unelevated: `needs_admin`.
fn allow_cmd(server: Kind, port: u16, udp: bool, tcp: bool, s: &Services) -> Outcome<J> {
    if s.elevated != Some(true) {
        return Outcome::fail(Failure::refused("This shell is not elevated, so no firewall rule was added (it never asks for administrator rights itself).", "needs_admin"));
    }
    let Some(exe) = s.window_exe.clone().filter(|e| crate::dialogs::local_fixed(e)) else {
        return Outcome::fail(Failure::refused("VibeServe.exe beside this command line is not a file on a fixed local drive, so no rule names it.", "exe_refused"));
    };
    // A portable copy outside the user's own folder (C:\Tools, say) sits where other accounts can
    // often write, the place the installer refuses for that reason: a rule that outlives the
    // window must not name an exe another account could replace. The window's own prompt still
    // serves it (its rules go when the window closes).
    // `exe` is where Windows says the file really is, so a user folder moved by a junction is
    // compared by where it really is too (looked up on a fixed drive only).
    let profile = &s.paths.profile;
    let inside = in_profile(&exe, profile) || (crate::dialogs::local_fixed(profile) && in_profile(&exe, &crate::portable::final_path(profile)));
    if s.portable.is_some() && !inside {
        return Outcome::fail(Failure::refused("This portable VibeServe is not inside your user folder, where another account may be able to replace VibeServe.exe, so no lasting rule names it. The window's own firewall prompt still works: its rules go when the window closes.", "exe_refused"));
    }
    let Some((pid, started)) = s.sys.processes_of(&exe).and_then(|p| p.found.first().copied()) else {
        return Outcome::fail(Failure::refused("No VibeServe window runs: the rules are tagged with a running window.", "window_not_running"));
    };
    // The rules name this shell's user; only the window's own user's leftovers are ever that
    // window's to remove, so an elevated shell of another account adds none.
    let me = firewall::user_sid();
    if me.is_empty() || s.sys.process_user(pid).as_deref() != Some(me) {
        return Outcome::fail(Failure::refused("This elevated shell runs as another account than the VibeServe window (or that could not be told), so no rule was added: the window could never remove rules of that account.", "other_account"));
    }
    let existing = match s.sys.firewall() {
        Ok((_, rules)) => rules,
        Err(e) => return Outcome::fail(Failure::refused("Windows Firewall's rules could not be read, so none was added.", "rule_failed").with_detail(e)),
    };
    let owner = firewall::Owner { pid, started };
    let purpose = match server {
        Kind::Tftp => firewall::Purpose::Tftp,
        Kind::Syslog => firewall::Purpose::Syslog,
        Kind::Http => firewall::Purpose::Http,
    };
    let mut rows = Vec::new();
    let (mut added, mut failed) = (0, 0);
    let mut detail = None;
    for (is_tcp, port) in firewall::ports_for(server, Some(port), udp, tcp) {
        let n = firewall::NewRule::server(&exe, purpose, is_tcp, port, owner, firewall::user_sid());
        let state = if existing.iter().any(|r| n.matches(r)) {
            "present"
        } else {
            match (s.fw_add)(&n) {
                Ok(()) => {
                    added += 1;
                    "added"
                }
                Err(e) => {
                    failed += 1;
                    detail.get_or_insert(e);
                    "failed"
                }
            }
        };
        rows.push(obj! { "protocol" => if is_tcp { "tcp" } else { "udp" }, "port" => u32::from(port), "state" => state });
    }
    let name = purpose.words();
    let summary = match (added, failed) {
        (_, 0) if firewall::blocked(&existing, &exe, &firewall::ports_for(server, Some(port), udp, tcp), firewall::PRIVATE) => format!("Windows' own block rule for VibeServe.exe still blocks devices from the {name} server, and it beats any allow rule: delete it or turn it off in Windows Firewall's inbound rules ({added} rule{} added). The rules stay after the window closes, unless its own firewall prompt was allowed too (its helper then removes them with its own), until a window starting later removes them (Windows then asks for administrator rights).", if added == 1 { "" } else { "s" }),
        (_, 0) => format!("The {name} server's port is open to the local subnet on Private networks for VibeServe.exe ({added} rule{} added). The rules stay after the window closes, unless its own firewall prompt was allowed too (its helper then removes them with its own), until a window starting later removes them (Windows then asks for administrator rights).", if added == 1 { "" } else { "s" }),
        _ => format!("{failed} of the {name} server's rules could not be added; {added} went in."),
    };
    let result = J::result(
        summary,
        vec![
            ("server", J::from(match server {
                Kind::Tftp => "tftp",
                Kind::Syslog => "syslog",
                Kind::Http => "http",
            })),
            ("program", J::from(exe.to_string_lossy().into_owned())),
            ("owner", obj! { "pid" => pid }),
            ("rules", J::Arr(rows)),
            ("profile", J::from("Private")),
            ("remote", J::from("LocalSubnet")),
        ],
    );
    let error = (failed > 0).then(|| {
        let f = if added > 0 { Failure::new("partial", "Some of the rules could not be added.") } else { Failure::refused("Windows Firewall refused the rules, so none was added.", "rule_failed") };
        let f = f.with_state("rule_failed");
        match detail {
            Some(d) => f.with_detail(d),
            None => f,
        }
    });
    Outcome { result: Some(result), error }
}

/// Whether an IPv6 address carries a hardware address: an EUI-64 interface id (ff:fe in its
/// middle).
fn eui64(a: &std::net::Ipv6Addr) -> bool {
    let o = a.octets();
    o[11] == 0xFF && o[12] == 0xFE
}

/// Whether an IPv6 address is personal data beside the point: global (2000::/3: this
/// network's prefix from its provider) or built from a hardware address; one that only carries
/// an IPv4 address (mapped, compatible, NAT64) is not, as IPv4 is not.
fn private6(a: &std::net::Ipv6Addr) -> bool {
    let s = a.segments();
    let v4_carrier = (s[..5] == [0; 5] && matches!(s[5], 0 | 0xFFFF)) || s[..6] == [0x64, 0xFF9B, 0, 0, 0, 0];
    !v4_carrier && (s[0] & 0xE000 == 0x2000 || eui64(a))
}

/// An IPv6 address masked by the family's rule (VibeLink's `mask6`, `layers.rs`), None when it is
/// not private: a global prefix keeps its first 32 bits (Teredo 2001::/32 keeps only that, 6to4
/// 2002::/16 only 2002), a link-local, site-local or unique-local prefix stays; an EUI-64
/// interface id keeps its maker part, any other id goes. "2a02:1234:x:x:x:x:x:x".
fn mask6(a: &std::net::Ipv6Addr) -> Option<String> {
    if !private6(a) {
        return None;
    }
    let s = a.segments();
    let mut g: Vec<String> = if s[0] == 0x2002 {
        vec!["2002".into(), "x".into(), "x".into(), "x".into()]
    } else if s[0] & 0xE000 == 0x2000 {
        vec![format!("{:x}", s[0]), format!("{:x}", s[1]), "x".into(), "x".into()]
    } else {
        s[..4].iter().map(|x| format!("{x:x}")).collect()
    };
    if eui64(a) {
        g.extend([format!("{:x}", s[4]), format!("{:x}", s[5]), format!("{:02x}xx", s[6] >> 8), "xxxx".into()]);
    } else {
        g.extend(["x", "x", "x", "x"].map(String::from));
    }
    Some(g.join(":"))
}

/// An address as shown: whole with --private, or when it is no personal data; masked
/// (`mask6`) otherwise.
fn shown_ip(a: IpAddr, private: bool) -> String {
    match a.to_canonical() {
        IpAddr::V6(v) if !private => mask6(&v).unwrap_or_else(|| v.to_string()),
        x => x.to_string(),
    }
}

/// The window's saved address to listen on as shown: `all` as it is, an address through
/// `shown_ip` (a scope after `%` kept).
fn shown_bind(b: &str, private: bool) -> String {
    let (addr, scope) = match b.split_once('%') {
        Some((a, z)) => (a, Some(z)),
        None => (b, None),
    };
    match addr.parse::<IpAddr>() {
        Ok(a) => scope.map_or_else(|| shown_ip(a, private), |z| format!("{}%{z}", shown_ip(a, private))),
        Err(_) => b.to_string(),
    }
}

// ---------- path ----------

/// The validator's refusal as a code.
fn refused_word(r: Refused) -> &'static str {
    match r {
        Refused::DriveLetter => "drive_letter",
        Refused::Unc => "network_path",
        Refused::Verbatim => "verbatim",
        Refused::DotComponent => "dot_step",
        Refused::EmptyComponent => "empty_step",
        Refused::Colon => "colon",
        Refused::Device => "device_name",
        Refused::TrailingDotOrSpace => "trailing_dot_or_space",
        Refused::Control => "control_character",
        Refused::BadCharacter => "bad_character",
        Refused::TooLong => "too_long",
    }
}

/// A miss as a code, and Windows' words for an I/O error.
fn miss_word(m: &Miss) -> (&'static str, Option<String>) {
    match m {
        Miss::NotFound => ("not_found", None),
        Miss::Outside => ("outside", None),
        Miss::Denied => ("denied", None),
        Miss::Busy => ("busy", None),
        Miss::Io(e) => ("io", Some(e.clone())),
    }
}

/// What stops the way to a name under the root before the servers' open: a step that is a link
/// (`link`: the open would follow it), a file kept only in the cloud (`online_only`: the open
/// could download it), or a step that cannot be looked at (`denied`: never opened through). Each
/// step is looked at as itself, from the top down (so no link above it was followed to reach it).
/// None when there is none, or a step is not there (the open then says not found).
fn on_the_way(root: &[u16], parts: &[String]) -> Option<&'static str> {
    let mut t = root.to_vec();
    for p in parts {
        if t.last() != Some(&u16::from(b'\\')) {
            t.push(u16::from(b'\\'));
        }
        t.extend(p.encode_utf16());
        match look(&t) {
            Looked::Missing => return None,
            Looked::Unknown => return Some("denied"),
            Looked::Is(attrs, tag) => {
                if let Some(w) = attr_word(attrs, tag) {
                    return Some(w);
                }
            }
        }
    }
    None
}

/// One server's answer: `{ answer, why }`.
fn answer(a: &str, why: Option<&str>) -> J {
    obj! { "answer" => a, "why" => why }
}

/// HTTP's answer: `{ answer, why, type, download }` (the last two for a file served).
fn http_answer(a: &str, why: Option<&str>, file: Option<&str>) -> J {
    obj! { "answer" => a, "why" => why, "type" => file.map(crate::http::mime), "download" => file.map(|f| !crate::http::inline(f)) }
}

fn path_cmd(request: &str, s: &Services, call: &Call) -> J {
    let (prefs, _) = read_prefs(s);
    let root = root_view(&prefs, s);
    let req = paths::validate(request);
    let mut rest: Vec<(&str, J)> = vec![("request", J::from(request)), ("name", J::from(req.as_ref().ok().map(|r| r.shown()))), ("refused", J::from(req.as_ref().err().map(|r| refused_word(*r)))), ("root", root.json())];
    let nothing = |rest: &mut Vec<(&str, J)>, miss: Option<&str>, detail: Option<String>, tftp: J, http: J| {
        rest.extend([("found", J::Null), ("miss", J::from(miss)), ("miss_detail", J::from(detail)), ("tftp", tftp), ("http", http)]);
    };
    let req = match req {
        Err(r) => {
            let w = refused_word(r);
            nothing(&mut rest, None, None, answer("refused", Some(w)), http_answer("refused", Some(w), None));
            return J::result(format!("Nothing: VibeServe's servers refuse that name ({}).", r.words()), rest);
        }
        Ok(r) => r,
    };
    let Some(open) = root.root.as_ref() else {
        nothing(&mut rest, Some("no_root"), None, answer("refused", Some("no_root")), http_answer("refused", Some("no_root"), None));
        return J::result("Nothing: the root folder cannot be served as it is (root.state says why).", rest);
    };
    // TFTP takes a file's name only: never the root, never a name ending in a separator.
    let tftp_name = !req.parts.is_empty() && !req.dir;
    let not_a_file = || answer("refused", Some("not_a_file"));
    // Links, cloud files and steps that cannot be looked at: named, never opened through.
    let way = match open.final_path() {
        Ok(fin) => on_the_way(&fin, &req.parts),
        Err(_) => Some("denied"),
    };
    match way {
        Some("denied") => {
            nothing(&mut rest, Some("denied"), None, if tftp_name { answer("refused", Some("denied")) } else { not_a_file() }, http_answer("refused", Some("denied"), None));
            return J::result("Nothing: Windows did not let VibeServe look at the way to that name.", rest);
        }
        Some(w) => {
            nothing(&mut rest, Some(w), None, if tftp_name { answer("not_judged", Some(w)) } else { not_a_file() }, http_answer("not_judged", Some(w), None));
            let words = if w == "link" { "a link (the command line does not follow links; the server serves what it leads to only if that stays inside the root)" } else { "a file kept only in the cloud (not opened, so nothing was downloaded)" };
            return J::result(format!("Not judged: the way to that name holds {words}."), rest);
        }
        None => {}
    }
    match open.open_read(&req) {
        Ok(Found::File(f)) => {
            let (bytes, modified) = (f.size, f.modified);
            // The handle goes at once: no byte of the file is read.
            drop(f);
            let name = req.parts.last().cloned().unwrap_or_default();
            let tftp = if tftp_name { answer("served", None) } else { not_a_file() };
            let http = if req.dir { http_answer("not_found", Some("file_as_folder"), None) } else { http_answer("served", None, Some(&name)) };
            let by = match (tftp_name, !req.dir) {
                (true, true) => "by TFTP and by HTTP",
                (false, true) => "by HTTP",
                (true, false) => "by TFTP",
                (false, false) => "by neither (it is asked for as a folder)",
            };
            rest.extend([("found", obj! { "kind" => "file", "bytes" => bytes, "modified" => ft_rfc3339(modified) }), ("miss", J::Null), ("miss_detail", J::Null), ("tftp", tftp), ("http", http)]);
            J::result(format!("A file of {}, served {by}.", crate::text::bytes(bytes)), rest)
        }
        Ok(Found::Dir(folder)) => {
            let tftp = if tftp_name { answer("refused", Some("folder")) } else { not_a_file() };
            // HTTP lists a folder asked for with its separator, and sends the device on to that
            // address otherwise (the listing is read only then, as the server reads it).
            let (http, listing) = if !req.dir {
                (http_answer("redirect", None, None), None)
            } else {
                match paths::list(&folder) {
                    Ok(l) => (http_answer("listing", None, None), Some(l)),
                    Err(m) => (http_answer(if m == Miss::NotFound { "not_found" } else { "refused" }, Some(miss_word(&m).0), None), None),
                }
            };
            rest.extend([("found", obj! { "kind" => "folder", "bytes" => J::Null, "modified" => J::Null }), ("miss", J::Null), ("miss_detail", J::Null), ("tftp", tftp), ("http", http)]);
            let Some((entries, left_out)) = listing else {
                let words = if req.dir { "A folder, whose listing Windows did not give; TFTP serves no folder." } else { "A folder: HTTP sends the device on to its address ending in /, which lists it; TFTP serves no folder." };
                return J::result(words, rest);
            };
            let total = entries.len() + left_out;
            let mut res = J::result(format!("A folder: HTTP lists its {} entr{}; TFTP serves no folder.", crate::text::thousands(total as u64), if total == 1 { "y" } else { "ies" }), rest);
            let rows: Vec<J> = entries.iter().map(|x| obj! { "name" => x.name.clone(), "kind" => if x.dir { "folder" } else { "file" }, "bytes" => if x.dir { J::Null } else { J::from(x.size) }, "modified" => ft_rfc3339(x.modified) }).collect();
            core::put_list(&mut res, call.parsed(), "entries", rows);
            // The window's own listing stops at 10 000: what it left out counts in the total.
            res.set("entries_total", total);
            res.set("left_out", left_out);
            if left_out > 0 {
                res.set("more", true);
            }
            res
        }
        Err(m) => {
            let (w, detail) = miss_word(&m);
            let (a, why) = if m == Miss::NotFound { ("not_found", None) } else { ("refused", Some(w)) };
            nothing(&mut rest, Some(w), detail, if tftp_name { answer(a, why) } else { not_a_file() }, http_answer(a, why, None));
            J::result(
                match m {
                    Miss::NotFound => "Nothing: no such file or folder in the root (or a hidden or system one, which the servers treat as not there).",
                    Miss::Outside => "Nothing: that name leads out of the root, which the servers refuse.",
                    // The servers' own open shares reading and deleting, not writing:
                    // a file another program has open for writing is busy, not refused for good.
                    Miss::Busy => "Nothing now: the file is busy (another program has it open for writing), so the servers cannot open it until that program lets go.",
                    _ => "Nothing: Windows did not let the servers open it.",
                },
                rest,
            )
        }
    }
}

// ---------- syslog ----------

/// One row: a message, or a run of repeats from one source.
#[derive(Clone, Debug)]
struct Row {
    first: String,
    last: String,
    count: u64,
    source: IpAddr,
    tcp: bool,
    facility: u8,
    severity: u8,
    /// The text fields, capped (`FIELDS` order), and which were cut.
    fields: [String; 7],
    cut: Vec<&'static str>,
    lossy: bool,
    /// A field held an invisible character, written as `\u{hex}`.
    escaped: bool,
    /// Order of closing, newest highest (ties of `last`).
    seq: u64,
}

impl Row {
    fn text_len(&self) -> usize {
        self.fields.iter().map(String::len).sum()
    }
}

/// A kept row in the heap: ordered by when its last message came, then by `seq`.
struct Kept(Row);

impl PartialEq for Kept {
    fn eq(&self, o: &Kept) -> bool {
        self.cmp(o) == std::cmp::Ordering::Equal
    }
}
impl Eq for Kept {}
impl PartialOrd for Kept {
    fn partial_cmp(&self, o: &Kept) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Kept {
    fn cmp(&self, o: &Kept) -> std::cmp::Ordering {
        (&self.0.last, self.0.seq).cmp(&(&o.0.last, o.0.seq))
    }
}

/// A character that would sit in a field without showing itself: the family's
/// invisible set (`text::invisible`: controls, bidi controls, zero-width spaces, line separators,
/// tags), every other format character (Unicode Cf: the joiners, the Arabic and Syriac marks, the
/// interlinear annotations, the deprecated format characters, the musical and hieroglyph format
/// controls) and the characters that render as nothing (the grapheme joiner, the Hangul and
/// Khmer fillers, the Mongolian selectors, the variation selectors).
fn hidden(c: char) -> bool {
    crate::text::invisible(c)
        || matches!(
            c,
            '\u{034F}' | '\u{0600}'..='\u{0605}' | '\u{06DD}' | '\u{070F}' | '\u{0890}' | '\u{0891}' | '\u{08E2}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200C}' | '\u{200D}' | '\u{206A}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}' | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0100}'..='\u{E01EF}'
        )
}

/// A field with every `hidden` character written as visible text in the window's escape style
/// (`\u{202e}`), and whether one was: lossless, never decoded back, nothing dropped.
fn escape_hidden(s: &str) -> (String, bool) {
    if !s.chars().any(hidden) {
        return (s.to_string(), false);
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        if hidden(c) {
            out.push_str(&format!("\\u{{{:x}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    (out, true)
}

/// The text at most `n` characters: the text, and whether it was cut.
fn capped(s: &str, n: usize) -> (String, bool) {
    match s.char_indices().nth(n) {
        Some((i, _)) => (s[..i].to_string(), true),
        None => (s.to_string(), false),
    }
}

/// Repeats collapsed, the newest rows kept: per source (address and protocol) the run of
/// messages with the same text, at most `RUNS_CAP` open at once, closed rows in a heap of the
/// newest `limit`.
struct Collapse {
    limit: usize,
    caps: [usize; 7],
    hasher: std::collections::hash_map::RandomState,
    runs: HashMap<(IpAddr, bool), (u64, Row)>,
    /// Open runs by when they last grew: the quietest first.
    order: BTreeMap<u64, (IpAddr, bool)>,
    kept: BinaryHeap<std::cmp::Reverse<Kept>>,
    seq: u64,
    rows_total: u64,
}

// File timestamps have a fixed width. Reuse their storage when the range grows.
fn include_time(first: &mut Option<String>, last: &mut Option<String>, time: &str) {
    if first.as_deref().is_none_or(|old| time < old) {
        time.clone_into(first.get_or_insert_with(String::new));
    }
    if last.as_deref().is_none_or(|old| time > old) {
        time.clone_into(last.get_or_insert_with(String::new));
    }
}

impl Collapse {
    fn new(limit: usize, full: bool) -> Collapse {
        Collapse { limit, caps: if full { FULL_CAPS } else { CAPS }, hasher: Default::default(), runs: HashMap::new(), order: BTreeMap::new(), kept: BinaryHeap::new(), seq: 0, rows_total: 0 }
    }

    fn close(&mut self, mut row: Row) {
        self.seq += 1;
        row.seq = self.seq;
        self.rows_total += 1;
        self.kept.push(std::cmp::Reverse(Kept(row)));
        if self.kept.len() > self.limit {
            self.kept.pop();
        }
    }

    /// One message that passed the filters.
    fn add(&mut self, l: &syslog::FileLine, p: &syslog::Parsed, lossy: bool) {
        let full = [&p.device_time, &p.host, &p.app, &p.procid, &p.msgid, &p.sd, &p.msg];
        let mut h = self.hasher.build_hasher();
        (l.tcp, l.facility, l.severity).hash(&mut h);
        // device_time changes with every message: not part of what repeats.
        full[1..].hash(&mut h);
        let hash = h.finish();
        let key = (l.source, l.tcp);
        self.seq += 1;
        let now = self.seq;
        if let Some((hh, row)) = self.runs.get_mut(&key)
            && *hh == hash
        {
            row.count += 1;
            l.received.clone_into(&mut row.last);
            // The only active source is already the newest. Its position stays
            // valid when the next source joins, and close assigns its own sequence.
            if self.order.len() > 1 {
                self.order.remove(&row.seq);
                row.seq = now;
                self.order.insert(now, key);
            }
            return;
        }
        if let Some((_, old)) = self.runs.remove(&key) {
            self.order.remove(&old.seq);
            self.close(old);
        } else if self.runs.len() >= RUNS_CAP
            && let Some((_, quiet)) = self.order.pop_first()
            && let Some((_, old)) = self.runs.remove(&quiet)
        {
            self.close(old);
        }
        let mut cut = Vec::new();
        let mut escaped = false;
        // Escaped first, then capped: a field's size stays its cap whatever it held.
        let fields: [String; 7] = std::array::from_fn(|i| {
            let (e, esc) = escape_hidden(full[i]);
            escaped |= esc;
            let (t, c) = capped(&e, self.caps[i]);
            if c {
                cut.push(FIELDS[i]);
            }
            t
        });
        let row = Row { first: l.received.to_string(), last: l.received.to_string(), count: 1, source: l.source, tcp: l.tcp, facility: l.facility, severity: l.severity, fields, cut, lossy, escaped, seq: now };
        self.order.insert(now, key);
        self.runs.insert(key, (hash, row));
    }

    /// A file ended: runs never span two files.
    fn end_file(&mut self) {
        self.order.clear();
        let open: Vec<Row> = self.runs.drain().map(|(_, (_, r))| r).collect();
        for r in open {
            self.close(r);
        }
    }

    /// The kept rows, newest first.
    fn rows(self) -> (Vec<Row>, u64) {
        let mut v: Vec<Row> = self.kept.into_iter().map(|k| k.0.0).collect();
        // Closing gives every row a distinct sequence number, even at the same time.
        v.sort_unstable_by(|a, b| (&b.last, b.seq).cmp(&(&a.last, a.seq)));
        (v, self.rows_total)
    }
}

/// What reading the files came to (besides the rows).
#[derive(Default)]
struct Tally {
    in_range: u64,
    matched: u64,
    by_severity: [u64; 8],
    /// Per source: (udp, tcp) messages matched.
    sources: HashMap<IpAddr, (u64, u64)>,
    other_sources: u64,
    first: Option<String>,
    last: Option<String>,
    unreadable: u64,
    torn: u64,
    read: u64,
    /// The oldest and the newest time read (given when the read stopped early).
    covered_from: Option<String>,
    covered_to: Option<String>,
    /// The read stopped at the read cap.
    partial: bool,
    /// The read stopped at `--max`.
    timed_out: bool,
}

/// Lines of `r`, read at most `budget` bytes: `f` gets each whole line (without its LF), as
/// bytes. A line longer than `LINE_CAP` is skipped whole and counted unreadable; the last line
/// without its LF (the window may be writing it right now) is not given and counted torn. With
/// `skip_first`, everything up to the first LF is skipped (the read began inside a line). Past
/// `deadline` (checked after each 64 KiB) the read stops with what it took (`t.timed_out`; the
/// line it was in is neither given nor counted torn).
fn each_line(r: &mut impl std::io::Read, budget: u64, skip_first: bool, deadline: std::time::Instant, t: &mut Tally, f: &mut dyn FnMut(&[u8], &mut Tally)) -> std::io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut line: Vec<u8> = Vec::new();
    let mut skipping = skip_first;
    let mut left = budget;
    while left > 0 {
        let want = buf.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = match r.read(&mut buf[..want]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        left -= n as u64;
        t.read += n as u64;
        let mut chunk = &buf[..n];
        while let Some(i) = chunk.iter().position(|&b| b == b'\n') {
            if !skipping {
                line.extend_from_slice(&chunk[..i]);
                f(&line, t);
            }
            line.clear();
            skipping = false;
            chunk = &chunk[i + 1..];
        }
        if !skipping {
            if line.len() + chunk.len() > LINE_CAP {
                t.unreadable += 1;
                line.clear();
                skipping = true;
            } else {
                line.extend_from_slice(chunk);
            }
        }
        if std::time::Instant::now() >= deadline {
            t.timed_out = true;
            return Ok(());
        }
    }
    if !line.is_empty() {
        t.torn += 1;
    }
    Ok(())
}

/// The first 16 characters of a log stamp (`YYYY-MM-DD HH:MM`), for `summary`: the window's own
/// time text, checked by `read_file_line`.
fn minutes(t: &str) -> String {
    t.chars().take(16).collect()
}

/// `exe` lies inside the user's own folder `profile` (by its components, any case).
fn in_profile(exe: &Path, profile: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let w = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().collect() };
    !profile.as_os_str().is_empty() && crate::paths::inside(&w(profile), &w(exe))
}

/// A file line's message without the line ends and NULs a sender put at its end, as written
/// (`\x0a`, `\x0d`, `\x00`): the window's parser trims those bytes before it shows a row
/// (`syslog::parse`), and the file keeps them, escaped. A sender that typed those four characters
/// at the end itself is trimmed the same way; the file cannot tell the two apart.
fn trim_escaped_end(mut m: &str) -> &str {
    while let Some(rest) = m.strip_suffix("\\x0a").or_else(|| m.strip_suffix("\\x0d")).or_else(|| m.strip_suffix("\\x00")) {
        m = rest;
    }
    m
}

fn syslog_cmd(q: &SyslogLine, s: &Services, now: i64, call: &Call) -> Outcome<J> {
    let (prefs, settings) = read_prefs(s);
    let log = log_view(&prefs, s);
    // A log folder that could not be looked at as it is (unreadable now, a link, not a folder, on
    // a server not known, ...) is said, never answered as an empty log: status gives the same word
    // as log.state.
    if !matches!(log.state, "ok" | "none") {
        return Outcome::fail(Failure::refused(format!("The log folder could not be read as it is ({}), so no syslog file was read.", log.state), "log_folder_refused").with_detail(log.state).with_path(Path::new(&log.folder)));
    }
    let limit = call.parsed().number("--limit").map_or(50, |n| usize::try_from(n).unwrap_or(1000));
    let (since_text, day): (Option<String>, Option<i64>) = match &q.from {
        From::Day(d) => (None, Some(*d)),
        From::Since(t) => (Some(t.clone()), None),
        From::Default => (Some(stamp_of(now - 86_400_000)), None),
    };
    let since_day = since_text.as_deref().and_then(|t| date(t.get(..10)?));
    let chosen: Vec<&DayFile> = log
        .files
        .iter()
        .filter(|f| match (day, since_day) {
            (Some(d), _) => f.day == d,
            (None, Some(sd)) => f.day >= sd,
            (None, None) => true,
        })
        .collect();
    let mut c = Collapse::new(limit, q.full);
    let mut t = Tally::default();
    let mut files_read = Vec::new();
    let mut skipped = Vec::new();
    let places = saved(&prefs, s);
    let deadline = std::time::Instant::now() + s.max_override.unwrap_or(q.max);
    for (name, why) in &log.odd {
        skipped.push(obj! { "file" => name.clone(), "why" => *why });
    }
    let mut skipped_total = log.odd_total as usize - log.odd.len();
    // Newest first, so the caps cut the oldest.
    for f in &chosen {
        if t.read >= s.read_cap {
            t.partial = true;
            break;
        }
        // The time limit, between files once one was read (within a file: `each_line`).
        if !files_read.is_empty() && std::time::Instant::now() >= deadline {
            t.timed_out = true;
            break;
        }
        if f.online_only {
            skipped.push(obj! { "file" => f.name.clone(), "why" => "online_only" });
            continue;
        }
        let Some(folder) = &log.checked else { break };
        let checked = match guard::check_path(&folder.shown().join(&f.name), &s.cwd, &places) {
            Ok(c) => c,
            Err(r) => {
                skipped.push(obj! { "file" => f.name.clone(), "why" => r.word() });
                continue;
            }
        };
        // A regular file on a disk, never a link, a device or a path off its drive or server,
        // opened sharing everything (the window may be appending to it right now).
        let mut file = match guard::open_input(&checked) {
            Ok(file) => file,
            Err(e) => {
                let why = match e {
                    guard::ReadRefusal::Io(_) | guard::ReadRefusal::TooBig => "unreadable",
                    other => other.word(),
                };
                skipped.push(obj! { "file" => f.name.clone(), "why" => why });
                continue;
            }
        };
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let left = s.read_cap - t.read;
        // Past the cap: the file's newest part, from the first whole line in it.
        let skip_first = len > left;
        if skip_first {
            use std::io::Seek;
            t.partial = true;
            if file.seek(std::io::SeekFrom::Start(len - left)).is_err() {
                skipped.push(obj! { "file" => f.name.clone(), "why" => "unreadable" });
                continue;
            }
        }
        let before = t.read;
        let mut oldest: Option<String> = None;
        let mut newest: Option<String> = None;
        let mut take = |raw: &[u8], t: &mut Tally| {
            let (text, lossy) = match std::str::from_utf8(raw) {
                Ok(x) => (std::borrow::Cow::Borrowed(x), false),
                Err(_) => (String::from_utf8_lossy(raw), true),
            };
            let Some(l) = syslog::read_file_line(&text) else {
                t.unreadable += 1;
                return;
            };
            include_time(&mut oldest, &mut newest, l.received);
            if since_text.as_deref().is_some_and(|st| l.received < st) {
                return;
            }
            t.in_range += 1;
            if l.severity > q.max_severity || q.source.is_some_and(|a| a != l.source) {
                return;
            }
            // The window's parser splits the message into its fields; nothing is decoded.
            let p = syslog::parse(trim_escaped_end(l.message).as_bytes());
            if let Some(m) = &q.text {
                let has = |x: &str| x.to_lowercase().contains(m.as_str());
                if !(has(&p.msg) || has(&p.host) || has(&p.app)) {
                    return;
                }
            }
            t.matched += 1;
            t.by_severity[usize::from(l.severity.min(7))] += 1;
            if let Some(e) = t.sources.get_mut(&l.source) {
                if l.tcp {
                    e.1 += 1
                } else {
                    e.0 += 1
                }
            } else if t.sources.len() < SOURCES_CAP {
                t.sources.insert(l.source, if l.tcp { (0, 1) } else { (1, 0) });
            } else {
                t.other_sources += 1;
            }
            include_time(&mut t.first, &mut t.last, l.received);
            c.add(&l, &p, lossy);
        };
        let r = each_line(&mut file, left, skip_first, deadline, &mut t, &mut take);
        c.end_file();
        // The oldest time read so far: files go newest first, so the last file's; the newest is
        // the first file's.
        if oldest.is_some() {
            t.covered_from = oldest;
        }
        if t.covered_to.is_none() {
            t.covered_to = newest;
        }
        match r {
            Ok(()) => files_read.push(obj! { "day" => day_text(f.day), "file" => f.name.clone(), "bytes_read" => t.read - before, "partial" => skip_first || t.timed_out }),
            Err(_) => skipped.push(obj! { "file" => f.name.clone(), "why" => "unreadable" }),
        }
        if t.timed_out {
            break;
        }
    }
    let stopped = t.partial || t.timed_out;
    // Day files asked for and not read (the odd names, first in the list, are none of the window's).
    let not_read = skipped.len() - log.odd.len();
    let (files_read, files_read_total, read_cut) = core::cap_list(files_read, FILES_SHOWN);
    skipped_total += skipped.len();
    let skipped_cut = skipped.len() > FILES_SHOWN || skipped_total > skipped.len().min(FILES_SHOWN);
    skipped.truncate(FILES_SHOWN);
    let (rows, rows_total) = c.rows();
    // Into the document: the newest rows, within the text budget.
    let budget = if q.full { FULL_BUDGET } else { TEXT_BUDGET };
    let mut used = 0usize;
    let mut out_rows = Vec::new();
    let mut left_out = 0u64;
    for r in rows {
        let len = r.text_len();
        if used + len > budget {
            left_out += 1;
            continue;
        }
        used += len;
        let [device_time, host, app, procid, msgid, sd, message] = r.fields;
        let mut o = obj! {
            "first" => stamp_rfc3339(&r.first), "last" => stamp_rfc3339(&r.last), "count" => r.count, "source" => r.source.to_string(), "transport" => if r.tcp { "tcp" } else { "udp" }, "spoofable" => !r.tcp,
            "facility" => syslog::facility_name(r.facility), "severity" => syslog::severity_name(r.severity),
            "device_time" => device_time, "host" => host, "app" => app, "procid" => procid, "msgid" => msgid, "sd" => sd, "message" => message,
            "cut" => J::Arr(r.cut.iter().map(|f| J::from(*f)).collect()), "escaped" => r.escaped,
        };
        if r.lossy {
            o.set("lossy", true);
        }
        out_rows.push(o);
    }
    let listed = out_rows.len();
    let by_sev: Vec<(String, J)> = syslog::SEVERITIES.iter().enumerate().map(|(i, n)| (n.to_string(), J::from(t.by_severity[i]))).collect();
    let mut srcs: Vec<(IpAddr, (u64, u64))> = t.sources.into_iter().collect();
    // The address breaks every tie between equal counts.
    srcs.sort_unstable_by(|a, b| (b.1.0 + b.1.1).cmp(&(a.1.0 + a.1.1)).then_with(|| a.0.cmp(&b.0)));
    // Past SOURCES_CAP distinct addresses (spoofed UDP has no end of them) the rest are counted
    // together, in sources_uncounted.
    let sources_total = srcs.len() as u64;
    let sources: Vec<J> = srcs.iter().take(SOURCES_SHOWN).map(|(a, (u, tc))| obj! { "source" => a.to_string(), "messages" => u + tc, "udp" => *u, "tcp" => *tc }).collect();
    // The summary: counts, times, severities and source addresses only.
    let worse: u64 = t.by_severity[..5].iter().sum();
    let range_words = match (&since_text, day) {
        (_, Some(d)) => format!("on {}", day_text(d)),
        (_, None) if q.from == From::Default => "in the last 24 hours".to_string(),
        (Some(st), None) => format!("since {}", minutes(st)),
        (None, None) => String::new(),
    };
    let plural = |n: u64, one: &'static str, many: &'static str| if n == 1 { one } else { many };
    let mut sum = if chosen.is_empty() {
        match (log.files.is_empty(), log.to_file) {
            (true, false) => format!("No syslog file {range_words}: Log to file is off in the window."),
            (true, true) => format!("No syslog file {range_words}: Log to file is on, but nothing was written yet (it writes only while the syslog server runs)."),
            (false, _) => format!("No syslog file {range_words}."),
        }
    } else if t.matched == 0 {
        format!("No message {range_words} passed the filters ({} in that time).", crate::text::thousands(t.in_range))
    } else {
        let shown: Vec<String> = srcs.iter().take(3).map(|(a, _)| a.to_string()).collect();
        let more_src = if sources_total > 3 || t.other_sources > 0 { ", ..." } else { "" };
        format!(
            "{} {} {range_words} from {} {} ({}{more_src}), received between {} and {}; {} at warning or worse. {} {} after repeats were collapsed; {} listed.",
            crate::text::thousands(t.matched),
            plural(t.matched, "message", "messages"),
            sources_total,
            plural(sources_total, "source", "sources"),
            shown.join(", "),
            t.first.as_deref().map(minutes).unwrap_or_default(),
            t.last.as_deref().map(minutes).unwrap_or_default(),
            crate::text::thousands(worse),
            crate::text::thousands(rows_total),
            plural(rows_total, "row", "rows"),
            listed,
        )
    };
    if !matches!(settings, "read" | "missing") {
        sum.push_str(" The settings file could not be used, so the window's default log folder was read.");
    }
    if not_read > 0 {
        sum = format!("{not_read} of {} syslog {} could not be read, so this is not the whole answer. {sum}", chosen.len(), if chosen.len() == 1 { "file" } else { "files" });
    }
    if t.timed_out {
        let span = match (&t.covered_from, &t.covered_to) {
            (Some(a), Some(b)) => format!(", from {} to {}", minutes(a), minutes(b)),
            _ => String::new(),
        };
        sum = format!("Stopped at the time limit of {}: only part was read{span}. {sum}", core::duration_text(s.max_override.unwrap_or(q.max)));
    } else if t.partial {
        let back = t.covered_from.as_deref().map_or_else(|| "the newest files".to_string(), minutes);
        sum = format!("Stopped at the read cap of {}: only the newest part was read, back to {back}. {sum}", crate::text::bytes(s.read_cap));
    }
    let mut res = J::result(
        sum,
        vec![
            ("folder", J::from(log.folder.clone())),
            ("to_file", J::from(log.to_file)),
            ("settings", J::from(settings)),
            ("log_state", J::from(log.state)),
            ("range", obj! { "from" => since_text.as_deref().and_then(stamp_rfc3339), "day" => day.map(day_text) }),
            ("files_read", J::Arr(files_read)),
            ("files_read_total", J::from(files_read_total)),
            ("files_skipped", J::Arr(skipped)),
            ("files_skipped_total", J::from(skipped_total)),
            ("messages_in_range", J::from(t.in_range)),
            ("matched", J::from(t.matched)),
            ("by_severity", J::Obj(by_sev)),
            ("sources", J::Arr(sources)),
            ("sources_total", J::from(sources_total)),
            ("sources_uncounted", J::from(t.other_sources)),
        ],
    );
    core::put_list(&mut res, call.parsed(), "rows", out_rows);
    // The heap kept only the newest `--limit`: the total is every row the collapse made.
    res.set("rows_total", rows_total);
    res.set("more", rows_total > listed as u64 || read_cut || skipped_cut);
    res.set("left_out_for_size", left_out);
    res.set("unreadable_lines", t.unreadable);
    res.set("torn_lines", t.torn);
    res.set("read_bytes", t.read);
    res.set("covered_from", if stopped { t.covered_from.as_deref().and_then(stamp_rfc3339) } else { None });
    res.set("covered_to", if stopped { t.covered_to.as_deref().and_then(stamp_rfc3339) } else { None });
    if t.timed_out {
        return Outcome { result: Some(res), error: Some(Failure::new("partial", "The time limit (--max) came before the syslog files were all read: what was read is kept, the rest was not read.").with_state("time_limit")) };
    }
    if t.partial {
        return Outcome { result: Some(res), error: Some(Failure::new("partial", "The syslog files hold more than VibeServe reads in one call (2 GiB): the newest part was read, the rest was not.").with_state("read_cap")) };
    }
    if not_read > 0 {
        return Outcome { result: Some(res), error: Some(Failure::new("partial", "Not every syslog file asked for could be read (files_skipped names them, and why): what was read is kept.").with_state("files_not_read")) };
    }
    Outcome::ok(res)
}
