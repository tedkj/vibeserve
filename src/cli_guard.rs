//! The path and output-file rules of every VibeWare command line (`Vibe<Name>-cli.exe`, the
//! family's contract 2, rules F12 and F13): a textual test of each path argument that runs before
//! anything opens the path, the output-file and output-folder rules, the checked writers that
//! never replace by accident, `elevated()`, the capped reader for files read as input, the one
//! walk that opens a local path step by step without following anything (`walk`), the operations
//! on a folder held open (`open_at`, `list_at`, ...), and the app's own folder held (`own_folder`).
//!
//! The rules every builder keeps, in short:
//! - ONLY a `Checked` may be opened, resolved, stat'ed or compared (`check_path` is its one maker,
//!   by the text alone). That holds for a path a caller typed AND for any path read from a file.
//! - What the guard's own opens follow, exactly. The LAST part of a path is never followed when
//!   it is a file link: `probe`, `open_input`, `check_input`, `read_capped`, `same_output` and
//!   the writers look at it as itself. Three follow a link at the last part ON PURPOSE when it is
//!   a DIRECTORY link: `probe` (it must say what the app will use: a junction to a folder is a
//!   folder), `inside` and `contains` (they ask where a folder really is, by its final path and
//!   identity; `inside`/`contains` do not check `link_elsewhere`, so call them on a path `probe`
//!   or `check_output_folder` judged first), as do `same_output` for a folder and the writers for
//!   the output FOLDER (judged right after the open: off its drive or server is refused). A
//!   directory link on the way (not the last part) is passed by every open by name, then judged
//!   (`link_elsewhere`; see "What remains"). The `Protected` folders themselves (`existing`) are
//!   opened as given, followed: they are the app's own known folders, never caller text (the
//!   system ones are fetched unverified, `known_folder_unverified`, and one whose text is not on a
//!   local disk is compared by text only, never opened). `walk`,
//!   the `*_at` operations and `own_folder` follow nothing, anywhere.
//! - An ENGINE that opens by name follows every link: a `Checked` handed to an engine is followed
//!   through a file symbolic link (to another drive, or to `\\host\share`: a network contact with
//!   the person's sign-in). So hand the engine a handle
//!   (`open_input`'s `File`, a `Walked`/`Held` handle, `open_at`), or, second best, a `Walked`'s
//!   `as_path()` (the verbatim path built from the names the walk found), or at the very least run
//!   `check_input` on that exact path first. Never hand an engine the caller's text: Windows
//!   rewrites ordinary text (a trailing dot or space dropped, `.`/`..` resolved), so the path
//!   checked would not be the path opened.
//! - An online-only (cloud placeholder) FILE is a file to `open_input` and `check_input` (as it
//!   always was): an engine that opens it by name makes the sync client download it (the
//!   client's network contact). A caller that must not cause that looks first (`stat_at`,
//!   `list_at`: `Entry::is_placeholder`); `open_at` and `read_part_at` refuse one (`NotAFile`)
//!   and `walk` refuses one (`placeholder`).
//! - An error is never "fine": in a walk or a look, anything but not-found is a refusal
//!   (`WalkRefusal`, `ReadRefusal::Io`), and `NotAFile`/`Io` never mean "not my concern".
//! - The app's own files (plans, marks, locks, journals, floor and stamp files) go through
//!   `own_folder`, which holds the folder from the drive down and makes, writes, renames, prunes
//!   and locks by handle. Pass the app's `local_data` (or `config`) ITSELF as `own_folder`'s
//!   `data` and its subfolders as `parts` (`own_folder(&local_data, &["runs"], true)`), never
//!   `local_data.join("runs")`: only parts from `data` down are made, held and refused as links;
//!   above `data` a junction is judged. `write_output` is for `--out`-style files in a folder the CALLER chose;
//!   it follows a junction at that folder and checks nothing against an empty `Protected`.
//! - A READER's handles never get in the way: reads of the person's folders share reading, writing
//!   and deleting; a lock file of the window's is looked at through a folder listing (`list_at`),
//!   never opened (a handle on a delete-on-close file keeps it delete-pending). Sharing is not
//!   enough: NTFS refuses to rename or move a folder while ANY handle is open at or below it. So a
//!   walk holds one handle at a time and ends holding at most its last folder; a reader of the
//!   person's folders opens, lists and lets go per folder (`Walked::release`), walks again from
//!   the root for the next (`Walked::rewalk` proves it is the same), and reads a file in parts
//!   closed between them (`read_part_at`). Only `own_folder` holds a folder on purpose.
//! - A share or a mapped network drive the person uses is walked by `walk_share` (`share_parts`
//!   tells such a path; `walk` refuses it as `network`): its root opened by name and proved on that
//!   very server, every name below it opened as itself relative to the one above, no link of any
//!   kind passed. Writers in the PERSON'S folders open, rename and delete by handle through
//!   `open_in`, `rename_into`, `delete_by_handle` (and look with `stat_handle`; a short-name
//!   alias of another entry is never opened or replaced); the `*_at` writers are for the app's
//!   own folders. `open_for_security_at` opens a file for its
//!   permissions only (no data access: no antivirus scan of it).
//! - The app's own folders when the profile is on a server: `on_this_pc`, `protected_on_pc`,
//!   `inside_by_share` (and `cli_core::off_pc_refusal`), one block every companion used to copy.
//! - A reader that knows its file says so (`IfMissing`, `read_capped_with`): `Final` for a file
//!   that may simply not be there (no pause per missing file), `Replaced` for one another
//!   process keeps replacing by a move (longer looks across the move's gap).
//! - FAT and exFAT (a stick, a card), measured on a FAT32 stick: every operation here works
//!   there. Where the volume does not answer the attribute-and-tag query (error 87) the
//!   attributes come from the basic query with tag 0 (a reparse bit there all the same is a link
//!   of no known kind, `TAG_UNTOLD`: refused, never a plain file; `attributes_of` asks the same of
//!   any handle an app holds); a drive's root has index 0 and
//!   is known by its volume's serial; the POSIX rename and delete are missing, so the classic ones
//!   run (a replace waits while a reader holds the old file). A server may let a replacing rename
//!   take a read-only file (a QNAP over SMB, measured): `write_output` refuses that itself, as NTFS
//!   does. The audit of every call is in
//!   VibeSpace's DECISIONS ("FAT and exFAT"). There is LESS protection than on NTFS, and a caller
//!   must know what is left:
//!   - no permissions: any program of any account can rewrite or delete the app's own files on
//!     such a volume (the held folder still keeps them from being swapped or renamed while held);
//!   - no links of any kind exist there, so a walk cannot be led elsewhere;
//!   - an id names a PLACE (where a name's entry sits), not a file: it moves when a name is
//!     renamed to a longer one or moved (also while a handle is open), and another file can get
//!     the same id later (measured: a folder deleted and made again, its new file with the old
//!     file's index). What holds is the step-by-step compare (`rewalk`'s stored names and ids,
//!     `read_part_at`'s size and time), never an id alone.
//! - A lock that must answer "taken, try again" while its holder lets go takes
//!   `lock_or_busy_at` / `OwnFolder::lock_or_busy` (a lock file being let go is `Busy`); `lock_at`
//!   keeps its answers (`Io`, error 5, for that moment).
//! - Bytes that must not stay in memory once used (an SSH key's text) are read with
//!   `read_capped_wiped`; every capped reader wipes what it read on a refusal and the smaller
//!   buffer when a file grew while it was read.
//!
//! SHARED FILE. Its home is VibeSpace (`src/cli_guard.rs`); every other VibeWare app copies it
//! byte for byte and never edits its copy. A change is made in VibeSpace, tested there, and copied
//! out again (compare the SHA-256). So nothing in it names an app or reaches into one (no path
//! into the app's crate): what is the app's own comes in from the app's `cli.rs`:
//! - `Places` (a trait): the servers of the app's own remembered places, read read-only from its
//!   saved data (an app that keeps none uses `NoPlaces`). Its `connected` defaults to Windows'
//!   table of this logon session (`session_servers`); tests give a fake table there.
//! - `Protected::for_this_process(own)` (or `Protected::new(own, elevated)`): the app's own folders
//!   (`config` and `local_data` from its `host::paths()`, the dev home in a dev-hooks build); when
//!   the token is elevated, or cannot be read, Windows, Program Files and the Startup folders of
//!   this user and of all users are protected as well (other users' own Startup folders are out
//!   of scope).
//! - the names each file option takes (`check_output_name`: extensions such as `.json`, or an
//!   exact name such as `SHA256SUMS`), the size cap of each file it reads, and every sentence: a
//!   refusal here is a code word (`Refusal::word`, `ReadRefusal::word`, `WalkRefusal::word`,
//!   `AtError::word`), and the app's `cli.rs` owns the fixed sentence for each. The walk's and the
//!   held operations' words that are not core's are in `WALK_STATES` (an app that can give them
//!   declares them in its `App.states`).
//!
//! Builds with edition 2024 and Rust 1.88 or newer (let chains), std and windows-sys 0.61 with the
//! features Win32_Foundation, Win32_Security, Win32_Storage_FileSystem, Win32_System_IO,
//! Win32_System_Threading, Win32_System_Com, Win32_UI_Shell, Win32_NetworkManagement_NetManagement,
//! Wdk_Foundation and Wdk_Storage_FileSystem (`NtCreateFile`, for files opened and made inside a
//! folder held open).
//!
//! The order is a fact of the types: `check_path` is the one maker of a `Checked` path, it reads
//! only the text, and every function here that opens or resolves anything (`probe`, `inside`,
//! `contains`, `same_output`, `open_input`, `check_input`, `read_capped`, `walk`, `walk_share`,
//! `write_output`, `write_output_with`, `create_new_in`, `check_output`, `check_output_folder`,
//! `Protected::refuses`) takes a `Checked` (`own_folder` and `on_this_pc` make their own from the
//! app's folder, by the same rule); the operations `*_at` take a folder a walk holds (`Held`), and
//! `open_in` and its kin any handle the app holds on a folder. An app never opens a
//! caller-given path that is not a `Checked`. Documents show
//! `Checked::shown()` (the path as a person writes it); opens use `Checked::as_path()` (the
//! verbatim form). A probe that gets no answer (`Probe::Unknown`) is a refusal in every app,
//! never a go-ahead.
//!
//! For an output file: `check_path`, then `check_output` (the name rule, text, then the file
//! system: folder there, not protected, nothing in the way), and at the end `write_output` or
//! `write_output_with`, which hold the folder open, judge the held folder, make the temporary file
//! inside it by its handle and move it into place by that same handle. For an output folder:
//! `check_path`, then `check_output_folder`; files under names from outside go in with
//! `create_new_in`. For a file read as input: `open_input` / `read_capped` (or `check_input` when
//! an engine must open it by name). For a path walked: `walk` (local disks only, each step opened
//! relative to the one above it, no link followed, no Win32 renaming), then the `*_at` operations
//! on what it holds. For the app's own files: `own_folder`.
//!
//! What remains: a directory link inside an accepted drive path is only seen once it is opened.
//! The first open of such a path follows the link wherever it leads (that open is how Windows
//! tells where it leads); right after it the guard compares where the handle really is with the
//! drive or server the text named and refuses one that left it (`link_elsewhere`), before
//! anything is read or written there. A share that hands its client on to another server (DFS, an
//! alias) counts as leaving it and is refused. A writer killed mid-write can leave one `~*.tmp`
//! file in the output folder (every failure it lives through removes it). The walk has no such
//! gap: it never follows a link, so it is the one to use where a link to ANY place is wrong.

use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

const BS: u16 = b'\\' as u16;
const SLASH: u16 = b'/' as u16;
const COLON: u16 = b':' as u16;
const QUESTION: u16 = b'?' as u16;
const DOT: u16 = b'.' as u16;
const DIRECTORY: u32 = 0x10;
const REPARSE: u32 = 0x400;
/// IsReparseTagNameSurrogate: a symbolic link, junction or mount point (a name for elsewhere).
const SURROGATE: u32 = 0x2000_0000;
/// The tag given to a reparse point whose real tag the file system would not tell (`attributes`
/// on a volume without FileAttributeTagInfo): the surrogate bit alone, so every judgement takes it
/// for a link of no known kind (never a junction to judge by its target).
const TAG_UNTOLD: u32 = SURROGATE;

/// Why a path or an output file is refused: a code word for `error.state`, never a sentence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Empty, or no form Windows takes as a path (or as a file name, for `create_new_in`).
    NotAPath,
    /// A relative path that could not be made absolute (no usable current folder).
    Relative,
    /// A device or object path (`\\.\`, `\\?\GLOBALROOT`, `\\?\Volume{..}`, `\\?\X:` alone, `\??\`,
    /// `\Device\`, any spelling of those prefixes with `/`, the `pipe`, `mailslot` and `IPC$`
    /// shares), a bare device name (`CON`, `NUL`, `COM1`, ...), or something Windows says is no
    /// file on a disk once opened.
    Device,
    /// A share in the verbatim form `\\?\UNC\server\share`.
    VerbatimShare,
    /// A share whose server is written in a form that reaches beyond a plain name (`@SSL`, `@443`,
    /// a colon), or a share path without a server or a share, or with `.` or `..` as the share.
    ServerForm,
    /// A share on a server the person does not use (not in the app's remembered places, no
    /// drive letter of this logon session mapped to it).
    UnknownServer,
    /// A colon after the drive: an alternate data stream.
    Stream,
    /// An output file whose name is not one the option takes (its extension, or its exact name).
    Extension,
    /// An output file the shell acts on (`shell_file`).
    ShellFile,
    /// The output file's folder (or the output folder) is not there.
    NoFolder,
    /// The output path is a folder.
    IsFolder,
    /// The output folder is a file, not a folder.
    NotAFolder,
    /// Something is at the output path and replacing was not asked for.
    Exists,
    /// The output would be inside the app's own folders (or, for an output folder, hold one).
    OwnFolder,
    /// The output would be inside Windows, Program Files or a Startup folder (elevated only).
    SystemFolder,
    /// A path that is there could not be opened or told apart (a probe with no answer, a folder
    /// whose final path Windows will not give), so whether it may be used is not known: refused,
    /// never assumed fine.
    UnknownFolder,
    /// Opened, the path turned out to lead somewhere else than the drive or server its text named
    /// (a directory link to another machine).
    LinkElsewhere,
}

impl Refusal {
    /// The word for `error.state`.
    pub fn word(self) -> &'static str {
        match self {
            Refusal::NotAPath => "not_a_path",
            Refusal::Relative => "relative",
            Refusal::Device => "device",
            Refusal::VerbatimShare => "verbatim_share",
            Refusal::ServerForm => "server_form",
            Refusal::UnknownServer => "unknown_server",
            Refusal::Stream => "stream",
            Refusal::Extension => "extension",
            Refusal::ShellFile => "shell_file",
            Refusal::NoFolder => "no_folder",
            Refusal::IsFolder => "is_folder",
            Refusal::NotAFolder => "not_a_folder",
            Refusal::Exists => "exists",
            Refusal::OwnFolder => "own_folder",
            Refusal::SystemFolder => "system_folder",
            Refusal::UnknownFolder => "unknown_folder",
            Refusal::LinkElsewhere => "link_elsewhere",
        }
    }
}

/// A path the family's path rule took (`check_path`, the only maker): its verbatim absolute form
/// (`\\?\C:\...`, `\\?\UNC\server\share\...`; a drive alone is its root). Every function here that
/// opens anything takes one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked(PathBuf);

impl Checked {
    /// The path to open, or to hand to the app's own engine: the verbatim form.
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// The path as a person writes it, for documents only, never to open: absolute, without the
    /// verbatim prefix (`C:\...`, `\\server\share\...`).
    pub fn shown(&self) -> PathBuf {
        let s = raw(&self.0);
        if starts_ci(&s, r"\\?\UNC\") {
            PathBuf::from(OsString::from_wide(&[vec![BS, BS], s[8..].to_vec()].concat()))
        } else if verbatim_prefix(&s) {
            PathBuf::from(OsString::from_wide(&s[4..]))
        } else {
            self.0.clone()
        }
    }

    /// The folder it is in: on the same drive or server, so taken as well. None for a root.
    pub fn parent(&self) -> Option<Checked> {
        self.0.parent().filter(|p| !p.as_os_str().is_empty() && p.as_os_str() != self.0.as_os_str()).map(|p| Checked(p.to_path_buf()))
    }
}

impl AsRef<Path> for Checked {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

// ---------- the textual test (F13) ----------

/// What kind of place a path names, by its text alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Form {
    /// On a drive letter: `X:\...`, `\\?\X:\...`, or the drive alone (`X:`, its root). Mapped
    /// network drives are drive letters too, taken as they are.
    Drive,
    /// `\\server\share\...`, with the server as written (for showing; compared as UTF-16 text,
    /// never resolved).
    Share(String),
    /// Relative to a current folder (`name`, `.\x`, `..\x`, `\x`, `X:name`): judged only once made
    /// absolute (`check_path`), since it may become any of the other forms.
    Relative,
}

/// The path's UTF-16 units exactly as given.
fn raw(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().collect()
}

/// The path's UTF-16 units with `/` read as `\`, as Windows reads every path that is not
/// verbatim.
fn units(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().map(|c| if c == SLASH { BS } else { c }).collect()
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn sep(c: u16) -> bool {
    c == BS || c == SLASH
}

/// The raw text starts in the device or object namespace, in any spelling of its separators:
/// `\\?\`, `\\.\` (and `//?/`, `\/?\`, `\\./`, ... which Windows reads alike, `..` included), or
/// `\??\`.
fn namespace(r: &[u16]) -> bool {
    let two = |r: &[u16]| r.len() >= 3 && sep(r[0]) && sep(r[1]) && (r[2] == QUESTION || r[2] == DOT) && (r.len() == 3 || sep(r[3]));
    two(r) || (r.len() >= 4 && sep(r[0]) && r[1] == QUESTION && r[2] == QUESTION && sep(r[3]))
}

/// The raw text starts with exactly `\\?\`: the one spelling Windows takes as verbatim (nothing
/// in the rest is rewritten, `..` and `/` included).
fn verbatim_prefix(r: &[u16]) -> bool {
    r.starts_with(&[BS, BS, QUESTION, BS])
}

/// ASCII letters lowered, every other unit as it is.
fn ascii_lower(c: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c }
}

/// Two UTF-16 texts are the same, ASCII letters compared case-blind and nothing else folded.
fn same_units(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| ascii_lower(x) == ascii_lower(y))
}

/// `v` starts with `pre` (ASCII), letters compared case-blind.
fn starts_ci(v: &[u16], pre: &str) -> bool {
    let p = wide(pre);
    v.len() >= p.len() && same_units(&v[..p.len()], &p)
}

/// `v` is `s` (ASCII), letters compared case-blind.
fn eq_ci(v: &[u16], s: &str) -> bool {
    same_units(v, &wide(s))
}

fn letter(c: u16) -> bool {
    c < 128 && (c as u8).is_ascii_alphabetic()
}

/// A bare device name as a path's last part: `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`, `CONOUT$`,
/// `COM1`..`COM9`, `LPT1`..`LPT9`, any case, with nothing after it but a colon or trailing spaces
/// and dots (`C:CON` included: CON on C:'s current folder). Windows turns such a plain path into
/// the device. A name with more after it (`con.txt`) is a file on Windows 11 and is decided by
/// what it is once opened (`probe`).
fn bare_device(s: &[u16]) -> bool {
    let mut name = s.rsplit(|&c| c == BS).next().unwrap_or(&[]);
    if name.len() >= 2 && letter(name[0]) && name[1] == COLON {
        name = &name[2..];
    }
    let text = String::from_utf16_lossy(name);
    let bare = text.trim_end_matches([' ', '.']).trim_end_matches(':').trim_end_matches([' ', '.']).to_ascii_uppercase();
    let numbered = |pre: &str| bare.strip_prefix(pre).is_some_and(|n| n.len() == 1 && (b'1'..=b'9').contains(&n.as_bytes()[0]));
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&bare.as_str()) || numbered("COM") || numbered("LPT")
}

/// The form of a path by its text alone; nothing is opened, nothing resolved. The namespace
/// prefix is judged on the raw text: only exactly `\\?\` followed by `X:\` is taken (a verbatim
/// drive path, without `.` or `..` parts); `\\?\UNC\` is the verbatim share form; every other
/// spelling of `\\?\`, `\\.\` and `\??\` (with `/` in any place, which Windows reads as `\` and
/// then resolves `..` in, past the drive letter to GLOBALROOT or UNC), `\\?\X:` alone (the volume
/// itself), a `/` inside a verbatim path, and `\Device\` are devices. Then on the text with `/`
/// read as `\`: a share whose server has an `@` (WebDAV's `@SSL` and `@port`) or a colon, or whose
/// share is `.`, `..`, `pipe`, `mailslot` or `IPC$`; a bare device name in a plain path; a colon
/// after the drive (an alternate data stream).
pub fn classify(p: &Path) -> Result<Form, Refusal> {
    let r = raw(p);
    if r.is_empty() || r.contains(&0) {
        return Err(Refusal::NotAPath);
    }
    if namespace(&r) {
        if !verbatim_prefix(&r) {
            return Err(Refusal::Device);
        }
        let rest = &r[4..];
        if starts_ci(rest, "UNC\\") {
            return Err(Refusal::VerbatimShare);
        }
        if rest.contains(&SLASH) {
            return Err(Refusal::Device);
        }
        if rest.len() >= 3 && letter(rest[0]) && rest[1] == COLON && rest[2] == BS {
            // A verbatim path names the file of that name, a device name included. `.` and `..`
            // in one are not resolved by the open but are by `GetFullPathNameW` (which then
            // leaves the drive): no such path is taken. The guard's own verbatim forms never
            // hold them.
            if rest[3..].split(|&c| c == BS).any(|p| p == [DOT] || p == [DOT, DOT]) {
                return Err(Refusal::NotAPath);
            }
            return if rest[2..].contains(&COLON) { Err(Refusal::Stream) } else { Ok(Form::Drive) };
        }
        return Err(Refusal::Device);
    }
    let s = units(p);
    if starts_ci(&s, r"\device\") || eq_ci(&s, r"\device") {
        return Err(Refusal::Device);
    }
    if s.starts_with(&[BS, BS]) {
        let body = &s[2..];
        let mut parts = body.split(|&c| c == BS);
        let server = parts.next().unwrap_or(&[]);
        let share = parts.next().unwrap_or(&[]);
        if server.is_empty() || share.is_empty() || server.iter().any(|&c| c == u16::from(b'@') || c == COLON) || share == [DOT] || share == [DOT, DOT] {
            return Err(Refusal::ServerForm);
        }
        if ["pipe", "mailslot", "ipc$"].iter().any(|n| eq_ci(share, n)) {
            return Err(Refusal::Device);
        }
        if body.contains(&COLON) {
            return Err(Refusal::Stream);
        }
        if bare_device(&s) {
            return Err(Refusal::Device);
        }
        return Ok(Form::Share(String::from_utf16_lossy(server)));
    }
    if s.len() >= 2 && letter(s[0]) && s[1] == COLON {
        if s[2..].contains(&COLON) {
            return Err(Refusal::Stream);
        }
        if bare_device(&s) {
            return Err(Refusal::Device);
        }
        return Ok(if s.len() == 2 || s[2] == BS { Form::Drive } else { Form::Relative });
    }
    if bare_device(&s) {
        return Err(Refusal::Device);
    }
    if s.contains(&COLON) {
        return Err(Refusal::Stream);
    }
    Ok(Form::Relative)
}

/// Where a `\\server\share` path may lead: only to a server the person already uses.
pub trait Places {
    /// The servers of the app's own remembered places (the server part of each `\\server\...`
    /// entry in its saved data, `server_of`), read read-only and capped. Empty for an app that
    /// remembers no places. Asked only when a share path is checked.
    fn remembered(&self) -> Vec<String>;
    /// The servers this logon session has a drive letter mapped to, from Windows' own table
    /// (`session_servers`). Asked only when a share path is checked and the server is not
    /// remembered. Tests give a fake table here.
    fn connected(&self) -> Vec<String> {
        session_servers()
    }
}

/// No remembered places, the real session table: for an app that remembers none.
pub struct NoPlaces;

impl Places for NoPlaces {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
}

/// No server at all, not even one with a drive letter mapped to it, and this session's table
/// never asked: every `\\server\share` path is `unknown_server`. For an app's own folders judged
/// by their text (`on_this_pc` uses the same), for an app that takes no share path
/// (`cli_core::check_no_shares`), and for tests.
pub struct NoServers;

impl Places for NoServers {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The server part of a share path as written (`\\server\share\...` or `\\?\UNC\server\...`), or
/// None for anything else. For the app's remembered places and Windows' table, never for an
/// argument (`classify` judges those).
pub fn server_of(path: &str) -> Option<String> {
    let s: Vec<u16> = path.encode_utf16().collect();
    server_units(&s).map(|u| String::from_utf16_lossy(&u))
}

/// `server_of` on UTF-16 units.
fn server_units(s: &[u16]) -> Option<Vec<u16>> {
    let body = if starts_ci(s, r"\\?\UNC\") {
        &s[8..]
    } else if s.len() >= 2 && sep(s[0]) && sep(s[1]) && !namespace(s) {
        &s[2..]
    } else {
        return None;
    };
    let server = body.split(|&c| sep(c)).next().unwrap_or(&[]);
    (!server.is_empty()).then(|| server.to_vec())
}

/// Whether `server` is one the person uses: in the app's remembered places, or mapped to a drive
/// letter in this logon session. Compared as UTF-16 text, ASCII letters case-blind and nothing
/// else folded; never resolved, so no packet leaves.
pub fn known_server(server: &str, places: &dyn Places) -> bool {
    known_server_units(&wide(server), places)
}

fn known_server_units(server: &[u16], places: &dyn Places) -> bool {
    let same = |s: &String| same_units(&wide(s), server);
    places.remembered().iter().any(same) || places.connected().iter().any(same)
}

/// The server of one row of Windows' connection table, when the row is a drive letter's: a
/// drive-less row (made by any browse, or by the guard's own first open through a planted link,
/// and kept for minutes) never makes a server known.
fn session_row(local: Option<&str>, remote: Option<&str>) -> Option<String> {
    local.filter(|l| !l.is_empty())?;
    server_of(remote?)
}

/// The servers this logon session has a drive letter mapped to, from Windows' local table
/// (`NetUseEnum` level 2, asked of this PC: no packet is sent). Drive-less rows are left out
/// (`session_row`). Per logon session: an elevated shell has a table of its own. Only the drive
/// and the server part of each remote name are read (no user name, no password field). Empty when
/// the table cannot be read (the Workstation service stopped).
pub fn session_servers() -> Vec<String> {
    session_table().into_iter().filter_map(|(local, remote)| session_row(Some(&local), Some(&remote))).collect()
}

/// The drive letters of this logon session's connection table (`X:`, upper case), from the same
/// local table as `session_servers` (no packet): the letters `walk_share` takes as shares.
fn session_letters() -> Vec<[u16; 2]> {
    session_table()
        .into_iter()
        .filter(|(_, remote)| server_of(remote).is_some())
        .filter_map(|(local, _)| {
            let u: Vec<u16> = local.encode_utf16().collect();
            (u.len() == 2 && letter(u[0]) && u[1] == COLON).then(|| [u16::from((u[0] as u8).to_ascii_uppercase()), COLON])
        })
        .collect()
}

/// The rows of this logon session's connection table (`NetUseEnum` level 2, this PC): each row's
/// local name (a drive letter; rows without one are left out) and remote name. Only those two
/// fields are read (no user name, no password field). Empty when the table cannot be read.
fn session_table() -> Vec<(String, String)> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{MAX_PREFERRED_LENGTH, NetApiBufferFree, NetUseEnum, USE_INFO_2};
    const MORE: u32 = 234; // ERROR_MORE_DATA
    let mut out = Vec::new();
    let mut resume = 0u32;
    for _ in 0..64 {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: out-pointers to locals; the buffer Windows hands back is freed below.
        let r = unsafe { NetUseEnum(std::ptr::null(), 2, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume) };
        if (r == 0 || r == MORE) && !buf.is_null() {
            // SAFETY: Windows filled `read` USE_INFO_2 rows at `buf`.
            let rows = unsafe { std::slice::from_raw_parts(buf as *const USE_INFO_2, read as usize) };
            for row in rows {
                // SAFETY: NUL-ended strings inside Windows' buffer, or null.
                let (local, remote) = unsafe { (wide_z(row.ui2_local), wide_z(row.ui2_remote)) };
                if let (Some(l), Some(r)) = (local, remote)
                    && !l.is_empty()
                {
                    out.push((l, r));
                }
            }
        }
        if !buf.is_null() {
            // SAFETY: the buffer NetUseEnum allocated, freed once.
            unsafe { NetApiBufferFree(buf.cast()) };
        }
        if r != MORE {
            break;
        }
    }
    out
}

/// A NUL-ended wide string as text (at most 32 767 units), None for a null pointer.
///
/// # Safety
/// `p` is null or points at a NUL-ended UTF-16 string.
unsafe fn wide_z(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut n = 0;
    // SAFETY: read up to the NUL the caller promises, and no further than 32 767 units.
    while n < 32_767 && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: the `n` units just read.
    Some(String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) }))
}

/// The path to open for `given`, if the family's path rule (F13) takes it; decided on the text
/// before anything is opened, and the only way to a `Checked`. A drive path is taken (a drive
/// alone as its root); a share only when its server is one the person uses (`known_server`, on the
/// server's exact UTF-16 units); a relative path is made absolute against `cwd` first (by text,
/// `verbatim`) and judged as what it becomes, so `\x` with a share as the current folder is a share
/// path. Everything `classify` refuses is refused. Ok: the verbatim absolute form (`verbatim`).
pub fn check_path(given: &Path, cwd: &Path, places: &dyn Places) -> Result<Checked, Refusal> {
    let mut judged = given.to_path_buf();
    if classify(given)? == Form::Relative {
        judged = plain(&verbatim(given, cwd));
        if classify(&judged)? == Form::Relative {
            return Err(Refusal::Relative);
        }
    }
    if let Some(server) = server_units(&raw(&judged)).filter(|_| !verbatim_prefix(&raw(&judged)))
        && !known_server_units(&server, places)
    {
        return Err(Refusal::UnknownServer);
    }
    Ok(Checked(verbatim(given, cwd)))
}

/// A verbatim path back in its plain form (`\\?\UNC\s\x` → `\\s\x`; a verbatim drive path stays
/// as it is, `classify` takes it).
fn plain(p: &Path) -> PathBuf {
    let s = raw(p);
    if starts_ci(&s, r"\\?\UNC\") {
        PathBuf::from(OsString::from_wide(&[vec![BS, BS], s[8..].to_vec()].concat()))
    } else {
        p.to_path_buf()
    }
}

/// A path's verbatim, absolute form (`\\?\X:\...`, `\\?\UNC\server\share\...`), made by text:
/// `.` and `..` parts resolved, a relative path joined to `cwd`, and a name's trailing dots and
/// spaces kept (Windows' plain paths drop them, so `x.` would name its neighbour `x`). A verbatim
/// path (exactly `\\?\`) goes as given; a drive alone (`C:`) is its root (`\\?\C:\`: the drive
/// itself to every VibeWare app, never C:'s current folder). `C:x` hangs on C:'s current folder
/// (`cwd` when it is on C:, else Windows' own answer for `C:` alone, which has no name in it to
/// rewrite); `\x` on cwd's root (its drive or share). Nothing is opened. A path that cannot be
/// made absolute, and any other spelling of a namespace prefix (`//?/`, `\\.\`, `\??\`: forms
/// `classify` refuses), comes back as given: such a text is never opened.
pub fn verbatim(given: &Path, cwd: &Path) -> PathBuf {
    let w = wide;
    if namespace(&raw(given)) {
        return given.to_path_buf();
    }
    let s = units(given);
    let drive_abs = |v: &[u16]| v.len() >= 3 && letter(v[0]) && v[1] == COLON && v[2] == BS;
    let unc = |v: &[u16]| v.starts_with(&[BS, BS]);
    let full: Vec<u16> = if drive_abs(&s) || unc(&s) {
        s
    } else if s.len() == 2 && letter(s[0]) && s[1] == COLON {
        [s.clone(), vec![BS]].concat()
    } else {
        let strip = |mut c: Vec<u16>| {
            if starts_ci(&c, r"\\?\UNC\") {
                c = [w(r"\\"), c[8..].to_vec()].concat();
            } else if starts_ci(&c, r"\\?\") {
                c.drain(..4);
            }
            c
        };
        let cwd_raw = raw(cwd);
        if namespace(&cwd_raw) && !verbatim_prefix(&cwd_raw) {
            return given.to_path_buf();
        }
        let mut c = strip(units(cwd));
        if !(drive_abs(&c) || unc(&c)) {
            return given.to_path_buf();
        }
        let rest: &[u16] = if s.first() == Some(&BS) {
            if unc(&c) {
                // `\\server\share`: up to the separator after the share.
                let ends: Vec<usize> = c.iter().enumerate().filter(|(_, x)| **x == BS).map(|(i, _)| i).collect();
                c.truncate(ends.get(3).copied().unwrap_or(c.len()));
            } else {
                c.truncate(2);
            }
            &s[1..]
        } else if s.len() >= 2 && s[1] == COLON {
            let same = drive_abs(&c) && (c[0] as u8).eq_ignore_ascii_case(&(s[0] as u8));
            if !same {
                let drive = PathBuf::from(OsString::from_wide(&s[..2]));
                c = std::path::absolute(&drive).map(|a| strip(units(&a))).unwrap_or_default();
                if !drive_abs(&c) {
                    c = [s[..2].to_vec(), vec![BS]].concat();
                }
            }
            &s[2..]
        } else {
            &s
        };
        if c.last() != Some(&BS) {
            c.push(BS);
        }
        c.extend_from_slice(rest);
        c
    };
    let (mut out, rest): (Vec<u16>, &[u16]) = if unc(&full) {
        let body = &full[2..];
        let mut it = body.splitn(3, |&c| c == BS);
        let (Some(server), Some(share)) = (it.next(), it.next()) else { return given.to_path_buf() };
        if server.is_empty() || share.is_empty() {
            return given.to_path_buf();
        }
        let rest = &body[(server.len() + share.len() + 2).min(body.len())..];
        ([w(r"\\?\UNC\"), server.to_vec(), vec![BS], share.to_vec()].concat(), rest)
    } else {
        ([w(r"\\?\"), full[..2].to_vec()].concat(), &full[3..])
    };
    let mut parts: Vec<&[u16]> = Vec::new();
    for p in rest.split(|&c| c == BS) {
        match p {
            [] => {}
            [d] if *d == DOT => {}
            [a, b] if *a == DOT && *b == DOT => {
                parts.pop();
            }
            _ => parts.push(p),
        }
    }
    if parts.is_empty() && !unc(&full) {
        out.push(BS);
    }
    for p in parts {
        out.push(BS);
        out.extend_from_slice(p);
    }
    PathBuf::from(OsString::from_wide(&out))
}

// ---------- where a path really leads ----------

/// The drive or server a path is on.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Root {
    Drive(u8),
    /// The server's name as UTF-16 units, ASCII letters lowered.
    Server(Vec<u16>),
    /// A volume with no drive letter (`\\?\Volume{...}`): on this PC.
    Volume,
}

fn server_root(s: &[u16]) -> Root {
    Root::Server(s.iter().map(|&c| ascii_lower(c)).collect())
}

/// The root of a path's text (verbatim or plain, or a final path Windows gave), or None for a
/// form that is none of these (a device).
fn root_of(s: &[u16]) -> Option<Root> {
    let server = |body: &[u16]| {
        let s = body.split(|&c| c == BS).next().unwrap_or(&[]);
        (!s.is_empty()).then(|| server_root(s))
    };
    if starts_ci(s, r"\\?\UNC\") {
        server(&s[8..])
    } else if starts_ci(s, r"\\?\Volume{") {
        Some(Root::Volume)
    } else if verbatim_prefix(s) {
        (s.len() >= 6 && letter(s[4]) && s[5] == COLON).then(|| Root::Drive((s[4] as u8).to_ascii_uppercase()))
    } else if namespace(s) {
        None
    } else if s.len() >= 2 && letter(s[0]) && s[1] == COLON {
        Some(Root::Drive((s[0] as u8).to_ascii_uppercase()))
    } else if s.starts_with(&[BS, BS]) {
        server(&s[2..])
    } else {
        None
    }
}

/// A drive letter's own device name (`QueryDosDeviceW`, this PC's object table, no packet).
fn dos_device(d: u8) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let name = [u16::from(d), COLON, 0];
    let mut buf = vec![0u16; 4096];
    // SAFETY: a NUL-ended name and a buffer of the length given.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(buf[..n].split(|&c| c == 0).next().unwrap_or(&[])))
}

/// The server a drive letter leads to (`drive_server_with` on the real object table).
fn drive_server(d: u8) -> Option<Root> {
    drive_server_with(d, &dos_device)
}

/// The server a drive letter leads to, from its device name (`device`): a mapped drive's
/// (`\Device\LanmanRedirector\;Z:...\server\share`), a `subst` onto a share (`\??\UNC\server\share`),
/// or a `subst` onto a mapped drive (`\??\Z:\x`: Z:'s, one step, no further); None for a local
/// drive.
fn drive_server_with(d: u8, device: &dyn Fn(u8) -> Option<String>) -> Option<Root> {
    let t = device(d)?;
    let s = wide(&t);
    if starts_ci(&s, r"\??\") && !starts_ci(&s, r"\??\UNC\") && s.len() >= 6 && letter(s[4]) && s[5] == COLON {
        return server_of_device(&device((s[4] as u8).to_ascii_uppercase())?);
    }
    server_of_device(&t)
}

/// The server in a drive's device name (`drive_server_with`).
fn server_of_device(target: &str) -> Option<Root> {
    let s = wide(target);
    if starts_ci(&s, r"\??\UNC\") {
        let srv = s[8..].split(|&c| c == BS).next().filter(|x| !x.is_empty())?;
        return Some(server_root(srv));
    }
    let parts: Vec<&[u16]> = s.split(|&c| c == BS).collect();
    let at = parts.iter().rposition(|p| p.first() == Some(&u16::from(b';')))?;
    parts.get(at + 1).filter(|x| !x.is_empty()).map(|x| server_root(x))
}

/// A drive of this PC itself (removable, fixed, optical, RAM disk), by `GetDriveTypeW`.
fn local_drive(d: u8) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    let root = [u16::from(d), COLON, BS, 0];
    // SAFETY: a NUL-ended root path.
    matches!(unsafe { GetDriveTypeW(root.as_ptr()) }, 2 | 3 | 5 | 6)
}

/// Whether a handle opened for a path whose text is on `text` really is somewhere else (`now`).
/// The same server; any drive or lettered volume of this PC for a local drive's path; for a
/// mapped drive's path, the server it is mapped to (`mapped`). When Windows gives the handle no
/// final path at all (a file system that keeps none), a path on a drive of this PC itself
/// (`local`) is taken (no link to another machine can hide there: Windows always names a network
/// target), anything else is refused.
fn left_root(text: &Root, now: Option<&Root>, mapped: &dyn Fn(u8) -> Option<Root>, local: &dyn Fn(u8) -> bool) -> bool {
    let Some(now) = now else { return !matches!(text, Root::Drive(d) if local(*d)) };
    match (text, now) {
        (Root::Server(a), Root::Server(b)) => a != b,
        (Root::Drive(_) | Root::Volume, Root::Drive(_) | Root::Volume) => false,
        (Root::Drive(d), Root::Server(_)) => mapped(*d).as_ref() != Some(now),
        _ => true,
    }
}

// ---------- what is at a path ----------

/// What is at a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    Folder,
    /// A file on a disk (or a link to a file, judged as itself: never followed).
    File,
    /// Something that is not a file on a disk: Windows says another type (a console, a pipe, a
    /// printer port), whatever its name.
    Device,
    /// Nothing: not found, or a name no file can have (ERROR_INVALID_NAME).
    Missing,
    /// It could not be asked (no access, a share that does not answer): a refusal in every app.
    Unknown,
    /// Opened, it leads somewhere else than the drive or server its text named (`link_elsewhere`).
    Elsewhere,
}

/// What is at `p` now. The last part is first looked at as itself (a link is not followed): a
/// file, or a link to one, is a `File` (never followed: an output written there replaces the link,
/// not its target); a folder is a `Folder`; a directory link (junction, symbolic link) is then
/// followed, as the app will use it, and judged where it leads. Every handle is checked right
/// after its open against the drive or server the text named (`Elsewhere`). `GetFileType` must say
/// FILE_TYPE_DISK for a file: `con.txt` is a file on Windows 11 and the console on Windows 10, each
/// told as what it is there.
pub fn probe(p: &Checked) -> Probe {
    let kind = |r: Result<Handle, Opened>| match r {
        Err(Opened::Missing) => Err(Probe::Missing),
        Err(Opened::Elsewhere) => Err(Probe::Elsewhere),
        Err(Opened::Failed(_)) => Err(Probe::Unknown),
        Ok(h) => Ok(h),
    };
    let itself = match kind(open_checked(p.as_path(), true)) {
        Ok(h) => h,
        Err(k) => return k,
    };
    match itself.attributes() {
        Some((a, tag)) if a & DIRECTORY != 0 && a & REPARSE != 0 && tag & SURROGATE != 0 => {
            drop(itself);
            match kind(open_checked(p.as_path(), false)) {
                Ok(h) if h.attributes().is_some_and(|(a, _)| a & DIRECTORY != 0) => Probe::Folder,
                Ok(h) if h.on_disk() => Probe::File,
                Ok(_) => Probe::Device,
                Err(k) => k,
            }
        }
        Some((a, _)) if a & DIRECTORY != 0 => Probe::Folder,
        _ if itself.on_disk() => Probe::File,
        _ => Probe::Device,
    }
}

/// A handle, closed on drop.
struct Handle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: a handle `open_with` made, closed once.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

/// `p` (made verbatim) opened with `access` and `share`: links followed, or (`link_itself`) the
/// link itself. For the guard's own use: a `Checked` (`open_checked`), an app's own folder, or a
/// final path Windows gave. A text in any namespace spelling but exactly `\\?\` is never opened.
fn open_with(p: &Path, link_itself: bool, access: u32, share: u32) -> std::io::Result<Handle> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, OPEN_EXISTING};
    let v = verbatim(p, &std::env::current_dir().unwrap_or_default());
    let mut name = raw(&v);
    if namespace(&name) && !verbatim_prefix(&name) {
        return Err(std::io::Error::other("a device path is never opened"));
    }
    name.push(0);
    let flags = FILE_FLAG_BACKUP_SEMANTICS | if link_itself { FILE_FLAG_OPEN_REPARSE_POINT } else { 0 };
    // SAFETY: a NUL-ended path; the handle is closed by `Handle`.
    let h = unsafe { CreateFileW(name.as_ptr(), access, share, std::ptr::null(), OPEN_EXISTING, flags, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        // Read at once, on this thread, before any other call can change it: a delete pending
        // and a real denial are both ERROR_ACCESS_DENIED to Win32 (`again_for`).
        // SAFETY: a plain read of this thread's last status.
        let status = unsafe { RtlGetLastNtStatus() };
        let e = std::io::Error::last_os_error();
        OPEN_STATUS.with(|s| s.set(status));
        Err(e)
    } else {
        Ok(Handle(h))
    }
}

/// `open_with` for attributes only, shared every way.
fn open_path(p: &Path, link_itself: bool) -> std::io::Result<Handle> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE};
    open_with(p, link_itself, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
}

/// Why `open_checked` gave no handle.
enum Opened {
    Missing,
    Elsewhere,
    Failed(std::io::Error),
}

fn missing(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(2 | 3 | 123))
}

/// A checked path opened (`open_path`), then its handle's final path compared with the drive or
/// server of its text (`left`): one that left it is closed at once (`Elsewhere`).
fn open_checked(p: &Path, link_itself: bool) -> Result<Handle, Opened> {
    let h = open_path(p, link_itself).map_err(|e| if missing(&e) { Opened::Missing } else { Opened::Failed(e) })?;
    if left(p, &h) {
        return Err(Opened::Elsewhere);
    }
    Ok(h)
}

/// Whether the handle opened for `p` is off the drive or server `p`'s text names (`left_root`).
/// A text that names neither (a device) has nothing to compare.
fn left(p: &Path, h: &Handle) -> bool {
    let Some(text) = root_of(&raw(&verbatim(p, &std::env::current_dir().unwrap_or_default()))) else { return false };
    left_root(&text, h.root().as_ref(), &drive_server, &local_drive)
}

impl Handle {
    /// A file on a disk (FILE_TYPE_DISK), not a console, a pipe or another device.
    fn on_disk(&self) -> bool {
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};
        // SAFETY: an open handle, asked its type only.
        unsafe { GetFileType(self.0) == FILE_TYPE_DISK }
    }

    /// Volume serial and file id (FILE_ID_INFO, or the older 64-bit index where a file system
    /// lacks it); None when unknown (zero).
    fn identity(&self) -> Option<(u64, [u8; 16])> {
        use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, GetFileInformationByHandle, GetFileInformationByHandleEx};
        let mut id: FILE_ID_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: the open handle and a buffer of the size given (18: FileIdInfo).
        let got = unsafe { GetFileInformationByHandleEx(self.0, 18, (&mut id as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) } != 0;
        let (serial, file) = if got {
            (id.VolumeSerialNumber, id.FileId.Identifier)
        } else {
            let mut b: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: the open handle and a struct to fill.
            if unsafe { GetFileInformationByHandle(self.0, &mut b) } == 0 {
                return None;
            }
            let mut f = [0u8; 16];
            f[..8].copy_from_slice(&((u64::from(b.nFileIndexHigh) << 32) | u64::from(b.nFileIndexLow)).to_le_bytes());
            (u64::from(b.dwVolumeSerialNumber), f)
        };
        (serial != 0 && file != [0; 16]).then_some((serial, file))
    }

    /// The serial of the volume it is on (`GetFileInformationByHandle`); None when unknown (zero).
    fn volume_serial(&self) -> Option<u64> {
        use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
        let mut b: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: the open handle and a struct to fill.
        (unsafe { GetFileInformationByHandle(self.0, &mut b) } != 0 && b.dwVolumeSerialNumber != 0).then_some(u64::from(b.dwVolumeSerialNumber))
    }

    /// FileAttributeTagInfo: attributes and reparse tag. A file system that does not answer that
    /// query (FAT32 and exFAT answer error 87, measured on a FAT32 stick; some servers 1 or 50)
    /// gives the attributes from FileBasicInfo instead, with tag 0: such a volume holds no reparse
    /// point. Should those attributes carry the reparse bit all the same (a failing NTFS disk
    /// answering 87, say), the tag is `TAG_UNTOLD`, a name surrogate of no known kind: judged a
    /// link everywhere, never a plain file or folder. Any other failure of the tag query stays a
    /// failure (None), with its own error as the thread's last.
    fn attributes(&self) -> Option<(u32, u32)> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, GetFileInformationByHandleEx};
        let mut t: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: the open handle and a buffer of the size given (9: FileAttributeTagInfo).
        let ok = unsafe { GetFileInformationByHandleEx(self.0, 9, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } != 0;
        if ok {
            return Some((t.FileAttributes, t.ReparseTag));
        }
        // The tag query's own error, read right after it.
        self.attributes_untagged(last_code())
    }

    /// `attributes` once the tag query failed with `code`: from FileBasicInfo for the answers of a
    /// file system without the query (1, 50, 87), the tag 0, or `TAG_UNTOLD` with the reparse bit;
    /// None for any other answer.
    fn attributes_untagged(&self, code: u32) -> Option<(u32, u32)> {
        if !matches!(code, 1 | 50 | 87) {
            return None;
        }
        let a = self.basic()?.FileAttributes;
        Some((a, if a & REPARSE != 0 { TAG_UNTOLD } else { 0 }))
    }

    /// Where Windows says it really is, links resolved: `\\?\C:\...` (flags 0), or for a volume
    /// without a letter `\\?\Volume{...}\...` (`guid`).
    fn final_path_as(&self, guid: bool) -> Option<PathBuf> {
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
        let mut buf = vec![0u16; 32 * 1024];
        // SAFETY: the open handle and a buffer of the length given (1: VOLUME_NAME_GUID).
        let n = unsafe { GetFinalPathNameByHandleW(self.0, buf.as_mut_ptr(), buf.len() as u32, u32::from(guid)) } as usize;
        (n > 0 && n < buf.len()).then(|| PathBuf::from(OsString::from_wide(&buf[..n])))
    }

    fn final_path(&self) -> Option<PathBuf> {
        self.final_path_as(false)
    }

    /// The drive, server or volume it really is on.
    fn root(&self) -> Option<Root> {
        self.final_path().or_else(|| self.final_path_as(true)).and_then(|f| root_of(&raw(&f)))
    }
}

/// A path as text for comparing: verbatim, then plain, folded as Windows compares names (`fold`:
/// per unit, Windows' own upper case), no trailing separator.
fn key(p: &Path) -> String {
    let v = plain(&verbatim(p, &std::env::current_dir().unwrap_or_default()));
    let s = raw(&v);
    let s = if starts_ci(&s, r"\\?\") { s[4..].to_vec() } else { s };
    String::from_utf16_lossy(&fold(&s)).trim_end_matches('\\').to_string()
}

/// `a` is `b` or under it, as keys (`key`): whole parts only.
fn key_under(a: &str, b: &str) -> bool {
    a == b || a.strip_prefix(b).is_some_and(|rest| rest.starts_with('\\'))
}

/// `path` is one of `folders` or inside one, by text: full paths (`.` and `..` resolved), compared
/// case-blind as Windows compares names, whole parts only.
pub fn inside_by_text(path: &Path, folders: &[PathBuf]) -> bool {
    let p = key(path);
    folders.iter().any(|f| key_under(&p, &key(f)))
}

type Id = (u64, [u8; 16]);

/// The ones of `folders` that are there: each one's final path as a key, and its identity.
fn existing(folders: &[PathBuf]) -> Vec<(String, Option<Id>)> {
    folders
        .iter()
        .filter_map(|f| {
            let h = open_path(f, false).ok()?;
            let at = h.final_path()?;
            Some((key(&at), h.identity()))
        })
        .collect()
}

/// Whether the folder behind `h` is one of `folders` or inside one: its final path under one's
/// final path, or one of its ancestors that same folder by identity, or by text (the second net).
/// A folder whose final path Windows will not give is not known (`UnknownFolder`).
fn inside_handle(h: &Handle, own: &[(String, Option<Id>)], folders: &[PathBuf]) -> Result<bool, Refusal> {
    let Some(at) = h.final_path() else { return Err(Refusal::UnknownFolder) };
    let k = key(&at);
    if own.iter().any(|(o, _)| key_under(&k, o)) {
        return Ok(true);
    }
    let ids: Vec<Id> = own.iter().filter_map(|o| o.1).collect();
    let mut at = at;
    loop {
        if open_path(&at, false).ok().and_then(|h| h.identity()).is_some_and(|i| ids.contains(&i)) || inside_by_text(&at, folders) {
            return Ok(true);
        }
        match at.parent() {
            Some(up) if up != at => at = up.to_path_buf(),
            _ => return Ok(false),
        }
    }
}

/// Whether the folder `folder` is one of `folders` or inside one, asked of the file system, not
/// of the text: a junction, a short (8.3) name, a `subst` drive or a verbatim form all lead to
/// the same folder (`inside_handle`). The text comparison (`inside_by_text`) stays beside it as a
/// second net, and covers folders not made yet. A folder that is there but cannot be opened is
/// not known: `Err(UnknownFolder)`, never "not inside"; one that is not there holds nothing.
/// It opens `folder` FOLLOWING a directory link at its last part, on purpose (where the folder
/// really is is the question), with no `link_elsewhere` check: call it on a path `probe` judged.
pub fn inside(folder: &Checked, folders: &[PathBuf]) -> Result<bool, Refusal> {
    if inside_by_text(folder.as_path(), folders) {
        return Ok(true);
    }
    let own = existing(folders);
    if own.is_empty() {
        return Ok(false);
    }
    match open_path(folder.as_path(), false) {
        Ok(h) => inside_handle(&h, &own, folders),
        Err(e) if matches!(e.raw_os_error(), Some(2 | 3)) => Ok(false),
        Err(_) => Err(Refusal::UnknownFolder),
    }
}

/// Whether one of `own` is the folder `folder` or inside it (the folder holds the app's data:
/// renaming or filling it reaches the data), by text and by the final paths Windows gives. A
/// folder that is there but cannot be opened is not known (`Err(UnknownFolder)`). It follows a
/// directory link at the last part on purpose, as `inside` does: call it on a path `probe` judged.
pub fn contains(folder: &Checked, own: &[PathBuf]) -> Result<bool, Refusal> {
    let k = key(folder.as_path());
    if own.iter().any(|o| key_under(&key(o), &k)) {
        return Ok(true);
    }
    let there = existing(own);
    if there.is_empty() {
        return Ok(false);
    }
    let h = match open_path(folder.as_path(), false) {
        Ok(h) => h,
        Err(e) if matches!(e.raw_os_error(), Some(2 | 3)) => return Ok(false),
        Err(_) => return Err(Refusal::UnknownFolder),
    };
    let Some(at) = h.final_path() else { return Err(Refusal::UnknownFolder) };
    let k = key(&at);
    Ok(there.iter().any(|(o, _)| key_under(o, &k)))
}

// ---------- output files and folders (F12) ----------

/// The folders a companion never writes into: the app's own, and (elevated, or when the token
/// cannot be read) Windows, Program Files (all three) and both Startup folders.
#[derive(Clone, Debug)]
pub struct Protected {
    own: Vec<PathBuf>,
    system: Vec<PathBuf>,
    /// System folders whose text is not on a disk of this PC (a Startup folder redirected to a
    /// share): compared by text only, never opened.
    system_text: Vec<PathBuf>,
}

impl Protected {
    /// The app's own folders, and the system folders when `elevated` (an app that read the token
    /// itself; `for_this_process` reads it and fails closed). The paths are OPENED AS GIVEN, with
    /// no path rule (they are meant to come from the app's own known folders, `host::paths()`):
    /// never pass a path read from a file or the window's settings here (a saved root on a share
    /// would be opened, a network contact); make it a `Checked` first and use `from_checked`. The
    /// system folders are fetched unverified (`known_folder_unverified`; everyone's Startup from the
    /// machine's settings, `system_folders`) and judged by their text:
    /// one that is not on a local drive of this PC is kept as text only and never opened.
    pub fn new(own: Vec<PathBuf>, elevated: bool) -> Protected {
        let (system, system_text) = if elevated { sort_system(system_folders(), &dos_units) } else { (Vec::new(), Vec::new()) };
        Protected { own, system, system_text }
    }

    /// `new` for folders that went through the path rule (`check_path`): their verbatim forms.
    pub fn from_checked(own: &[Checked], elevated: bool) -> Protected {
        Protected::new(own.iter().map(|c| c.as_path().to_path_buf()).collect(), elevated)
    }

    /// The app's own folders, and the system folders unless this process's token clearly says it
    /// is not elevated (`elevation`: a token that cannot be read protects them too).
    pub fn for_this_process(own: Vec<PathBuf>) -> Protected {
        Protected::new(own, elevation() != Some(false))
    }

    /// The app's own folders, as given.
    pub fn own(&self) -> &[PathBuf] {
        &self.own
    }

    /// Why nothing may be written in `folder`, by identity and by text (`inside`); None when it
    /// may. A folder that is there but cannot be told is refused (`UnknownFolder`).
    pub fn refuses(&self, folder: &Checked) -> Option<Refusal> {
        match inside(folder, &self.own) {
            Err(r) => return Some(r),
            Ok(true) => return Some(Refusal::OwnFolder),
            Ok(false) => {}
        }
        match inside(folder, &self.system) {
            Err(r) => Some(r),
            Ok(true) => Some(Refusal::SystemFolder),
            Ok(false) if inside_by_text(folder.as_path(), &self.system_text) => Some(Refusal::SystemFolder),
            Ok(false) => None,
        }
    }

    /// The same for a folder held open (`hold_output_folder`): judged on where the handle really is.
    fn refuses_held(&self, h: &Handle) -> Option<Refusal> {
        if !self.system_text.is_empty() {
            match h.final_path() {
                Some(at) if inside_by_text(&at, &self.system_text) => return Some(Refusal::SystemFolder),
                Some(_) => {}
                None => return Some(Refusal::UnknownFolder),
            }
        }
        for (folders, word) in [(&self.own, Refusal::OwnFolder), (&self.system, Refusal::SystemFolder)] {
            let there = existing(folders);
            let r = if there.is_empty() {
                match h.final_path() {
                    Some(at) => Ok(inside_by_text(&at, folders)),
                    None => Err(Refusal::UnknownFolder),
                }
            } else {
                inside_handle(h, &there, folders)
            };
            match r {
                Err(e) => return Some(e),
                Ok(true) => return Some(word),
                Ok(false) => {}
            }
        }
        None
    }
}

/// Windows, Program Files (64-bit, x86, and the folder 64-bit programs see), this user's and all
/// users' Startup folder. The first five as Windows names them (known folders, unverified);
/// Windows and Program Files do not follow the environment (measured). All users' Startup comes
/// from the machine's settings (`common_startup`), never from the environment: Windows' own answer
/// follows the ProgramData and SystemDrive variables the process started with, which a program
/// running as the user can set (in HKCU\Environment too, which an elevated process of the same
/// account starts from), so it would protect a folder of that program's choosing instead of the
/// real one. This user's Startup follows USERPROFILE the same way, but the user can move it in
/// HKCU anyway and may write in it without elevation, so it stays Windows' answer.
fn system_folders() -> Vec<PathBuf> {
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86, FOLDERID_Startup, FOLDERID_Windows};
    let mut out: Vec<PathBuf> = [FOLDERID_Windows, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_ProgramFilesX64, FOLDERID_Startup].iter().filter_map(known_folder_unverified).collect();
    out.extend(common_startup());
    out
}

/// The drive Windows runs from (`C:`), from `GetSystemWindowsDirectoryW`, never the environment.
fn windows_drive() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 260];
    // SAFETY: a buffer of the length given; the answer is the length written, or the length
    // needed when the buffer is too small (then more than the buffer, refused below).
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let w = String::from_utf16(buf.get(..n)?).ok()?;
    let b = w.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then(|| w[..2].to_string())
}

/// `setting` with each `%NAME%` replaced from `known` (name, value; any case), as a full path;
/// None when it holds any other variable or a lone `%`, or is not a full path.
fn expand_only(setting: &str, known: &[(&str, &str)]) -> Option<PathBuf> {
    let parts: Vec<&str> = setting.trim().split('%').collect();
    if parts.len().is_multiple_of(2) {
        return None;
    }
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i % 2 == 0 {
            out.push_str(part);
        } else {
            out.push_str(known.iter().find(|(n, _)| part.eq_ignore_ascii_case(n))?.1);
        }
    }
    Some(PathBuf::from(out)).filter(|p| p.is_absolute())
}

/// A text value in HKLM `key` as stored (REG_SZ or REG_EXPAND_SZ, nothing expanded: Windows would
/// expand it from this process's environment); None when it is missing, of another kind or
/// cannot be read. Only administrators write there.
fn machine_text(key: &str, value: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegGetValueW};
    let k: Vec<u16> = key.encode_utf16().chain([0]).collect();
    let v: Vec<u16> = value.encode_utf16().chain([0]).collect();
    let mut buf = vec![0u16; 32 * 1024];
    let mut bytes = (buf.len() * 2) as u32;
    // SAFETY: NUL-ended key and value names, no type wanted back, and a buffer of the byte count
    // given, which the call sets to the count it wrote.
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, k.as_ptr(), v.as_ptr(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut bytes) };
    if r != 0 {
        return None;
    }
    let s = &buf[..(bytes as usize / 2).min(buf.len())];
    String::from_utf16(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]).ok()
}

/// One of everyone's folders as the machine sets it: `value` in HKLM `key`, its variables put in
/// from `known` only. Missing, not text, or holding any other variable: `default`.
fn machine_folder(key: &str, value: &str, known: &[(&str, &str)], default: PathBuf) -> PathBuf {
    machine_text(key, value).and_then(|s| expand_only(&s, known)).unwrap_or(default)
}

/// ProgramData, never from the environment (Windows' own answer, `FOLDERID_ProgramData`, follows
/// the SystemDrive variable the process started with): the machine's setting (ProfileList's
/// `ProgramData`, `%SystemDrive%\ProgramData`) with SystemDrive as the Windows folder's drive;
/// else `<that drive>\ProgramData`.
fn program_data() -> Option<PathBuf> {
    let drive = windows_drive()?;
    let default = PathBuf::from(format!(r"{drive}\ProgramData"));
    Some(machine_folder(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", "ProgramData", &[("SystemDrive", &drive)], default))
}

/// Everyone's Startup folder, never from the environment (Windows' own answer,
/// `FOLDERID_CommonStartup`, follows the ProgramData variable the process started with): the
/// machine's setting (User Shell Folders' `Common Startup`,
/// `%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup`) with ProgramData from
/// `program_data`; else that folder under it.
fn common_startup() -> Option<PathBuf> {
    let drive = windows_drive()?;
    let pd = program_data()?;
    let pd_text = pd.to_string_lossy().into_owned();
    let default = pd.join(r"Microsoft\Windows\Start Menu\Programs\Startup");
    let known = [("ProgramData", pd_text.as_str()), ("ALLUSERSPROFILE", pd_text.as_str()), ("SystemDrive", drive.as_str())];
    Some(machine_folder(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", "Common Startup", &known, default))
}

/// Known folders' TEXT sorted by the path rule, nothing opened: a path on a drive letter whose
/// device is a local disk (`LOCAL_DEVICES`) may be opened and compared by identity; anything else
/// (a share, a mapped or subst drive, an unknown device, a text the path rule refuses) is kept as
/// text only.
fn sort_system(texts: Vec<PathBuf>, device: &dyn Fn(&[u16]) -> DosName) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut on_pc = Vec::new();
    let mut text_only = Vec::new();
    for t in texts {
        let v = raw(&verbatim(&t, Path::new("")));
        let lettered = v.len() >= 6 && verbatim_prefix(&v) && letter(v[4]) && v[5] == COLON;
        let dev = if lettered { device(&v[4..6]) } else { DosName::Missing };
        let local = check_path(&t, Path::new(""), &Nowhere).is_ok() && matches!(&dev, DosName::Is(d) if local_device(d));
        if local {
            on_pc.push(t);
            continue;
        }
        // Text only; and the same place in the other form a held folder's final path may show:
        // a mapped letter's share (`\\server\share\...`), a subst drive's target (`C:\work\...`),
        // both from this session's own table (no contact).
        let rest: &[u16] = if lettered && v.len() > 6 { &v[6..] } else { &[] };
        if let DosName::Is(d) = &dev
            && let Some(base) = share_of_device(d).or_else(|| dos_path(d).map(|p| p[4..].to_vec()))
        {
            let mut alt = base;
            while alt.last() == Some(&BS) {
                alt.pop();
            }
            alt.extend_from_slice(rest);
            text_only.push(PathBuf::from(OsString::from_wide(&alt)));
        }
        text_only.push(t);
    }
    (on_pc, text_only)
}

/// The share a mapped drive's device name leads to (`\Device\LanmanRedirector\;Z:...\server\share`
/// or `\??\UNC\server\share`) as `\\server\share`; None for anything else.
fn share_of_device(dev: &[u16]) -> Option<Vec<u16>> {
    let (server, share) = if starts_ci(dev, r"\??\UNC\") {
        let mut p = dev[8..].split(|&c| c == BS);
        (p.next()?, p.next()?)
    } else {
        let parts: Vec<&[u16]> = dev.split(|&c| c == BS).collect();
        let at = parts.iter().rposition(|p| p.first() == Some(&u16::from(b';')))?;
        (*parts.get(at + 1)?, *parts.get(at + 2)?)
    };
    (!server.is_empty() && !share.is_empty()).then(|| [vec![BS, BS], server.to_vec(), vec![BS], share.to_vec()].concat())
}

/// A known folder's path as Windows has it, WITHOUT checking that it is there
/// (`SHGetKnownFolderPath` with KF_FLAG_DONT_VERIFY): with flags 0 Windows looks for the folder
/// first, and a known folder redirected to `\\host\share` is then contacted before any guard code
/// sees its text (measured: a missing redirected folder answered 0x80070003). The text comes back
/// untouched; judge it with `check_path` before anything opens it. None when Windows has no path.
pub fn known_folder_unverified(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
    const KF_FLAG_DONT_VERIFY: u32 = 0x4000;
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: a known folder id and an out-pointer; the string is freed below on every path.
    let hr = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY as _, std::ptr::null_mut(), &mut p) };
    // SAFETY: the NUL-ended string Windows handed back (or null).
    let s = if hr >= 0 { unsafe { wide_z(p) } } else { None };
    // SAFETY: the buffer SHGetKnownFolderPath allocated (null is allowed).
    unsafe { CoTaskMemFree(p.cast()) };
    s.filter(|s| !s.is_empty()).map(PathBuf::from)
}

/// A file the shell acts on when it merely shows or opens a folder (or a drive): `desktop.ini`,
/// `autorun.inf`, and `.url`, `.website` (a pinned site, read like a `.url`), `.lnk`, `.pif` (a
/// program's shortcut), `.scf`, `.library-ms`, `.searchConnector-ms` files (case-blind; trailing
/// dots and spaces dropped, as Windows drops them). For an app that saves files under names from
/// outside, as well as for `check_output_name` and `create_new_in`.
pub fn shell_file(name: &str) -> bool {
    let n = name.trim_end_matches(['.', ' ']).to_lowercase();
    n == "desktop.ini" || n == "autorun.inf" || n.rsplit_once('.').is_some_and(|(_, e)| ["url", "website", "lnk", "pif", "scf", "library-ms", "searchconnector-ms"].contains(&e))
}

/// The output file's name by its text (F12): not a bare device name, not a shell file
/// (`shell_file`), and one the option takes: `allowed` lists extensions with their dot (`.json`:
/// the name ends in exactly that, case-blind; a trailing dot or space is not that extension) and
/// exact names without one (`SHA256SUMS`: the whole name, case-blind). `check_path` judges the
/// rest of the path.
pub fn check_output_name(path: &Checked, allowed: &[&str]) -> Result<(), Refusal> {
    let s = units(path.as_path());
    let mut name: &[u16] = s.rsplit(|&c| c == BS).next().unwrap_or(&[]);
    if name.len() >= 2 && letter(name[0]) && name[1] == COLON {
        name = &name[2..];
    }
    if name.is_empty() {
        return Err(Refusal::NotAPath);
    }
    if bare_device(name) {
        return Err(Refusal::Device);
    }
    let name = String::from_utf16_lossy(name);
    if shell_file(&name) {
        return Err(Refusal::ShellFile);
    }
    let lower = name.to_lowercase();
    let own_ext = lower.rsplit_once('.').map(|(_, e)| e);
    let fits = allowed.iter().any(|a| match a.strip_prefix('.') {
        Some(ext) => own_ext == Some(ext.to_lowercase().as_str()),
        None => lower == a.to_lowercase(),
    });
    if fits { Ok(()) } else { Err(Refusal::Extension) }
}

/// An output file option's path (already `Checked`), judged before the command does any work
/// (F12): the name rule first (`check_output_name`, text), then the file system through `probe`
/// (`probe` for real, a fake in tests): its folder is there and on the drive or server its text
/// names, it is not protected (`Protected::refuses`), and the path is not a folder, not a device,
/// and empty unless `overwrite`. A probe with no answer is a refusal (`unknown_folder`).
pub fn check_output(path: &Checked, allowed: &[&str], overwrite: bool, protected: &Protected, probe: &dyn Fn(&Checked) -> Probe) -> Result<(), Refusal> {
    check_output_name(path, allowed)?;
    let folder = path.parent().ok_or(Refusal::NotAPath)?;
    match probe(&folder) {
        Probe::Folder => {}
        Probe::Elsewhere => return Err(Refusal::LinkElsewhere),
        Probe::Unknown => return Err(Refusal::UnknownFolder),
        Probe::Missing | Probe::File | Probe::Device => return Err(Refusal::NoFolder),
    }
    if let Some(r) = protected.refuses(&folder) {
        return Err(r);
    }
    match probe(path) {
        Probe::Missing => Ok(()),
        Probe::File if overwrite => Ok(()),
        Probe::File => Err(Refusal::Exists),
        Probe::Folder => Err(Refusal::IsFolder),
        Probe::Device => Err(Refusal::Device),
        Probe::Elsewhere => Err(Refusal::LinkElsewhere),
        Probe::Unknown => Err(Refusal::UnknownFolder),
    }
}

/// A destination folder option (`--to`), already `Checked`: it must be there and be a folder on
/// the drive or server its text names (the guard never makes one), never inside a protected folder
/// (`Protected::refuses`) and never holding one of the app's own folders (`contains`).
pub fn check_output_folder(folder: &Checked, protected: &Protected, probe: &dyn Fn(&Checked) -> Probe) -> Result<(), Refusal> {
    match probe(folder) {
        Probe::Folder => {}
        Probe::File => return Err(Refusal::NotAFolder),
        Probe::Device => return Err(Refusal::Device),
        Probe::Elsewhere => return Err(Refusal::LinkElsewhere),
        Probe::Unknown => return Err(Refusal::UnknownFolder),
        Probe::Missing => return Err(Refusal::NoFolder),
    }
    if let Some(r) = protected.refuses(folder) {
        return Err(r);
    }
    if contains(folder, &protected.own)? {
        return Err(Refusal::OwnFolder);
    }
    Ok(())
}

/// Whether two output paths lead to the same file: the same text once absolute, or the same
/// folder (by its final path) and the same name (case-blind), or, when both are there, the same
/// file by identity. Each name is looked at as itself first: a FILE link (a symbolic link to a
/// file) is judged as itself, never followed (its target may be on another machine; the writers
/// replace the link, never write its target, as `probe` says), so it is the same output only as
/// itself. A folder, or a directory link, is opened as the app will use it (followed, then judged
/// by where the handle really is: off its drive or server, it answers nothing).
pub fn same_output(a: &Checked, b: &Checked) -> bool {
    let (a, b) = (a.as_path(), b.as_path());
    if key(a) == key(b) {
        return true;
    }
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_lowercase());
    let folder = |p: &Path| p.parent().and_then(|d| open_checked(d, false).ok()).and_then(|h| h.final_path()).map(|f| f.to_string_lossy().to_lowercase());
    if name(a).is_some() && name(a) == name(b) && folder(a).is_some() && folder(a) == folder(b) {
        return true;
    }
    let id = |p: &Path| {
        let itself = open_checked(p, true).ok()?;
        match itself.attributes() {
            // A file or a file link: itself, never followed.
            Some((at, _)) if at & DIRECTORY == 0 => itself.identity(),
            Some(_) => open_checked(p, false).ok().and_then(|h| h.identity()),
            None => None,
        }
    };
    matches!((id(a), id(b)), (Some(x), Some(y)) if x == y)
}

/// Why an output file was not written.
#[derive(Debug)]
pub enum WriteError {
    /// Something appeared at the path since it was checked, and replacing was not asked for.
    Exists,
    /// Its folder is (or became, since the check) a protected one, one that cannot be told
    /// (`UnknownFolder`), or one off the drive or server its text names (`LinkElsewhere`); or (in
    /// `create_new_in`) the name is not one a file may take here.
    Refused(Refusal),
    Io(std::io::Error),
}

/// The folder an output file goes into, held open from the first look until the file is in
/// place: with listing access and shared for reading and writing but not for deleting, so while
/// it is held the folder itself cannot be renamed, removed or swapped for a link. Judged through
/// the handle: on the drive or server its text names, not protected.
fn hold_output_folder(folder: &Path, protected: &Protected) -> Result<Handle, WriteError> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE};
    let held = open_with(folder, false, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE).map_err(WriteError::Io)?;
    if left(folder, &held) {
        return Err(WriteError::Refused(Refusal::LinkElsewhere));
    }
    if let Some(r) = protected.refuses_held(&held) {
        return Err(WriteError::Refused(r));
    }
    Ok(held)
}

/// Makes the file `name` new inside the held folder, by the folder's handle (`NtCreateFile` with
/// `RootDirectory`): whatever the folder's path now leads to, the file is made in the folder that
/// was judged. Opened for writing (and for its own deletion, `delete`); never replaces anything.
fn create_in(held: &Handle, name: &[u16], delete: bool) -> std::io::Result<std::fs::File> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile};
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    if name.is_empty() || name.len() > 255 {
        return Err(std::io::Error::from_raw_os_error(123));
    }
    let bytes = (name.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr() as *mut u16 };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: held.0, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let access = GENERIC_WRITE | SYNCHRONIZE | FILE_READ_ATTRIBUTES | if delete { DELETE } else { 0 };
    // SAFETY: the name and attributes live across the call; the handle is owned by the File below.
    let status = unsafe { NtCreateFile(&mut h, access, &oa, &mut io, std::ptr::null(), FILE_ATTRIBUTE_NORMAL, 0, FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, std::ptr::null(), 0) };
    if status < 0 {
        // SAFETY: a plain conversion of a status code.
        return Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32));
    }
    // SAFETY: a handle NtCreateFile just made, owned from here by the File.
    Ok(unsafe { std::fs::File::from_raw_handle(h as _) })
}

/// Renames the open file to `name` inside the held folder, by both handles (`NtSetInformationFile`,
/// FILE_RENAME_INFORMATION with the folder as `RootDirectory`: the Win32 wrapper takes no root).
/// With `replace`, POSIX semantics where the file system has them (a reader holding the old file
/// open does not block it), else a plain replace; without it, a file already there is never
/// replaced (`AlreadyExists`).
fn rename_in(file: &std::fs::File, held: &Handle, name: &[u16], replace: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    rename_handle(file.as_raw_handle() as _, held.0, name, replace)
}

/// `rename_in` for any open handle (opened with DELETE access) and a held folder's handle. With
/// `replace`, the plain replace is tried after ANY refusal of the POSIX one, as it always was for
/// the guard's own writers (their callers read the plain replace's answers).
fn rename_handle(file: windows_sys::Win32::Foundation::HANDLE, held: windows_sys::Win32::Foundation::HANDLE, name: &[u16], replace: bool) -> std::io::Result<()> {
    rename_handle_as(file, held, name, replace, false)
}

/// `rename_handle`; with `strict`, the plain replace only where the file system has no extended
/// class (`rename_into`): any other answer of the POSIX replace stands, so a target held by
/// another stays a sharing violation (the plain replace says access denied for it).
fn rename_handle_as(file: windows_sys::Win32::Foundation::HANDLE, held: windows_sys::Win32::Foundation::HANDLE, name: &[u16], replace: bool, strict: bool) -> std::io::Result<()> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FileRenameInformation, FileRenameInformationEx, NtSetInformationFile};
    use windows_sys::Win32::Foundation::RtlNtStatusToDosError;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let header = std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName);
    let size = header + (name.len() + 1) * 2;
    let attempt = |class: i32, flags: u32| -> std::io::Result<()> {
        let mut buf = vec![0u64; size.div_ceil(8)];
        let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
        // SAFETY: an 8-byte aligned buffer large enough for the header and the name with its NUL.
        unsafe {
            (*info).Anonymous.Flags = flags;
            (*info).RootDirectory = held;
            (*info).FileNameLength = (name.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(name.as_ptr(), std::ptr::addr_of_mut!((*info).FileName) as *mut u16, name.len());
        }
        let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: the open file (with DELETE access), a status block and the buffer of the size given.
        let status = unsafe { NtSetInformationFile(file, &mut io, info as *const _, size as u32, class) };
        // SAFETY: a plain conversion of a status code.
        if status >= 0 { Ok(()) } else { Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)) }
    };
    // The plain replace over a read-only file or a folder: NTFS answers access denied, FAT32 a
    // name collision (both measured); read as NTFS's answer, the one every caller handles (a
    // replace that was asked for is never "something is there").
    let plain_replace = || attempt(FileRenameInformation, 1).map_err(|e| if matches!(e.raw_os_error(), Some(183 | 80)) { std::io::Error::from_raw_os_error(5) } else { e });
    let posix = FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS;
    let r = if replace {
        // Strict: the plain replace only where the file system has no extended class (it answers
        // one of these).
        attempt(FileRenameInformationEx, posix).or_else(|e| if !strict || matches!(e.raw_os_error(), Some(1 | 50 | 87 | 124)) { plain_replace() } else { Err(e) })
    } else {
        attempt(FileRenameInformation, 0)
    };
    r.map_err(|e| if matches!(e.raw_os_error(), Some(183 | 80)) { std::io::Error::from(std::io::ErrorKind::AlreadyExists) } else { e })
}

/// Marks an open file for deletion (FileDispositionInfo): gone when its handle closes.
fn delete_open(file: &std::fs::File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
    let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the open file (opened with DELETE access) and the struct of the size given.
    unsafe { SetFileInformationByHandle(file.as_raw_handle() as _, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) };
}

/// A temporary file inside the held folder: a short random name (`~` and 12 hex digits `.tmp`,
/// so the final name may still be 255 characters), deleted when dropped unless kept: on every
/// error, an abort by the caller and an unwinding panic alike.
struct Temp {
    file: std::fs::File,
    kept: bool,
}

impl Temp {
    fn create(held: &Handle) -> Result<Temp, WriteError> {
        use std::hash::{BuildHasher, Hasher};
        for n in 0u32..20 {
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u128(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
            h.write_u32(std::process::id());
            h.write_u32(n);
            let name = wide(&format!("~{:012x}.tmp", h.finish() & 0xFFFF_FFFF_FFFF));
            match create_in(held, &name, true) {
                Ok(file) => return Ok(Temp { file, kept: false }),
                Err(e) if matches!(e.raw_os_error(), Some(183 | 80)) => continue,
                Err(e) => return Err(WriteError::Io(e)),
            }
        }
        Err(WriteError::Io(std::io::Error::from(std::io::ErrorKind::AlreadyExists)))
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        if !self.kept {
            delete_open(&self.file);
        }
    }
}

/// An output file, written whole or not at all (`write_output_with` with the bytes).
///
/// What it checks and what it does not: the FOLDER is opened by its path and links on the way to
/// it, a junction at the folder itself included, are followed (then judged where they really
/// lead: off the drive or server the text names is `link_elsewhere`, inside a `Protected` folder
/// is refused); with an empty `Protected` nothing is refused for where it leads. That is right
/// for `--out` and other files in a folder the CALLER chose. It is wrong for the app's OWN files
/// (a junction planted at the app's data folder would carry them anywhere): those go through
/// `own_folder`, which holds the folder from the drive down and follows nothing.
pub fn write_output(path: &Checked, body: &[u8], overwrite: bool, protected: &Protected) -> Result<(), WriteError> {
    use std::io::Write;
    write_output_with(path, overwrite, protected, &mut |f: &mut std::fs::File| f.write_all(body))
}

/// An output file the caller fills (`fill` writes into it; an error from it aborts), written whole
/// or not at all. Its folder is held open (`hold_output_folder`) and judged through that handle: on
/// the drive or server its text names, not protected. The temporary file is made inside the held
/// folder by its handle (`create_in`), filled, made durable (`sync_all`); the held folder is judged
/// again, and the file is moved to its name inside that same folder, by its handle (`rename_in`),
/// the folder still held: whatever a path above it is re-pointed to meanwhile, nothing lands
/// outside the folder that was judged, and a run that writes late (a detached one, hours on) never
/// writes into a folder that became protected. Without `overwrite` the move never replaces anything
/// (a file that appeared since the check is kept: `Exists`); with it a READ-ONLY file there is
/// never replaced, on any volume: `Io` with access denied (5), NTFS's own answer, also on a share
/// whose server would let the rename take it. No folder is made; the temporary file
/// is deleted on every failure and on an abort.
pub fn write_output_with(path: &Checked, overwrite: bool, protected: &Protected, fill: &mut dyn FnMut(&mut std::fs::File) -> std::io::Result<()>) -> Result<(), WriteError> {
    let p = path.as_path();
    let (Some(folder), Some(name)) = (p.parent(), p.file_name()) else { return Err(WriteError::Io(std::io::Error::from(std::io::ErrorKind::InvalidInput))) };
    let name: Vec<u16> = name.encode_wide().collect();
    let held = hold_output_folder(folder, protected)?;
    let mut tmp = Temp::create(&held)?;
    fill(&mut tmp.file).map_err(WriteError::Io)?;
    tmp.file.sync_all().map_err(WriteError::Io)?;
    if let Some(r) = protected.refuses_held(&held) {
        return Err(WriteError::Refused(r));
    }
    // A read-only file at the name, looked at as itself: refused with NTFS's own answer (access
    // denied), also where the volume would let the rename take it (a QNAP share over SMB,
    // measured). Any other answer of the look leaves the rename to answer, as before.
    if overwrite && matches!(look_name(held.0, &name), Ok(AtName::Here(a)) if a & 1 != 0) {
        return Err(WriteError::Io(std::io::Error::from_raw_os_error(5)));
    }
    rename_in(&tmp.file, &held, &name, overwrite).map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { WriteError::Exists } else { WriteError::Io(e) })?;
    tmp.kept = true;
    drop(tmp);
    drop(held);
    Ok(())
}

/// A file name from outside, for a file made inside a checked folder (`create_new_in`): one name
/// (no `\`, `/`, `:` or characters Windows refuses in names, not `.` or `..`, no trailing dot or
/// space, at most 255 characters), not a device name (bare, or with an extension or spaces
/// before it: `nul.json`, `con .txt`, `COM1.log`, `LPT¹`, `CONIN$`), not a shell file.
pub fn check_new_name(name: &OsStr) -> Result<(), Refusal> {
    let u: Vec<u16> = name.encode_wide().collect();
    if u.contains(&COLON) {
        return Err(Refusal::Stream);
    }
    let bad = |c: u16| c < 32 || "\\/*?\"<>|".encode_utf16().any(|b| b == c);
    if u.is_empty() || u.len() > 255 || u.iter().any(|&c| bad(c)) || u == [DOT] || u == [DOT, DOT] || matches!(u.last(), Some(&c) if c == DOT || c == u16::from(b' ')) {
        return Err(Refusal::NotAPath);
    }
    if bare_device(&u) || reserved_device_name(&u) {
        return Err(Refusal::Device);
    }
    if shell_file(&String::from_utf16_lossy(&u)) {
        return Err(Refusal::ShellFile);
    }
    Ok(())
}

/// A name Windows reads as a device even with an extension (`nul.json`, `con .txt`, `COM1.log`):
/// the part before the first dot, spaces at its end dropped, any case, is `CON`, `PRN`, `AUX`,
/// `NUL`, `CONIN$`, `CONOUT$`, or `COM`/`LPT` with one digit 0-9 or a superscript ¹ ² ³ (as Git
/// for Windows judges a path part; VibeRepos' reviewed list). Measured on Windows 11 (build
/// 26200, 2026-11-30): `nul.json`, `con .txt`, `COM1.log`, `CONIN$.txt` opened by a plain path are
/// regular files there (only the bare name is the device); they stay refused all the same, since
/// Windows 10 and many tools still read them as the device, so a file made under such a name is a
/// trap for whoever meets it later.
fn reserved_device_name(u: &[u16]) -> bool {
    let text = String::from_utf16_lossy(u);
    let base = text.split('.').next().unwrap_or("").trim_end_matches(' ').to_lowercase();
    let numbered = |p: &str| base.strip_prefix(p).is_some_and(|n| n.chars().count() == 1 && n.chars().all(|c| c.is_ascii_digit() || matches!(c, '\u{00B9}' | '\u{00B2}' | '\u{00B3}')));
    matches!(base.as_str(), "con" | "prn" | "aux" | "nul" | "conin$" | "conout$") || numbered("com") || numbered("lpt")
}

/// A new file under a name from outside, inside a checked folder (`check_output_folder` first):
/// the name judged (`check_new_name`), the folder held and judged as `write_output` does, and the
/// file made inside it by the folder's handle, never replacing anything (`Exists`). The caller
/// writes it; a failure there leaves what was written (the caller removes it if it must).
pub fn create_new_in(folder: &Checked, name: &OsStr, protected: &Protected) -> Result<std::fs::File, WriteError> {
    check_new_name(name).map_err(WriteError::Refused)?;
    let held = hold_output_folder(folder.as_path(), protected)?;
    let units: Vec<u16> = name.encode_wide().collect();
    create_in(&held, &units, false).map_err(|e| if matches!(e.raw_os_error(), Some(183 | 80)) { WriteError::Exists } else { WriteError::Io(e) })
}

// ---------- files read as input ----------

/// Why a file given as input was not read.
#[derive(Debug)]
pub enum ReadRefusal {
    /// Nothing is there.
    Missing,
    /// A folder, or it changed into something else while it was opened.
    NotAFile,
    /// A symbolic link or junction (a name that leads elsewhere, maybe to another machine).
    Link,
    /// Opened, it leads off the drive or server its text names (a directory link on the way).
    Elsewhere,
    /// A device, not a file on a disk.
    Device,
    /// Larger than the cap the caller gave.
    TooBig,
    Io(std::io::Error),
}

impl ReadRefusal {
    /// The word for `error.state` (`io` for Windows' own errors: their words go in `detail`).
    pub fn word(&self) -> &'static str {
        match self {
            ReadRefusal::Missing => "not_found",
            ReadRefusal::NotAFile => "not_a_file",
            ReadRefusal::Link => "link",
            ReadRefusal::Elsewhere => "link_elsewhere",
            ReadRefusal::Device => "device",
            ReadRefusal::TooBig => "too_big",
            ReadRefusal::Io(_) => "io",
        }
    }
}

/// A file opened as input (`@file`, a list, a big file read in parts): a regular file on a disk,
/// never a device (by name before it is opened, by `GetFileType` once it is), never a folder and
/// never a link (a name surrogate: symbolic link, junction, mount point; a cloud file's
/// placeholder is a file), never off the drive or server its text names (a directory link on the
/// way: `Elsewhere`). The file is looked at through a handle to itself first (no link followed),
/// then opened to read from that same handle (`ReOpenFile`, never by name again), and both must be
/// the same file (by identity). Size is the caller's to judge (`read_capped`). A link is told
/// before a folder: a directory link is `Link`, never `NotAFile`.
///
/// A file another process replaces whole by a move (a run file saved once a second) can vanish
/// for the moment of the move at the look, or be held or deleted by the move between the look and
/// the reopen: then the whole checked open is made again, each time fully checked. A sharing
/// violation or a delete pending (told from a real denial by the NT status read right after the
/// failed call) gets the growing pauses of `RETRY_PAUSES_MS` (7 more tries within about 400 ms,
/// enough for a machine under load); a file not there (or another file at the reopen) gets three
/// more looks 15 ms apart (`SHORT_PAUSES_MS`, about 45 ms: a real miss is answered that quickly);
/// a plain access denial, a link, a folder, a device or anything else the look judges is answered
/// at once. What remains: under extreme load a reader can still meet the rename gap at all four
/// looks and answer `not_found` for a file being replaced; the rate is small, not zero (a caller
/// polling a run file reads again on its next turn; a stress test allows a tiny rate). A caller
/// that knows more says so with `open_input_with` (`IfMissing`).
pub fn open_input(path: &Checked) -> Result<std::fs::File, ReadRefusal> {
    open_input_with(path, IfMissing::LookAgain)
}

/// `open_input` with the caller's rule for a file that is not there at the look (`IfMissing`):
/// final at once for a list of files that may or may not be there, three short looks more as
/// `open_input` gives, or the longer growing looks for a file another process replaces by a move.
/// Every other refusal and every other retry is `open_input`'s, unchanged.
pub fn open_input_with(path: &Checked, missing: IfMissing) -> Result<std::fs::File, ReadRefusal> {
    retried(missing, || open_input_once(path))
}

/// `open_input`'s judgement without opening the file to read it: a regular file on a disk, not a
/// device, not a folder, not a link (told before a folder), not off the drive or server its text
/// names, with an identity; the same tries for a file being replaced by a move. For a path an
/// ENGINE must open by name (the engine's own open would follow a file link: this refuses one).
/// Ok says what was there at the look; hand the engine exactly `path.as_path()`.
pub fn check_input(path: &Checked) -> Result<(), ReadRefusal> {
    check_input_with(path, IfMissing::LookAgain)
}

/// `check_input` with the caller's rule for a file that is not there at the look (`IfMissing`).
pub fn check_input_with(path: &Checked, missing: IfMissing) -> Result<(), ReadRefusal> {
    retried(missing, || {
        let (_, first) = look_input(path)?;
        if first.is_none() { Err((ReadRefusal::NotAFile, Again::No)) } else { Ok(()) }
    })
}

/// What a reader does when the file is not there at its look (`open_input_with`,
/// `read_capped_with`, `check_input_with`). A file another process replaces whole by a move can be
/// missing for the moment of the move; a file that is simply not there is missing at every look,
/// and each look again costs its pause. So the caller, who knows which kind of file it reads, picks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IfMissing {
    /// Answered at once, no second look: for a file that may or may not be there (a job's state
    /// file, an optional marker), where a pause per missing file adds up (VibeBackup's `jobs`
    /// paid some 45 ms for each).
    Final,
    /// Three more looks 15 ms apart, about 45 ms (`SHORT_PAUSES_MS`): `open_input`'s own rule.
    #[default]
    LookAgain,
    /// Looks again after growing pauses, about 1.3 s in all (`REPLACE_PAUSES_MS`): for a file
    /// another process keeps replacing by a move (a run file saved once a second), read while
    /// other work loads the machine (the three short looks met the move's gap 12 times in some
    /// 35 000 reads under parallel builds). A file that is really not there costs that long.
    Replaced,
}

/// The pauses before each look again for a file being replaced by a move (`IfMissing::Replaced`):
/// growing, about 1.3 s in all.
const REPLACE_PAUSES_MS: &[u64] = &[5, 10, 20, 40, 80, 160, 320, 640];

/// The pauses between tries of an operation that met a moment's state of a file held by another
/// (a sharing violation, a delete pending; an own file's replace, `rename_at`): growing, about
/// 400 ms in all, then the answer is given. Never used for a link, a folder, a missing file, a
/// plain access denial or any refusal the thing itself explains.
const RETRY_PAUSES_MS: &[u64] = &[5, 10, 20, 40, 80, 120, 120];

/// The short looks again for a file that was not there, or another file at the reopen (the rename
/// gap of a file replaced by a move; under load one 10 ms look was measured too short): three more
/// looks 15 ms apart, about 45 ms, then the answer.
const SHORT_PAUSES_MS: &[u64] = &[15, 15, 15];

/// Whether a refused look or open is tried again, and on which schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Again {
    /// The answer stands (a link, a folder, a device, a plain access denial, ...).
    No,
    /// Not there at the look: the caller's rule (`IfMissing`; by default the short looks, drawn
    /// from the same three as `Short`).
    Missing,
    /// Not the same file at the reopen: three short looks more (`SHORT_PAUSES_MS`).
    Short,
    /// A sharing violation or a delete pending: the long schedule (`RETRY_PAUSES_MS`).
    Long,
}

/// A checked look or open, made again (fully) while its refusal can be a moment's state: after the
/// short pause for another file at the reopen, after the caller's pauses for a miss (`missing`),
/// after each long pause for a file held by another; then refused.
fn retried<T>(missing: IfMissing, once: impl Fn() -> Result<T, (ReadRefusal, Again)>) -> Result<T, ReadRefusal> {
    let (mut long, mut short) = (RETRY_PAUSES_MS.iter(), SHORT_PAUSES_MS.iter());
    let mut gap = match missing {
        IfMissing::Final | IfMissing::LookAgain => [].iter(),
        IfMissing::Replaced => REPLACE_PAUSES_MS.iter(),
    };
    loop {
        let (r, again) = match once() {
            Ok(v) => return Ok(v),
            Err(e) => e,
        };
        let pause = match again {
            Again::No => None,
            // As before this rule existed: a miss and another file share the three short looks.
            Again::Missing if missing == IfMissing::LookAgain => short.next(),
            Again::Missing => gap.next(),
            Again::Short => short.next(),
            Again::Long => long.next(),
        };
        match pause {
            Some(ms) => std::thread::sleep(std::time::Duration::from_millis(*ms)),
            None => return Err(r),
        }
    }
}

const STATUS_DELETE_PENDING: i32 = 0xC000_0056_u32 as i32;
/// A name whose file was deleted while handles on it stay open (NTFS's POSIX delete): an open of
/// a lock file at that moment, measured in the two-locker hammer (Win32: access denied).
const STATUS_FILE_DELETED: i32 = 0xC000_0123_u32 as i32;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    /// The NTSTATUS behind this thread's last Win32 error (ntdll; not in windows-sys).
    fn RtlGetLastNtStatus() -> i32;
    /// One UTF-16 unit in upper case by Windows' own table: the fold of every case-blind name
    /// compare the object manager makes (OBJ_CASE_INSENSITIVE), per unit, no context.
    fn RtlUpcaseUnicodeChar(c: u16) -> u16;
}

/// A text folded the way Windows compares names case-blind: each UTF-16 unit upper-cased by
/// Windows' own table, one for one (never Rust's `to_lowercase`, which folds by context: a
/// word-final capital sigma becomes `ς`, where Windows keeps `Σ` and `σ` one name).
fn fold(s: &[u16]) -> Vec<u16> {
    // SAFETY: a pure table lookup on a plain value.
    s.iter().map(|&c| unsafe { RtlUpcaseUnicodeChar(c) }).collect()
}

/// Two names are one by Windows' case-blind compare (`fold`, unit for unit).
fn same_name(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && fold(a) == fold(b)
}

thread_local! {
    /// The NTSTATUS of this thread's last failed open by `open_with`, read with
    /// `RtlGetLastNtStatus` right after the failed `CreateFileW` on the same thread (Win32 maps a
    /// delete pending and a real denial alike to ERROR_ACCESS_DENIED; only the status tells them
    /// apart).
    static OPEN_STATUS: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
}

/// How a failed open is tried again: a sharing violation, or an access denied that is really a
/// delete pending (`status`: the NTSTATUS read right after the failure), the long schedule; a miss
/// the short one; anything else (a real denial) never.
fn again_for(e: &std::io::Error, status: i32) -> Again {
    match e.raw_os_error() {
        Some(32) => Again::Long,
        Some(5) if status == STATUS_DELETE_PENDING => Again::Long,
        Some(2 | 3) => Again::Missing,
        _ => Again::No,
    }
}

/// The look of `open_input` and `check_input`: the thing at the path opened as itself (no link
/// followed) and judged (on a disk, a link before a folder), with its identity. The refusal, and
/// whether a file being replaced by a move can explain it (worth another try).
fn look_input(path: &Checked) -> Result<(Handle, Option<Id>), (ReadRefusal, Again)> {
    let full = path.as_path();
    if classify(full) == Err(Refusal::Device) {
        return Err((ReadRefusal::Device, Again::No));
    }
    let itself = match open_checked(full, true) {
        Ok(h) => h,
        // Not there at the look: gone for the moment of a move, possibly (a real miss costs one
        // three short looks more, about 45 ms, before `not_found`).
        Err(Opened::Missing) => return Err((ReadRefusal::Missing, Again::Missing)),
        Err(Opened::Elsewhere) => return Err((ReadRefusal::Elsewhere, Again::No)),
        Err(Opened::Failed(e)) => {
            let again = again_for(&e, OPEN_STATUS.with(|s| s.get()));
            return Err((ReadRefusal::Io(e), again));
        }
    };
    if !itself.on_disk() {
        return Err((ReadRefusal::Device, Again::No));
    }
    let Some((attrs, tag)) = itself.attributes() else { return Err((ReadRefusal::Io(std::io::Error::last_os_error()), Again::No)) };
    // A link first: a directory link is a link (an app that reads `NotAFile` as "not my concern"
    // would otherwise let its engine follow it).
    if attrs & REPARSE != 0 && tag & SURROGATE != 0 {
        return Err((ReadRefusal::Link, Again::No));
    }
    if attrs & DIRECTORY != 0 {
        return Err((ReadRefusal::NotAFile, Again::No));
    }
    let first = itself.identity();
    Ok((itself, first))
}

/// One checked open of `open_input`: the refusal, and whether a file being replaced by a move can
/// explain it (worth another try).
fn open_input_once(path: &Checked) -> Result<std::fs::File, (ReadRefusal, Again)> {
    use std::os::windows::io::AsRawHandle;
    let full = path.as_path();
    let (itself, first) = look_input(path)?;
    // Opened to read from the handle already held, never by name again: a link swapped in under
    // the name meanwhile is never opened, let alone followed. Held by a move under way, or deleted
    // by one (a delete pending): another try opens the file that took the name.
    let file = {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, ReOpenFile};
        // SAFETY: the open handle `itself`; the new handle is owned by the File made from it.
        let h = unsafe { ReOpenFile(itself.0, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0) };
        if h == INVALID_HANDLE_VALUE {
            // SAFETY: a plain read of this thread's last status, right after the failed call.
            let status = unsafe { RtlGetLastNtStatus() };
            let e = std::io::Error::last_os_error();
            let again = again_for(&e, status);
            return Err((ReadRefusal::Io(e), again));
        }
        // SAFETY: a handle just opened, owned by nothing else.
        unsafe { std::fs::File::from_raw_handle(h as _) }
    };
    drop(itself);
    let again = Handle(file.as_raw_handle() as _);
    let (disk, now, gone) = (again.on_disk(), again.identity(), left(full, &again));
    std::mem::forget(again); // the handle is the file's: closed when `file` drops
    if gone {
        return Err((ReadRefusal::Elsewhere, Again::No));
    }
    if !disk {
        return Err((ReadRefusal::Device, Again::No));
    }
    if first.is_none() {
        return Err((ReadRefusal::NotAFile, Again::No));
    }
    // Never another file (the reopen is of the same one): kept as a last check.
    if first != now {
        return Err((ReadRefusal::NotAFile, Again::Short));
    }
    if !file.metadata().map_err(|e| (ReadRefusal::Io(e), Again::No))?.is_file() {
        return Err((ReadRefusal::NotAFile, Again::No));
    }
    Ok(file)
}

/// A file read whole as input (`open_input`), at most `cap` bytes: checked on the open file and
/// while reading, so no more than `cap` and one byte is ever read.
pub fn read_capped(path: &Checked, cap: u64) -> Result<Vec<u8>, ReadRefusal> {
    read_whole(open_input(path)?, cap)
}

/// `read_capped` with the caller's rule for a file that is not there at the look (`IfMissing`):
/// `Final` for a file that may simply not be there, `Replaced` for one another process keeps
/// replacing by a move.
pub fn read_capped_with(path: &Checked, cap: u64, missing: IfMissing) -> Result<Vec<u8>, ReadRefusal> {
    read_whole(open_input_with(path, missing)?, cap)
}

/// `read_capped`, the bytes handed back as `Wiped`: overwritten with zeros when dropped (an SSH
/// key's text, a password file). Every refusal and every byte as `read_capped` gives them.
pub fn read_capped_wiped(path: &Checked, cap: u64) -> Result<Wiped, ReadRefusal> {
    read_capped(path, cap).map(Wiped)
}

/// Bytes overwritten with zeros when dropped (`read_capped_wiped`). Read them through `Deref`; a
/// copy the caller makes (a `String`, a parsed key) is the caller's to wipe. Never printed
/// (`Debug` shows the length only).
pub struct Wiped(Vec<u8>);

impl std::ops::Deref for Wiped {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Wiped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Wiped({} bytes)", self.0.len())
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Every byte overwritten with zero, by writes the compiler may not leave out (memory about to be
/// let go is otherwise a dead store it removes).
fn wipe(b: &mut [u8]) {
    for x in b.iter_mut() {
        // SAFETY: a valid, aligned, exclusive reference to one byte.
        unsafe { std::ptr::write_volatile(x, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// An open file read whole, at most `cap` bytes (`read_capped`, `read_capped_at`): checked on the
/// open file and while reading, so no more than `cap` and one byte is ever read. The buffer is
/// sized from the file's length, one byte more to see its end without growing; a file that grows
/// while it is read gets a larger buffer and the smaller one is wiped before it is let go, as is
/// everything read when the answer is a refusal, so no copy of what was read stays behind in
/// memory let go (the bytes handed back are the caller's: `read_capped_wiped`).
fn read_whole(mut file: std::fs::File, cap: u64) -> Result<Vec<u8>, ReadRefusal> {
    use std::io::Read;
    let len = file.metadata().map_err(ReadRefusal::Io)?.len();
    if len > cap {
        return Err(ReadRefusal::TooBig);
    }
    // The most ever held: `cap` and one byte (what tells "over the cap").
    let most = usize::try_from(cap.saturating_add(1)).unwrap_or(usize::MAX);
    let mut buf = vec![0u8; (len as usize).saturating_add(1).min(most)];
    let mut got = 0usize;
    loop {
        if got == buf.len() {
            if got >= most {
                wipe(&mut buf);
                return Err(ReadRefusal::TooBig);
            }
            let mut bigger = vec![0u8; buf.len().saturating_mul(2).clamp(got + 1, most)];
            bigger[..got].copy_from_slice(&buf);
            wipe(&mut buf);
            buf = bigger;
        }
        match file.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                wipe(&mut buf);
                return Err(ReadRefusal::Io(e));
            }
        }
    }
    if got as u64 > cap {
        wipe(&mut buf);
        return Err(ReadRefusal::TooBig);
    }
    buf.truncate(got);
    Ok(buf)
}

// ---------- the walk: a local path opened step by step, nothing followed ----------

const SPACE: u16 = b' ' as u16;
/// FILE_ATTRIBUTE_OFFLINE, RECALL_ON_OPEN and RECALL_ON_DATA_ACCESS: a cloud placeholder (its data,
/// or a folder's listing, is not on this disk: opening or reading it asks the cloud).
const PLACEHOLDER: u32 = 0x1000 | 0x4_0000 | 0x40_0000;
/// IO_REPARSE_TAG_MOUNT_POINT: a junction (or a volume mounted in a folder).
const MOUNT_POINT: u32 = 0xA000_0003;
/// How many subst drives and judged junctions one walk passes before it refuses (`TooDeep`).
const MAX_HOPS: usize = 8;
/// FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE: a walk's handles are in no one's way.
const SHARE_ALL: u32 = 7;
/// FILE_SHARE_READ | FILE_SHARE_WRITE: an own folder held so it cannot be renamed or removed.
const PIN_SHARE: u32 = 3;
/// FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE: a folder step (or a
/// made folder) opened so it can be listed through its handle.
const STEP_ACCESS: u32 = 0x1 | 0x20 | 0x80 | 0x0010_0000;
const STATUS_OBJECT_NAME_INVALID: i32 = 0xC000_0033_u32 as i32;
const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
const STATUS_SHARING_VIOLATION: i32 = 0xC000_0043_u32 as i32;
const STATUS_FILE_IS_A_DIRECTORY: i32 = 0xC000_00BA_u32 as i32;
const STATUS_NOT_A_DIRECTORY: i32 = 0xC000_0103_u32 as i32;

/// The words of `WalkRefusal::word` and `AtError::word` that are not core's state words. An app
/// whose commands can give them declares them in its `App.states`, and an app that reads no input
/// files (`App.reads_files` false, no JSON option) declares `link` and `not_a_file` too: core lists
/// those two only for an app that reads files.
pub const WALK_STATES: &[&str] = &["network", "odd_name", "placeholder", "too_deep"];

/// What a walk may pass. The default passes neither.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WalkRules {
    /// A junction (a mount point) onto a folder of a local drive letter, or onto a local volume by
    /// its GUID (a volume mounted in a folder: resolved to its device and judged by
    /// `LOCAL_DEVICES`, then walked from that volume's root), is judged by its target, read from
    /// the reparse data on the handle held at that step and walked by this same rule (so the
    /// target's own steps are judged too), up to 8 subst drives and junctions in all; the kernel
    /// never follows it. Without this every junction is `Link`. A symbolic link is `Link` either
    /// way; a junction onto a share is `Network`, onto anything else `Device`.
    pub junctions: bool,
    /// A cloud placeholder FOLDER may be passed THROUGH (to a part below it) or ended at and
    /// stat'ed; it is held with attributes only and never listed by the guard (listing it could
    /// make the sync client enumerate it from the cloud): `list_at` on it answers `NotAFolder`. A
    /// placeholder FILE is refused either way, and `open_at` never reads one.
    pub placeholder_folders: bool,
}

/// Why a walk stopped: a code word for `error.state` (`word`), never a sentence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkRefusal {
    /// A share, or a drive that leads to another machine (a mapped drive, a subst onto a share,
    /// WebDAV, a remote desktop's drive): a walk is for this PC's own disks.
    Network,
    /// A drive (or a volume reached by its GUID through a judged junction) whose device is not one
    /// of `LOCAL_DEVICES`, or whose opened root is not exactly that device; a junction onto
    /// anything but a drive letter, a volume GUID or a share; or no drive path at all.
    Device,
    /// A part that is empty, `.` or `..`, ends in a dot or a space, holds a separator, a colon or
    /// a character no plain name has, or is over 255 characters: as given, or as the volume
    /// stores it (a short name that stands for such a name).
    OddName,
    /// A symbolic link, a junction (unless `WalkRules::junctions`) or any other name surrogate.
    Link,
    /// A cloud placeholder (offline, recall on open, recall on data access) at a step.
    Placeholder,
    /// A file where a folder is needed.
    NotAFolder,
    /// More than 8 subst drives and judged junctions on the way (a loop, say).
    TooDeep,
    /// Nothing at the part with this index (0: the first part after the drive), or at a target a
    /// junction or subst drive at that part leads to, or somewhere in a tail passed blind that
    /// starts at that part. At 0 also: Windows says the drive letter does not exist (its table
    /// answered ERROR_FILE_NOT_FOUND; an answer that cannot be read is `Device`, never this).
    Missing { at: usize },
    /// Windows refused a step with this error (5: access denied): never taken as fine.
    Os(u32),
    /// `Walked::rewalk`: a step is no longer the one the first walk reached (by identity).
    Changed,
}

impl WalkRefusal {
    /// The word for `error.state`: `network`, `device`, `odd_name`, `link`, `placeholder`,
    /// `not_a_folder`, `too_deep`, `unknown_folder` (Windows' error; its code in `os_error`), and
    /// `not_found` for `Missing` and `changed` for `Changed` (the error codes of those names, with
    /// no state).
    pub fn word(self) -> &'static str {
        match self {
            WalkRefusal::Network => "network",
            WalkRefusal::Device => "device",
            WalkRefusal::OddName => "odd_name",
            WalkRefusal::Link => "link",
            WalkRefusal::Placeholder => "placeholder",
            WalkRefusal::NotAFolder => "not_a_folder",
            WalkRefusal::TooDeep => "too_deep",
            WalkRefusal::Missing { .. } => "not_found",
            WalkRefusal::Os(_) => "unknown_folder",
            WalkRefusal::Changed => "changed",
        }
    }

    /// Windows' error code, for `Os`.
    pub fn os_error(self) -> Option<u32> {
        if let WalkRefusal::Os(c) = self { Some(c) } else { None }
    }

    /// Windows refused this account a step (access denied): the one refusal an elevated shell
    /// might not get, so an app that answers `needs_admin` tells it apart here (the word stays
    /// `unknown_folder`; nothing past the step was looked at).
    pub fn denied(self) -> bool {
        self == WalkRefusal::Os(5)
    }
}

/// A folder held open by a walk or an own folder; the `*_at` operations take it. Its handle is the
/// folder itself (opened with FILE_OPEN_REPARSE_POINT, never a link's target), with listing,
/// traverse and attribute access (attribute access only where this account may pass the folder
/// but not list it), shared for reading, writing and deleting (an own folder's: for reading and
/// writing only, so it cannot be renamed while held). An engine that can take a handle gets it
/// (`AsRawHandle`); it stays the guard's (closed when this drops).
pub struct Held(Handle);

// SAFETY: a kernel handle may be used from any thread; `Held` keeps no other state.
unsafe impl Send for Held {}
// SAFETY: as above; every use of the handle is a system call, which Windows serialises.
unsafe impl Sync for Held {}

impl Held {
    fn raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
        self.0.0
    }

    /// What it is now, asked through its handle (attributes, size, time, identity, stored name).
    /// A folder held only to open from (the folder of a file reached blind: `walk`) answers
    /// `NotAFolder`: it can be opened from, never stat'ed or listed.
    pub fn stat(&self) -> Result<Entry, AtError> {
        if self.0.attributes().is_none() {
            return Err(AtError::NotAFolder);
        }
        entry_of(&self.0)
    }
}

impl std::os::windows::io::AsRawHandle for Held {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.0.0 as _
    }
}

/// A path walked from its drive down (`walk`): the path made of the names the volume stores (long
/// names, in their own case), not of the caller's text; each step's identity (volume serial and
/// file id); and AT MOST ONE handle, the last folder's (the last part when it is a folder, else
/// the folder it is in). NTFS refuses to rename or move a folder while any handle is open at or
/// below it, whatever its sharing, so the walk closes each parent as soon as its child is open,
/// and a caller walking the PERSON'S folders lets go of even the last one (`release`) as soon as it
/// is done with it (open, list, close, per folder), keeping the path and the identities: a later
/// `rewalk` proves it reached the very same folders, or says `Changed`.
pub struct Walked {
    folder: Option<Held>,
    names: Vec<OsString>,
    ids: Vec<Option<Id>>,
    path: PathBuf,
    is_folder: bool,
    rules: WalkRules,
    unseen: usize,
    /// Walked from a share's root (`walk_share`): where that root proved to be (its server, as
    /// Windows names the open handle's place). `rewalk` walks it so again, and `same_as` asks for
    /// the same server (a drive letter remapped to another server is never the same place).
    share: Option<Root>,
}

impl Walked {
    /// How many steps were passed BLIND: a folder this account may not even look at (no
    /// read-attributes, its parent not listable) is passed by one open of the rest of the path
    /// that stops at any reparse point (`walk`); such steps were never looked at one by one and
    /// their identities are not known (`same_as` compares the rest). 0 for a walk that saw every
    /// step.
    pub fn steps_unseen(&self) -> usize {
        self.unseen
    }

    /// The verbatim path built from the stored names (`\\?\X:\...`; through a judged junction or
    /// a subst drive: where it really is). SECOND BEST: an engine that opens it by name opens what
    /// is under that name THEN, and a step swapped meanwhile is followed. Hand a handle instead
    /// wherever the engine takes one (`folder`, `open_at`).
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    /// The stored name of each part, from the drive down (the target's, past a judged junction).
    pub fn names(&self) -> &[OsString] {
        &self.names
    }

    /// Whether the last part is a folder (a drive alone is).
    pub fn is_folder(&self) -> bool {
        self.is_folder
    }

    /// The last folder, held since the walk (the last part when it is a folder, else the folder
    /// it is in; the drive's root for a drive alone); None once `release`d. While it is held,
    /// that folder and every folder above it cannot be renamed or moved by anyone. The folder of a
    /// file reached past an unseen step (`steps_unseen`) is held with traverse (else synchronize)
    /// rights only: `open_at` and the
    /// other relative opens work from it, `list_at` and `Held::stat` answer `NotAFolder`.
    pub fn folder(&self) -> Option<&Held> {
        self.folder.as_ref()
    }

    /// Lets go of the last folder's handle: nothing of the walk is held any more (the path, the
    /// names and the identities stay, for `rewalk` and `same_as`).
    pub fn release(&mut self) {
        self.folder = None;
    }

    /// Whether `other` reached the very same folders and file, step for step, by identity (volume
    /// serial and file id of the root and of every part): every step whose identity both walks
    /// know must match, and the last one must be known to both. A step unknown to one of them is
    /// skipped: an unseen middle folder (passed blind: `steps_unseen`), or a root whose identity a
    /// file system does not give; the last part never. A local drive's root that has no id (FAT and
    /// exFAT read a root's index as 0) is known by its volume's serial, so a walk of such a root
    /// alone is the same as another walk of it, and a stick swapped under the same letter is not.
    /// A file system that keeps no identities at all is never the same. Two walks of
    /// a share (`walk_share`) must have proved the same server at their roots (a drive letter
    /// remapped to another server meanwhile is never the same place, whatever the names); a walk
    /// of a share and one of a drive are never the same. Two share walks whose server gives no
    /// identity for the last step at EITHER time are the same when every step has the same stored
    /// name and every identity both know matches: such a server can prove a folder only by its
    /// being that plain folder still (each step opened as itself, no link passed), as the family's
    /// share routes always did; an identity known at one time and not the other is never the same.
    pub fn same_as(&self, other: &Walked) -> bool {
        let known = |a: &Option<Id>, b: &Option<Id>| a.is_none() || b.is_none() || a == b;
        if self.share.is_some() || other.share.is_some() {
            if self.share != other.share {
                return false;
            }
            if self.ids.last() == Some(&None) && other.ids.last() == Some(&None) {
                return self.ids.len() == other.ids.len() && self.names == other.names && self.ids.iter().zip(&other.ids).all(|(a, b)| known(a, b));
            }
        }
        self.ids.len() == other.ids.len() && self.ids.last().is_some_and(|l| l.is_some() && Some(l) == other.ids.last()) && self.ids.iter().zip(&other.ids).all(|(a, b)| known(a, b))
    }

    /// The same path walked again from the drive (or the share's root) down, by the same rules,
    /// and proved to reach the same steps (`same_as`); one that does not is `Changed`. The new
    /// walk holds its last folder as `walk` does.
    pub fn rewalk(&self) -> Result<Walked, WalkRefusal> {
        let path = Checked(self.path.clone());
        let again = if self.share.is_some() { walk_share(&path, self.rules)? } else { walk(&path, self.rules)? };
        if self.same_as(&again) { Ok(again) } else { Err(WalkRefusal::Changed) }
    }

    /// Whether it was walked from a share's root (`walk_share`).
    pub fn on_share(&self) -> bool {
        self.share.is_some()
    }
}

/// A part's name is not one plain name (`WalkRefusal::OddName`).
fn odd_name(p: &[u16]) -> bool {
    let bad = |c: u16| c < 32 || "\\/:*?\"<>|".encode_utf16().any(|b| b == c);
    p.is_empty() || p.len() > 255 || p == [DOT] || p == [DOT, DOT] || matches!(p.last(), Some(&c) if c == DOT || c == SPACE) || p.iter().any(|&c| bad(c))
}

/// A name from outside as one plain name's units, or None (`AtError::Name`).
fn plain_units(name: &OsStr) -> Option<Vec<u16>> {
    let u: Vec<u16> = name.encode_wide().collect();
    (!odd_name(&u)).then_some(u)
}

fn last_code() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

/// An NTSTATUS as Windows' error code.
fn dos(status: i32) -> u32 {
    // SAFETY: a plain conversion of a status code.
    unsafe { windows_sys::Win32::Foundation::RtlNtStatusToDosError(status) }
}

/// `name` (one plain name) opened or made inside the folder held by `root`, by that handle
/// (`NtCreateFile` with `RootDirectory`, case-blind as every Win32 open is: the file system picks
/// the one entry). The NTSTATUS of a failure; with the handle, whether it was made.
fn nt_open(root: windows_sys::Win32::Foundation::HANDLE, name: &[u16], access: u32, share: u32, disposition: u32, options: u32) -> Result<(Handle, bool), i32> {
    nt_open_with(root, name, 0, access, share, disposition, options)
}

/// `nt_open` with object-attribute flags (`extra`: OBJ_DONT_REPARSE on a share walk's steps).
fn nt_open_with(root: windows_sys::Win32::Foundation::HANDLE, name: &[u16], extra: u32, access: u32, share: u32, disposition: u32, options: u32) -> Result<(Handle, bool), i32> {
    if name.is_empty() || name.len() > 255 || name.contains(&BS) {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    nt_create(root, name, extra, access, share, disposition, options)
}

/// OBJ_DONT_REPARSE: the object manager and the file system stop at the first reparse point met
/// while the name is parsed (STATUS_REPARSE_POINT_ENCOUNTERED) instead of following it.
const OBJ_DONT_REPARSE: u32 = 0x1000;
const STATUS_REPARSE_POINT_ENCOUNTERED: i32 = 0xC000_050B_u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;

/// `NtCreateFile` of `name` (relative to `root`, or a full NT path with a null `root`), case-blind,
/// with `extra` object-attribute flags (`OBJ_DONT_REPARSE`); no name rule of its own (`nt_open`
/// keeps one name; the blind tail keeps judged names).
fn nt_create(root: windows_sys::Win32::Foundation::HANDLE, name: &[u16], extra: u32, access: u32, share: u32, disposition: u32, options: u32) -> Result<(Handle, bool), i32> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    nt_create_as(root, name, extra, access, share, disposition, options, FILE_ATTRIBUTE_NORMAL)
}

/// `nt_create` with the attributes a file made new gets (`open_in`).
#[allow(clippy::too_many_arguments)]
fn nt_create_as(root: windows_sys::Win32::Foundation::HANDLE, name: &[u16], extra: u32, access: u32, share: u32, disposition: u32, options: u32, attributes: u32) -> Result<(Handle, bool), i32> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::NtCreateFile;
    use windows_sys::Win32::Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    if name.is_empty() || name.len() > 32_000 {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let bytes = (name.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: name.as_ptr() as *mut u16 };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: root, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE | extra, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // SAFETY: the name and attributes live across the call; the handle is owned by `Handle` below.
    let status = unsafe { NtCreateFile(&mut h, access, &oa, &mut io, std::ptr::null(), attributes, share, disposition, options, std::ptr::null(), 0) };
    if status < 0 {
        return Err(status);
    }
    Ok((Handle(h), io.Information == 2)) // FILE_CREATED
}

/// The object behind `h` opened again through `h` (`ReOpenFile`: never by name), with other
/// access and sharing.
fn reopen(h: &Handle, access: u32, share: u32, flags: u32) -> std::io::Result<Handle> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::ReOpenFile;
    // SAFETY: an open handle; the new one is owned by `Handle`.
    let n = unsafe { ReOpenFile(h.0, access, share, flags) };
    if n == INVALID_HANDLE_VALUE { Err(std::io::Error::last_os_error()) } else { Ok(Handle(n)) }
}

/// A handle made into a `File` that owns it.
fn into_file(h: Handle) -> std::fs::File {
    use std::os::windows::io::FromRawHandle;
    let raw = h.0;
    std::mem::forget(h);
    // SAFETY: a handle owned by nothing else from here.
    unsafe { std::fs::File::from_raw_handle(raw as _) }
}

/// An open file's identity (`Handle::identity`), the handle staying the file's.
fn file_identity(f: &std::fs::File) -> Option<Id> {
    use std::os::windows::io::AsRawHandle;
    let h = Handle(f.as_raw_handle() as _);
    let id = h.identity();
    std::mem::forget(h); // the file's handle: closed when the file drops
    id
}

impl Handle {
    /// The name the volume stores for it (its long name, in its own case): the last part of where
    /// Windows says it is on its volume (normalised, no volume part); empty for a root.
    fn stored_name(&self) -> Option<Vec<u16>> {
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
        let mut buf = vec![0u16; 32 * 1024];
        // SAFETY: the open handle and a buffer of the length given (4: VOLUME_NAME_NONE, normalised).
        let n = unsafe { GetFinalPathNameByHandleW(self.0, buf.as_mut_ptr(), buf.len() as u32, 4) } as usize;
        (n > 0 && n < buf.len()).then(|| buf[..n].rsplit(|&c| c == BS).next().unwrap_or(&[]).to_vec())
    }

    /// Where it is on its volume, from the root, in the names the volume stores (`\a\b\c`:
    /// normalised, no volume part).
    fn stored_path(&self) -> Option<Vec<u16>> {
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
        let mut buf = vec![0u16; 32 * 1024];
        // SAFETY: the open handle and a buffer of the length given (4: VOLUME_NAME_NONE, normalised).
        let n = unsafe { GetFinalPathNameByHandleW(self.0, buf.as_mut_ptr(), buf.len() as u32, 4) } as usize;
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    /// Where it is in the object table's words (`\Device\HarddiskVolume3\...`).
    fn nt_path(&self) -> Option<Vec<u16>> {
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
        let mut buf = vec![0u16; 32 * 1024];
        // SAFETY: the open handle and a buffer of the length given (2: VOLUME_NAME_NT).
        let n = unsafe { GetFinalPathNameByHandleW(self.0, buf.as_mut_ptr(), buf.len() as u32, 2) } as usize;
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    /// FileStandardInfo: size, links, folder or not.
    fn standard(&self) -> Option<windows_sys::Win32::Storage::FileSystem::FILE_STANDARD_INFO> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_STANDARD_INFO, GetFileInformationByHandleEx};
        // SAFETY: plain data (its bools are zero: false).
        let mut s: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: the open handle and a buffer of the size given (1: FileStandardInfo).
        let ok = unsafe { GetFileInformationByHandleEx(self.0, 1, (&mut s as *mut FILE_STANDARD_INFO).cast(), size_of::<FILE_STANDARD_INFO>() as u32) } != 0;
        ok.then_some(s)
    }

    /// FileBasicInfo: times and attributes.
    fn basic(&self) -> Option<windows_sys::Win32::Storage::FileSystem::FILE_BASIC_INFO> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_BASIC_INFO, GetFileInformationByHandleEx};
        // SAFETY: plain data.
        let mut b: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: the open handle and a buffer of the size given (0: FileBasicInfo).
        let ok = unsafe { GetFileInformationByHandleEx(self.0, 0, (&mut b as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } != 0;
        ok.then_some(b)
    }

    /// A junction's target as its reparse data holds it (`\??\C:\target`, `\??\Volume{..}\`),
    /// read from this handle (the junction itself, held: nothing is followed).
    fn mount_target(&self) -> Option<Vec<u16>> {
        use windows_sys::Win32::System::IO::DeviceIoControl;
        const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
        let mut buf = vec![0u8; 16 * 1024];
        let mut got = 0u32;
        // SAFETY: the open handle, no input, an output buffer of the length given.
        let ok = unsafe { DeviceIoControl(self.0, FSCTL_GET_REPARSE_POINT, std::ptr::null(), 0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut got, std::ptr::null_mut()) } != 0;
        if !ok {
            return None;
        }
        buf.truncate((got as usize).min(buf.len()));
        // REPARSE_DATA_BUFFER: tag, data length, reserved, then the substitute name's offset and
        // length, the print name's, and the names.
        if buf.get(0..4).map(|t| u32::from_le_bytes([t[0], t[1], t[2], t[3]])) != Some(MOUNT_POINT) {
            return None;
        }
        let at = |o: usize| buf.get(o..o + 2).map(|x| usize::from(u16::from_le_bytes([x[0], x[1]])));
        let (off, len) = (at(8)?, at(10)?);
        let raw = buf.get(16..)?.get(off..off.checked_add(len)?)?;
        Some(raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect())
    }
}

/// A DOS device's target or a junction's (`\??\X:\...`, `\??\X:`, `\??\Volume{guid}\...`) as a
/// verbatim path (`\\?\X:\...`, `\\?\Volume{guid}\...`); None for anything else (`\??\UNC\` is
/// told apart before: a network place).
fn dos_path(t: &[u16]) -> Option<Vec<u16>> {
    if !starts_ci(t, r"\??\") {
        return None;
    }
    let rest = &t[4..];
    let lettered = rest.len() >= 2 && letter(rest[0]) && rest[1] == COLON && (rest.len() == 2 || rest[2] == BS);
    if !lettered && volume_name_len(rest).is_none() {
        return None;
    }
    let mut v = wide(r"\\?\");
    v.extend_from_slice(rest);
    if rest.len() == 2 || v.last() == Some(&u16::from(b'}')) {
        v.push(BS);
    }
    Some(v)
}

/// The length of a volume's GUID name at the start of `s` (`Volume{` 36 hex digits and dashes
/// `}`), when it is followed by nothing or a separator.
fn volume_name_len(s: &[u16]) -> Option<usize> {
    const N: usize = 7 + 36 + 1;
    let ok = s.len() >= N
        && starts_ci(s, "Volume{")
        && s[7..43].iter().all(|&c| c == u16::from(b'-') || (c < 128 && (c as u8).is_ascii_hexdigit()))
        && s[43] == u16::from(b'}')
        && (s.len() == N || s[N] == BS);
    ok.then_some(N)
}

/// The local block devices a walk takes, by the start of their device name (`QueryDosDeviceW`):
/// hard disk volumes (fixed and removable disks, VHDs, Storage Spaces, BitLocker; `Harddisk`
/// covers `HarddiskVolumeN` and `HarddiskN\PartitionM`), CD and DVD drives, floppies, VeraCrypt
/// volumes (its driver names them `\Device\VeraCryptVolume<letter>`) and ImDisk RAM disks and
/// images (`\Device\ImDisk<n>`). Anything else is refused: network redirectors, WebDAV, a remote
/// desktop's drives, user-mode file systems (WinFsp, Dokan), unknown devices. The VeraCrypt and
/// ImDisk prefixes are UNVERIFIED here (taken from memory of their drivers, not from a mounted
/// volume). A drive letter whose DOS-device name is a link to another object rather than the
/// volume itself is refused (the opened root must be exactly the device named: fails closed).
/// ADDITIONS ARE THE OWNER'S CALL: a prefix goes in only when its driver's device name is known
/// for certain.
const LOCAL_DEVICES: &[&str] = &[r"\Device\Harddisk", r"\Device\CdRom", r"\Device\Floppy", r"\Device\VeraCryptVolume", r"\Device\ImDisk"];

/// One of this PC's own block devices (`LOCAL_DEVICES`), by its device name as `QueryDosDeviceW`
/// gives it (`\Device\HarddiskVolume3`; letters compared case-blind). Pure.
pub fn local_device(dev: &[u16]) -> bool {
    LOCAL_DEVICES.iter().any(|p| starts_ci(dev, p))
}

/// Whether a root name (`C:`, or `Volume{guid}` without its prefix; any other name is not) is one of this PC's own disks
/// now: its device in this logon session's table (`QueryDosDeviceW`, read on this PC: nothing is
/// opened or contacted) is one of `LOCAL_DEVICES`. A subst drive (its device is a path), a
/// mapped drive, a user-mode file system, a name no device has or a table that cannot be read:
/// not.
pub fn local_root(name: &[u16]) -> bool {
    // Only a drive letter or a volume's GUID name: any other DOS name whose device is a disk
    // (`PhysicalDrive0`, `Harddisk0Partition1`) is a whole disk or partition, never a root.
    let root_name = (name.len() == 2 && letter(name[0]) && name[1] == COLON) || volume_name_len(name) == Some(name.len());
    root_name && matches!(dos_units(name), DosName::Is(d) if d.len() <= MAX_DEVICE_NAME && local_device(&d))
}

/// Where a link points, read from its reparse data (`link_target`, `parse_reparse`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LinkTarget {
    /// A drive or share path as a final path spells it (`\\?\C:\x`, `\\?\UNC\host\share\x`).
    Path(Vec<u16>),
    /// The root of a volume by its GUID (`\\?\Volume{...}\`): a mount point.
    Volume(Vec<u16>),
}

/// Where the link held open AS ITSELF (`item`: opened with FILE_OPEN_REPARSE_POINT and read
/// access to its attributes) points, read from its reparse data on that handle
/// (FSCTL_GET_REPARSE_POINT: nothing is followed, nothing contacted); `here` is the folder the
/// link is in (for a relative symbolic link). None for a link of another kind, a file system
/// that keeps none (FAT and exFAT answer error 1) or a target that cannot be read (`parse_reparse`).
/// Saying where a link points is all it does: whether the app may go there is the app's to judge.
pub fn link_target(item: &impl std::os::windows::io::AsRawHandle, here: &[u16]) -> Option<LinkTarget> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
    let mut buf = vec![0u8; 16 * 1024];
    let mut got = 0u32;
    // SAFETY: the caller's open handle, no input, an output buffer of the length given.
    let ok = unsafe { DeviceIoControl(item.as_raw_handle() as _, FSCTL_GET_REPARSE_POINT, std::ptr::null(), 0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut got, std::ptr::null_mut()) } != 0;
    if !ok {
        return None;
    }
    buf.truncate((got as usize).min(buf.len()));
    parse_reparse(&buf, here)
}

/// A REPARSE_DATA_BUFFER (tag, data length, reserved, the substitute name's offset and length,
/// the print name's, a symbolic link's flags, then the names) read as a target
/// (`resolve_target`): a junction or mount point, or a symbolic link (absolute, or relative to
/// `here`). None for any other tag or a buffer that does not hold what it says. Pure.
pub fn parse_reparse(buf: &[u8], here: &[u16]) -> Option<LinkTarget> {
    let u16_at = |o: usize| buf.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
    let u32_at = |o: usize| buf.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
    let (names, relative) = match u32_at(0)? {
        MOUNT_POINT => (16, false),                // a junction or mount point
        0xA000_000C => (20, u32_at(16)? & 1 != 0), // a symbolic link (SYMLINK_FLAG_RELATIVE)
        _ => return None,
    };
    let (off, len) = (usize::from(u16_at(8)?), usize::from(u16_at(10)?));
    let raw = buf.get(names..)?.get(off..off.checked_add(len)?)?;
    let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    resolve_target(&units, relative, here)
}

/// A link's substitute name as a final path spells it, its `.` and `..` steps taken out: an
/// absolute one (`\??\C:\x`, `\??\UNC\host\share\x`) with `\\?\` for `\??\`, a volume's root by
/// its GUID (`\??\Volume{...}\`, a mount point) as `LinkTarget::Volume`; a relative symbolic
/// link's joined to `here` (the folder it is in). None for anything else (a name relative to a
/// drive's root or current folder, `/` in it, an empty step, `..` past the drive or share, a
/// folder below a volume's GUID, another object namespace). Pure.
pub fn resolve_target(raw: &[u16], relative: bool, here: &[u16]) -> Option<LinkTarget> {
    // A control unit (a NUL above all: `\??\C:\a<NUL>evil` would be `\\?\C:\a` to any caller that
    // ends the text at a NUL) is no name a path step has: never a target.
    if raw.iter().any(|&c| c < 0x20) {
        return None;
    }
    let s = String::from_utf16(raw).ok()?;
    if s.contains('/') {
        return None;
    }
    let full = if relative {
        if s.is_empty() || s.starts_with('\\') || s.as_bytes().get(1) == Some(&b':') {
            return None;
        }
        format!("{}\\{s}", String::from_utf16(here).ok()?.trim_end_matches('\\'))
    } else {
        format!(r"\\?\{}", s.strip_prefix(r"\??\")?)
    };
    let rest = full.strip_prefix(r"\\?\")?.trim_end_matches('\\');
    let mut out: Vec<&str> = Vec::new();
    for (i, c) in rest.split('\\').enumerate() {
        match c {
            "" => return None,
            "." if i > 0 => {}
            ".." if i > 0 => {
                // The drive (`C:`) or the share (`UNC\host\share`) is never left.
                let keep = if out.first().is_some_and(|f| f.eq_ignore_ascii_case("UNC")) { 3 } else { 1 };
                if out.len() <= keep {
                    return None;
                }
                out.pop();
            }
            _ => out.push(c),
        }
    }
    let first = out.first()?;
    let fb = first.as_bytes();
    let lettered = fb.len() == 2 && fb[0].is_ascii_alphabetic() && fb[1] == b':';
    let unc = first.eq_ignore_ascii_case("UNC") && out.len() >= 3;
    let volume = !relative && out.len() == 1 && fb.len() == 44 && fb[..7].eq_ignore_ascii_case(b"Volume{") && fb[43] == b'}' && fb[7..43].iter().all(|&c| c == b'-' || c.is_ascii_hexdigit());
    if volume {
        return Some(LinkTarget::Volume(format!(r"\\?\{first}\").encode_utf16().collect()));
    }
    if !lettered && !unc {
        return None;
    }
    Some(LinkTarget::Path(format!(r"\\?\{}", out.join("\\")).encode_utf16().collect()))
}

/// A network redirector's device name (SMB, WebDAV, a remote desktop's drives, WSL's 9P).
fn network_device(dev: &[u16]) -> bool {
    let low = String::from_utf16_lossy(dev).to_ascii_lowercase();
    low.starts_with(r"\device\mup") || ["redirector", "rdpdr", "p9rdr", "webdav", "vmsmb"].iter().any(|w| low.contains(w))
}

/// A root's device name as units (`QueryDosDeviceW` on `X:` or `Volume{guid}`: this logon
/// session's table, read locally).
fn dos_units(name: &[u16]) -> DosName {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let z: Vec<u16> = name.iter().copied().chain([0]).collect();
    // As large as a name the object manager keeps can be: a definition longer than any device
    // name (made by any process of this user with DefineDosDevice) never reads as "no device".
    let mut buf = vec![0u16; 32_768];
    // SAFETY: a NUL-ended name and a buffer of the length given.
    let n = unsafe { QueryDosDeviceW(z.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return if last_code() == 2 { DosName::Missing } else { DosName::Unreadable };
    }
    DosName::Is(buf[..n.min(buf.len())].split(|&c| c == 0).next().unwrap_or(&[]).to_vec())
}

/// What Windows' table says a root name (`X:`, `Volume{guid}`) is: no such device (it said
/// ERROR_FILE_NOT_FOUND), its device name, or an answer that could not be read (any other
/// failure, a definition too long for the largest buffer): never taken as "missing".
#[derive(Clone, Debug, PartialEq, Eq)]
enum DosName {
    Missing,
    Is(Vec<u16>),
    Unreadable,
}

/// The longest device name taken (`\Device\HarddiskVolume12`, a subst's local target): anything
/// longer is no device a walk takes (`Device`).
const MAX_DEVICE_NAME: usize = 1024;

/// A mapped network drive, by `GetDriveTypeW` (DRIVE_REMOTE).
fn remote_drive(name: &[u16]) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    if name.len() != 2 {
        return false;
    }
    let root = [name[0], COLON, BS, 0];
    // SAFETY: a NUL-ended root path.
    unsafe { GetDriveTypeW(root.as_ptr()) == 4 }
}

/// A verbatim path's root name (`C:`, the letter in upper case; or `Volume{guid}`, a volume mounted
/// in a folder reached through a judged mount point) and its parts, each judged by its text
/// (`odd_name`); trailing separators make no part.
fn drive_parts(v: &[u16]) -> Result<(Vec<u16>, Vec<Vec<u16>>), WalkRefusal> {
    if starts_ci(v, r"\\?\UNC\") || (v.len() >= 2 && sep(v[0]) && sep(v[1]) && !namespace(v)) {
        return Err(WalkRefusal::Network);
    }
    if !verbatim_prefix(v) {
        return Err(WalkRefusal::Device);
    }
    let after = &v[4..];
    let (name, skip) = if after.len() >= 2 && letter(after[0]) && after[1] == COLON && (after.len() == 2 || after[2] == BS) {
        (vec![u16::from((after[0] as u8).to_ascii_uppercase()), COLON], 2)
    } else if let Some(n) = volume_name_len(after) {
        (after[..n].to_vec(), n)
    } else {
        return Err(WalkRefusal::Device);
    };
    let mut rest: &[u16] = if after.len() > skip + 1 { &after[skip + 1..] } else { &[] };
    while rest.last() == Some(&BS) {
        rest = &rest[..rest.len() - 1];
    }
    if rest.is_empty() {
        return Ok((name, Vec::new()));
    }
    let parts: Vec<Vec<u16>> = rest.split(|&c| c == BS).map(<[u16]>::to_vec).collect();
    if parts.iter().any(|p| odd_name(p)) {
        return Err(WalkRefusal::OddName);
    }
    Ok((name, parts))
}

/// Where a walk is: its root (`\\?\C:\`, `\\?\Volume{guid}\`), the one folder it holds (the last
/// one reached: each parent is let go as soon as its child is open), the stored names, and the
/// identity of the root and each step.
struct Trail {
    root: Vec<u16>,
    held: Held,
    names: Vec<Vec<u16>>,
    ids: Vec<Option<Id>>,
    folder: bool,
    /// Steps passed blind (`Walker::blind`): opened in one call, never looked at one by one.
    unseen: usize,
}

/// Why a walk stopped: a refusal, or nothing at part `at` (with the trail up to it when the miss
/// is among the caller's own parts, not inside a junction's or subst drive's target).
enum Stop {
    Refused(WalkRefusal),
    Missing { at: usize, trail: Option<Trail> },
    /// The caller's stop hook said stop (walk_until).
    Halted,
}

impl From<WalkRefusal> for Stop {
    fn from(r: WalkRefusal) -> Stop {
        Stop::Refused(r)
    }
}

struct Walker<'a> {
    rules: WalkRules,
    device: &'a dyn Fn(&[u16]) -> DosName,
    hops: usize,
    /// Asked between steps: true stops the walk (walk_until).
    stop: Option<&'a dyn Fn() -> bool>,
    /// A share walk (`walk_share`): where its root proved to be. Then every step is opened with
    /// OBJ_DONT_REPARSE, every step's handle must be on that same place (a DFS link below the
    /// root is followed by the SMB client itself, to another server: `Network`), and a step that
    /// cannot be looked at is refused, never passed blind.
    share: Option<Root>,
}

/// FILE_READ_ATTRIBUTES alone: a step's look. Never SYNCHRONIZE: a listable parent grants
/// read-attributes on its children by itself, SYNCHRONIZE only the child's own entries do (Store
/// app folders, other users' Temp folders deny it). So a look's handle is not synchronous; it is
/// only asked about itself (attributes, stored name, identity) and used as the root of relative
/// opens, which needs no access on it.
const LOOK: u32 = 0x80;

/// FILE_OPEN_NO_RECALL: an open that never asks a cloud provider to bring the data back.
const NO_RECALL: u32 = 0x0040_0000;

/// A folder already looked at and judged through `look` (attributes only), opened again by name
/// relative to the same `parent` with listing access (`share`), and proved the same folder: a
/// plain folder by its new handle, and the same identity where both are known (`Changed`
/// otherwise). Without listing rights (or held by another), the attribute handle is kept, unless
/// the folder must be held as an own folder (`pinned`): then that is a refusal. `extra`:
/// object-attribute flags (OBJ_DONT_REPARSE on a share walk's steps).
fn listing_handle(parent: windows_sys::Win32::Foundation::HANDLE, part: &[u16], look: Handle, share: u32, pinned: bool, extra: u32) -> Result<Handle, WalkRefusal> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    // No FILE_OPEN_NO_RECALL here: Windows refuses it with FILE_DIRECTORY_FILE (it is about a
    // file's data), and this folder was judged no placeholder through `look`.
    match nt_open_with(parent, part, extra, STEP_ACCESS, share, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) {
        Ok((l, _)) => {
            let plain = l.attributes().is_some_and(|(a, _)| a & DIRECTORY != 0 && a & (REPARSE | PLACEHOLDER) == 0);
            let (was, now) = (look.identity(), l.identity());
            if !plain || (was.is_some() && now.is_some() && was != now) {
                return Err(WalkRefusal::Changed);
            }
            Ok(l)
        }
        Err(s) if !pinned && matches!(dos(s), 5 | 32) => Ok(look),
        Err(s) if matches!(dos(s), 2 | 3) => Err(WalkRefusal::Changed),
        Err(s) => Err(WalkRefusal::Os(dos(s))),
    }
}

impl Walker<'_> {
    /// How far the caller's own parts may hold judged junctions: every part when the rules judge
    /// junctions, none otherwise (`own_folder` gives its own limit).
    fn judge_all(&self) -> usize {
        if self.rules.junctions { usize::MAX } else { 0 }
    }

    /// A subst drive's or junction's target walked whole, by this same rule; a miss inside it is
    /// told at `at`, the part that led there.
    fn target(&mut self, v: &[u16], at: usize) -> Result<Trail, Stop> {
        self.hops += 1;
        if self.hops > MAX_HOPS {
            return Err(WalkRefusal::TooDeep.into());
        }
        let judge = self.judge_all();
        self.path(v, false, judge).map_err(|s| match s {
            Stop::Missing { .. } => Stop::Missing { at, trail: None },
            s => s,
        })
    }

    /// `v` walked; with `pin`, its last part is held as an own folder (shared for reading and
    /// writing only: it cannot be renamed while held); junctions are judged among the parts before
    /// index `judge_until` only.
    fn path(&mut self, v: &[u16], pin: bool, judge_until: usize) -> Result<Trail, Stop> {
        let (root, parts) = drive_parts(v)?;
        let t = self.root(&root)?;
        self.parts(t, &parts, pin, judge_until)
    }

    /// The root, held: a local block device's (by the device its name names now, and again by
    /// where the opened root really is: exactly that device), or a subst drive's target walked.
    fn root(&mut self, name: &[u16]) -> Result<Trail, Stop> {
        use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT};
        let dev = match (self.device)(name) {
            DosName::Is(dev) if dev.len() <= MAX_DEVICE_NAME => dev,
            // Windows said this name names no device: the drive is not there.
            DosName::Missing => return Err(Stop::Missing { at: 0, trail: None }),
            // An answer that cannot be read, or longer than any device name: never "missing".
            _ => return Err(WalkRefusal::Device.into()),
        };
        if starts_ci(&dev, r"\??\") {
            if starts_ci(&dev, r"\??\UNC\") {
                return Err(WalkRefusal::Network.into());
            }
            let Some(v) = dos_path(&dev) else { return Err(WalkRefusal::Device.into()) };
            return self.target(&v, 0);
        }
        if !local_device(&dev) {
            return Err(if network_device(&dev) || remote_drive(name) { WalkRefusal::Network } else { WalkRefusal::Device }.into());
        }
        let text = [wide(r"\\?\"), name.to_vec(), vec![BS]].concat();
        let at = PathBuf::from(OsString::from_wide(&text));
        let h = match open_with(&at, true, STEP_ACCESS, SHARE_ALL) {
            // Without listing rights: read-attributes alone (CreateFileW would add SYNCHRONIZE).
            Err(e) if e.raw_os_error() == Some(5) => {
                let nt = [wide(r"\??\"), name.to_vec(), vec![BS]].concat();
                nt_create(std::ptr::null_mut(), &nt, 0, LOOK, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT).map(|(h, _)| h).map_err(|s| std::io::Error::from_raw_os_error(dos(s) as i32))
            }
            r => r,
        };
        let h = h.map_err(|e| if missing(&e) { Stop::Missing { at: 0, trail: None } } else { WalkRefusal::Os(e.raw_os_error().unwrap_or(0) as u32).into() })?;
        // The root opened is exactly that device's, whatever the name was pointed at since.
        let want = [dev.clone(), vec![BS]].concat();
        match h.nt_path() {
            Some(p) if p == want => {}
            Some(p) if network_device(&p) => return Err(WalkRefusal::Network.into()),
            _ => return Err(WalkRefusal::Device.into()),
        }
        // A root whose file system gives it no id (FAT and exFAT read a root's index as 0,
        // measured) is known by its volume's serial: it is still a folder that can be held and
        // compared with itself (`Walked::same_as`), and another volume under the same letter is not
        // it. A root with an id keeps it.
        let id = h.identity().or_else(|| h.volume_serial().map(|s| (s, [0; 16])));
        Ok(Trail { root: text, held: Held(h), names: Vec::new(), ids: vec![id], folder: true, unseen: 0 })
    }

    /// The parts `rest` (from the caller's part `at` on) that could not be looked at one by one (a
    /// look refused: a folder that denies even read-attributes under a parent this account may not
    /// list), opened in ONE call relative to the last folder held, with OBJ_DONT_REPARSE: any
    /// reparse point on the way stops the open before its target is parsed (`Link`; a junction
    /// cannot be judged here, `WalkRules::junctions` or not), nothing is followed. Then the object
    /// reached is judged as a step is (link, placeholder, folder or file), its STORED path asked
    /// and every name of the tail judged (`OddName`), and its stored path must continue the names
    /// already walked (`Changed` otherwise). A folder at the end is held listable where its own
    /// entries allow (else with attributes only: `list_at` then answers `Io`, access denied). A
    /// file at the end, below an unseen part, has its folder opened the same way with FILE_TRAVERSE
    /// alone (else SYNCHRONIZE alone; Windows refuses desired access 0; a folder denying both stays
    /// refused, `Os(5)`) and proved by the file (the file's name opened again relative to it gives
    /// the same identity: that folder holds that entry; a file with more names, a hard link, is
    /// proved the same way): that folder is held to open from only (`list_at` and `Held::stat` answer `NotAFolder`). A Windows without
    /// the flag refuses as before (`Os(5)`); nothing there: `Missing` at `at` (which part is not
    /// told).
    fn blind(&self, mut t: Trail, rest: &[Vec<u16>], at: usize) -> Result<Trail, Stop> {
        use windows_sys::Wdk::Storage::FileSystem::{FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
        let open = |parts: &[Vec<u16>], access: u32| -> Result<Handle, Stop> {
            let name = parts.join(&BS);
            match nt_create(t.held.raw(), &name, OBJ_DONT_REPARSE, access, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | NO_RECALL) {
                Ok((h, _)) => Ok(h),
                Err(STATUS_REPARSE_POINT_ENCOUNTERED) => Err(WalkRefusal::Link.into()),
                Err(STATUS_INVALID_PARAMETER) => Err(WalkRefusal::Os(5).into()),
                Err(s) if matches!(dos(s), 2 | 3) => Err(Stop::Missing { at, trail: None }),
                Err(s) => Err(WalkRefusal::Os(dos(s)).into()),
            }
        };
        // The object's stored path must be the names walked so far, then `n` names of its own.
        let tail = |h: &Handle, n: usize| -> Result<Vec<Vec<u16>>, Stop> {
            let full = h.stored_path().ok_or(WalkRefusal::Os(last_code()))?;
            let names: Vec<Vec<u16>> = full.split(|&c| c == BS).filter(|p| !p.is_empty()).map(<[u16]>::to_vec).collect();
            if names.len() != t.names.len() + n || names[..t.names.len()] != t.names[..] {
                return Err(WalkRefusal::Changed.into());
            }
            let own = names[t.names.len()..].to_vec();
            if own.iter().any(|p| odd_name(p)) {
                return Err(WalkRefusal::OddName.into());
            }
            Ok(own)
        };
        let end = open(rest, LOOK)?;
        let (attrs, tag) = end.attributes().ok_or(WalkRefusal::Os(last_code()))?;
        if attrs & REPARSE != 0 && tag & SURROGATE != 0 {
            return Err(WalkRefusal::Link.into());
        }
        let folder = attrs & DIRECTORY != 0;
        if attrs & PLACEHOLDER != 0 && !(folder && self.rules.placeholder_folders) {
            return Err(WalkRefusal::Placeholder.into());
        }
        let names = tail(&end, rest.len())?;
        let mut ids: Vec<Option<Id>> = vec![None; rest.len()];
        ids[rest.len() - 1] = end.identity();
        let n = rest.len();
        let held = if folder {
            // A folder at the end: held listable when its own entries allow it (the same blind
            // open with listing access, proved the same folder), else with attributes only.
            let name = rest.join(&BS);
            let listable = nt_create(t.held.raw(), &name, OBJ_DONT_REPARSE, STEP_ACCESS, SHARE_ALL, FILE_OPEN, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).ok().map(|(h, _)| h);
            Some(match listable {
                Some(l) if l.identity().is_some() && l.identity() == end.identity() && l.attributes().is_some_and(|(a, _)| a & DIRECTORY != 0 && a & (REPARSE | PLACEHOLDER) == 0) => l,
                _ => end,
            })
        } else if n == 1 {
            None
        } else {
            // The file's folder: often the very folder that refused even read-attributes, so it is
            // opened with the least right (enough to open from), the same way, and proved by the
            // file: the file's NAME opened again relative to it is the file reached (same
            // identity), so this folder holds an entry of that name for that very file (a hard
            // link's other names live in other folders, under the name the walk asked for or not).
            // It can be opened from, never listed or stat'ed (`NotAFolder`).
            if end.identity().is_none() {
                return Err(WalkRefusal::Os(5).into());
            }
            // Desired access 0 is refused by Windows (access denied, measured): the least right
            // it grants instead, FILE_TRAVERSE alone, else SYNCHRONIZE alone; a folder that
            // denies both stays refused.
            let mut up = None;
            for access in [0x20, 0x0010_0000] {
                match open(&rest[..n - 1], access) {
                    Ok(h) => {
                        up = Some(h);
                        break;
                    }
                    Err(Stop::Refused(WalkRefusal::Os(5))) => {}
                    Err(e) => return Err(e),
                }
            }
            let up = up.ok_or(WalkRefusal::Os(5))?;
            let again = nt_create(up.0, &rest[n - 1], OBJ_DONT_REPARSE, LOOK, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | NO_RECALL).map_err(|_| WalkRefusal::Changed)?.0;
            if again.identity() != end.identity() {
                return Err(WalkRefusal::Changed.into());
            }
            Some(up)
        };
        t.unseen += ids.iter().filter(|i| i.is_none()).count();
        t.ids.extend(ids);
        t.names.extend(names);
        t.folder = folder;
        if let Some(h) = held {
            t.held = Held(h);
        }
        Ok(t)
    }

    /// Each part looked at relative to the handle held for the one above it, as itself, with
    /// attributes only and no recall, and judged; a folder is then opened again for listing (proved
    /// the same, `listing_handle`) and held, and its parent let go. A file at the end is judged and
    /// closed, its folder kept. Before a judged junction's target is walked, everything held is let
    /// go.
    fn parts(&mut self, mut t: Trail, parts: &[Vec<u16>], pin: bool, judge_until: usize) -> Result<Trail, Stop> {
        use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
        use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};
        for (i, part) in parts.iter().enumerate() {
            if self.stop.is_some_and(|s| s()) {
                return Err(Stop::Halted);
            }
            let last = i + 1 == parts.len();
            let parent = t.held.raw();
            let pinned = pin && last;
            // A share walk: no reparse of any kind followed while the name is parsed.
            let extra = if self.share.is_some() { OBJ_DONT_REPARSE } else { 0 };
            let h = match nt_open_with(parent, part, extra, LOOK, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | NO_RECALL) {
                Ok((h, _)) => h,
                Err(s) if matches!(dos(s), 2 | 3) => return Err(Stop::Missing { at: i, trail: Some(t) }),
                Err(STATUS_REPARSE_POINT_ENCOUNTERED) => return Err(WalkRefusal::Link.into()),
                // Not even read-attributes here: the rest in one call that follows nothing (never
                // on an own folder's own path, `pin`: there each folder is looked at and held one
                // by one; a judged junction's target above the data folder is walked without
                // `pin` and may take this route). Never on a share: refused there.
                Err(s) if dos(s) == 5 && !pin && self.share.is_none() => return self.blind(t, &parts[i..], i),
                Err(s) => return Err(WalkRefusal::Os(dos(s)).into()),
            };
            // A share walk: every step on the very place its root proved to be (a DFS link below
            // the root is resolved by the SMB client itself, to another server).
            if let Some(root) = &self.share
                && h.root().as_ref() != Some(root)
            {
                return Err(WalkRefusal::Network.into());
            }
            let Some((attrs, tag)) = h.attributes() else { return Err(WalkRefusal::Os(last_code()).into()) };
            if attrs & REPARSE != 0 && tag & SURROGATE != 0 {
                if !(i < judge_until && tag == MOUNT_POINT) {
                    return Err(WalkRefusal::Link.into());
                }
                // The reparse data is read through a synchronous handle on the same junction
                // (opened again by name, as itself, proved the same): a junction that cannot be
                // read is not judged (`Link`).
                let sync = nt_open(parent, part, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|_| WalkRefusal::Link)?.0;
                if sync.identity().is_none() || sync.identity() != h.identity() {
                    return Err(WalkRefusal::Link.into());
                }
                let Some(m) = sync.mount_target() else { return Err(WalkRefusal::Device.into()) };
                if starts_ci(&m, r"\??\UNC\") {
                    return Err(WalkRefusal::Network.into());
                }
                let Some(v) = dos_path(&m) else { return Err(WalkRefusal::Device.into()) };
                // Nothing stays held while the target is walked (up to 8 deep).
                drop(sync);
                drop(h);
                drop(t);
                let inner = self.target(&v, i)?;
                if !last && !inner.folder {
                    return Err(WalkRefusal::NotAFolder.into());
                }
                t = inner;
                continue;
            }
            let folder = attrs & DIRECTORY != 0;
            if attrs & PLACEHOLDER != 0 && !(folder && self.rules.placeholder_folders && !pinned) {
                return Err(WalkRefusal::Placeholder.into());
            }
            if !last && !folder {
                return Err(WalkRefusal::NotAFolder.into());
            }
            let Some(name) = h.stored_name() else { return Err(WalkRefusal::Os(last_code()).into()) };
            if odd_name(&name) {
                return Err(WalkRefusal::OddName.into());
            }
            t.ids.push(h.identity());
            t.names.push(name);
            t.folder = folder;
            if folder {
                // A placeholder folder passed through is held with attributes only (never listed
                // by this handle: listing it would make the sync client fetch it).
                let keep = if attrs & PLACEHOLDER != 0 { h } else { listing_handle(parent, part, h, if pinned { PIN_SHARE } else { SHARE_ALL }, pinned, extra)? };
                if let Some(root) = &self.share
                    && keep.root().as_ref() != Some(root)
                {
                    return Err(WalkRefusal::Network.into());
                }
                // The parent is let go here: from now on only this folder is held.
                t.held = Held(keep);
            }
        }
        Ok(t)
    }
}

fn walked(t: Trail, rules: WalkRules) -> Walked {
    let mut v = t.root.clone();
    for (k, n) in t.names.iter().enumerate() {
        if k > 0 {
            v.push(BS);
        }
        v.extend_from_slice(n);
    }
    Walked { folder: Some(t.held), names: t.names.iter().map(|n| OsString::from_wide(n)).collect(), ids: t.ids, path: PathBuf::from(OsString::from_wide(&v)), is_folder: t.folder, rules, unseen: t.unseen, share: None }
}

/// The one walk: a checked path from its drive down, on this PC's own disks only, each part looked
/// at relative to the handle held for the part above it (`NtCreateFile` with `RootDirectory`,
/// FILE_OPEN_REPARSE_POINT and FILE_OPEN_NO_RECALL, FILE_READ_ATTRIBUTES ALONE (no SYNCHRONIZE,
/// which a folder's own entries may deny where read-attributes come from a listable parent),
/// shared every way) and judged before anything more is asked of it, so no step can be swapped
/// between its look and its
/// use, no Win32 renaming happens (`x.` stays `x.`, and is refused) and the file system picks the
/// one entry a name means (case-blind as every Win32 open; NTFS keeps `µ` and `Μ` apart and so
/// does this). A folder that passed is then opened again relative to the same parent with listing
/// access and proved the same folder (identity), and held. The drive is resolved through Windows'
/// own table (`QueryDosDeviceW`): a local block device (`LOCAL_DEVICES`) is walked, a subst drive
/// is walked as its target (`Walked::as_path` is then the target's path), anything else (a network
/// drive, WebDAV, a user-mode file system, an unknown device) is refused; the root opened must be
/// exactly that device's. Every refusal is in `WalkRefusal`: a link at any step (unless
/// `rules.junctions`, which judges a junction onto a local drive letter, or onto a volume by its
/// GUID resolved to its device by the same list, by its target: a junction onto a share is
/// `network`), a cloud placeholder (`rules.placeholder_folders` passes folders), a file where a
/// folder is needed, an odd name as given or as stored, and any error but "not found" with its
/// code; "not found" is `Missing` with the part's index. A short (8.3) name or a name in another
/// case is taken: the walk asks each step for its STORED name and builds `as_path` from those, so
/// the engine is handed the long names (through a volume mounted in a folder: `\\?\Volume{..}\`).
///
/// Where a look is refused even read-attributes (a folder that denies them under a parent this
/// account may not list: a vendor folder under `System32\Tasks`), the REST of the path is opened in
/// one call relative to the last folder held, with OBJ_DONT_REPARSE, so any reparse point on the
/// way stops the open before its target is parsed (`link`; on this route a junction is never
/// judged): nothing is followed, no other machine contacted. The object reached is judged as a
/// step is, every name of the tail as the volume stores it (`odd_name`), and the stored path must
/// continue the names walked (`changed`). Those steps are passed blind (`Walked::steps_unseen`):
/// their identities are not known and their folders are never held. A folder at the end is held
/// listable where its own entries allow (else `list_at` answers `Io`, access denied); a file at
/// the end has its folder (often the very one that refused) opened the same way with FILE_TRAVERSE
/// alone (else SYNCHRONIZE alone: Windows refuses desired access 0; a folder that denies both
/// stays refused, `Os(5)`),
/// proved by opening the file's name again from it (same identity), and
/// held to open from only (`open_at` works; `list_at` and `Held::stat` answer `NotAFolder`).
/// A Windows without that flag refuses such a step as before (`Os(5)`). `own_folder`: the data
/// folder and every part below it are always looked at and held step by step (never blind);
/// above it, a judged junction's target is walked as `walk` walks and may be passed blind there.
///
/// What it holds: while walking, one handle at a time (each parent is closed as soon as its child
/// is open, and nothing is held while a junction's target is walked); once done, only the last
/// folder's (`Walked::folder`), until the `Walked` drops or is `release`d. A caller on the
/// PERSON'S folders lists one folder at a time (walk, `list_at`, release) and walks again from the
/// root for the next, rather than keeping handles open: a held folder keeps every folder above it
/// from being renamed or moved.
pub fn walk(path: &Checked, rules: WalkRules) -> Result<Walked, WalkRefusal> {
    walk_with(path, rules, &dos_units)
}

/// Why `walk_until` or `list_at_until` gave no answer: the operation's own refusal, or the caller's
/// stop hook said stop (word `stopped`, which an app declares in its `App.states` if it shows it).
/// A type of its own so that `WalkRefusal` and `AtError` keep exactly their variants.
#[derive(Debug)]
pub enum Halt<E> {
    Refused(E),
    Stopped,
}

impl<E> Halt<E> {
    /// Whether the stop hook ended it.
    pub fn stopped(&self) -> bool {
        matches!(self, Halt::Stopped)
    }
}

impl Halt<WalkRefusal> {
    /// The refusal's word, or `stopped`.
    pub fn word(&self) -> &'static str {
        match self {
            Halt::Refused(r) => r.word(),
            Halt::Stopped => "stopped",
        }
    }
}

impl Halt<AtError> {
    /// The refusal's word, or `stopped`.
    pub fn word(&self) -> &'static str {
        match self {
            Halt::Refused(r) => r.word(),
            Halt::Stopped => "stopped",
        }
    }
}

/// `walk` with a stop hook (a deadline, a cancel flag: `&|| Instant::now() > deadline`), asked
/// before every step (and every step of a junction's or subst drive's target): true ends the walk
/// at once with `Halt::Stopped`, holding nothing. A single step that hangs inside Windows (a
/// failing disk) cannot be interrupted here: the hook is asked again only once that call returns.
pub fn walk_until(path: &Checked, rules: WalkRules, stop: &dyn Fn() -> bool) -> Result<Walked, Halt<WalkRefusal>> {
    let mut w = Walker { rules, device: &dos_units, hops: 0, stop: Some(stop), share: None };
    let judge = w.judge_all();
    match w.path(&raw(path.as_path()), false, judge) {
        Ok(t) => Ok(walked(t, rules)),
        Err(Stop::Refused(r)) => Err(Halt::Refused(r)),
        Err(Stop::Halted) => Err(Halt::Stopped),
        Err(Stop::Missing { at, .. }) => Err(Halt::Refused(WalkRefusal::Missing { at })),
    }
}

/// `list_at` with a stop hook, asked before each page of entries Windows hands back (some 64 KiB):
/// true ends the listing with `Halt::Stopped`. A single page call that hangs inside Windows cannot
/// be interrupted here.
pub fn list_at_until(folder: &Held, cap: usize, stop: &dyn Fn() -> bool) -> Result<Listing, Halt<AtError>> {
    list_with(folder, cap, Some(stop))
}

/// `walk` with the device table given (tests: a fake table of subst and network drives).
fn walk_with(path: &Checked, rules: WalkRules, device: &dyn Fn(&[u16]) -> DosName) -> Result<Walked, WalkRefusal> {
    let mut w = Walker { rules, device, hops: 0, stop: None, share: None };
    let judge = w.judge_all();
    match w.path(&raw(path.as_path()), false, judge) {
        Ok(t) => Ok(walked(t, rules)),
        Err(Stop::Refused(r)) => Err(r),
        // No stop hook here: never.
        Err(Stop::Halted) => Err(WalkRefusal::Os(1223)),
        Err(Stop::Missing { at, .. }) => Err(WalkRefusal::Missing { at }),
    }
}

// ---------- the walk of a share the person uses ----------

/// A checked path on another machine, as its share's root and the names below it: a share
/// (`\\?\UNC\server\share\...`, root `\\?\UNC\server\share\`) or a drive letter that leads to one
/// (`\\?\Z:\...`, root `\\?\Z:\`) ONLY when this logon session's connection table lists that
/// letter (a drive mapped with `net use` or Explorer, read on this PC, no packet): a letter any
/// program of this user defined onto a share by itself (`DefineDosDevice`, `subst`) is not taken,
/// so it is never opened (as `walk` refuses it before any open). None for a path on this PC's
/// own disks (`walk`'s) and for anything else. Text and this PC's own tables only: nothing is
/// opened, nothing contacted.
pub fn share_parts(path: &Checked) -> Option<(PathBuf, Vec<OsString>)> {
    // The connection table is read only for a letter whose device leads to the network.
    share_parts_with(path, &dos_units, &|n: &[u16]| session_letters().iter().any(|l| l[..] == *n))
}

/// `share_parts` with the drive table and the session's mapped letters given (tests: fakes).
fn share_parts_with(path: &Checked, device: &dyn Fn(&[u16]) -> DosName, listed: &dyn Fn(&[u16]) -> bool) -> Option<(PathBuf, Vec<OsString>)> {
    let v = raw(path.as_path());
    let split = |rest: &[u16]| -> Vec<OsString> { rest.split(|&u| u == BS).filter(|p| !p.is_empty()).map(OsString::from_wide).collect() };
    if starts_ci(&v, r"\\?\UNC\") {
        let mut it = v[8..].splitn(3, |&u| u == BS);
        let (server, share) = (it.next()?, it.next()?);
        if server.is_empty() || share.is_empty() {
            return None;
        }
        let root = [wide(r"\\?\UNC\"), server.to_vec(), vec![BS], share.to_vec(), vec![BS]].concat();
        return Some((PathBuf::from(OsString::from_wide(&root)), split(it.next().unwrap_or(&[]))));
    }
    let lettered = v.len() >= 6 && verbatim_prefix(&v) && letter(v[4]) && v[5] == COLON && (v.len() == 6 || v[6] == BS);
    if !lettered {
        return None;
    }
    let name = [u16::from((v[4] as u8).to_ascii_uppercase()), COLON];
    let network = matches!(device(&name), DosName::Is(d) if starts_ci(&d, r"\??\UNC\") || network_device(&d));
    if !network || !listed(&name) {
        return None;
    }
    let root = [wide(r"\\?\"), name.to_vec(), vec![BS]].concat();
    Some((PathBuf::from(OsString::from_wide(&root)), split(v.get(7..).unwrap_or(&[]))))
}

/// Why a share's root, opened, is not taken: its text names no drive or server (`Device`); Windows
/// says the handle is not on a server at all (`Device`: a drive letter that turned out local is
/// `walk`'s); or it is on another server than the one its text names, or than the one its drive
/// letter is mapped to (`Network`: a DFS link or an alias handed the open on). None: taken.
fn share_root_refused(text: Option<&Root>, now: Option<&Root>, mapped: &dyn Fn(u8) -> Option<Root>) -> Option<WalkRefusal> {
    let (Some(text), Some(now @ Root::Server(_))) = (text, now) else { return Some(WalkRefusal::Device) };
    left_root(text, Some(now), mapped, &|_| false).then_some(WalkRefusal::Network)
}

/// The walk of a share the person uses, or of a drive letter that leads to one (`share_parts`):
/// the family's one route there, for the apps that work on a share or mapped drive the person
/// saved or typed (what VibeSync, VibeBackup and VibeCopy each carried as their own). `path` is a
/// `Checked`, so the path rule's text test (the server one the person uses, no device or verbatim
/// share spelling) ran before anything here opens it; every name below the root is judged by its
/// text too (`odd_name`) before the root is opened. Then:
/// - the share's root is the ONE open by name (`\\?\UNC\server\share\`, `\\?\Z:\`; a root is no
///   link), as itself, with listing access, shared every way; it must be a folder and no link.
///   That open IS the contact with the server (with the person's sign-in), so the path rule's
///   test of the server name is what keeps an unknown server out, not what follows. Then Windows
///   is asked where the handle is (its final path): the name must be that very server (for a drive
///   letter: the server it is mapped to, by this session's own table), else `Network`, or `Device`
///   when it is on no server at all. What this proves: the client did not hand the open on under
///   another server's name (a DFS referral or an alias that shows its target). What it does NOT
///   prove: which machine answers under that name (name resolution is the network's), nor that a
///   server reached under another name (its address, say) is a different machine;
/// - every name below it is looked at relative to the handle held for the one above it, as itself
///   (FILE_OPEN_REPARSE_POINT and OBJ_DONT_REPARSE, attributes only, no recall), as `walk` looks
///   at a step: a link of ANY kind is `Link` (a junction or symbolic link on a server is the
///   server's to resolve: none is ever judged or passed here, `rules.junctions` or not), a step
///   whose handle is not on the root's very server is `Network` (a DFS link below the root, which
///   the SMB client follows by itself), a placeholder is `Placeholder` unless
///   `rules.placeholder_folders` passes a folder, a file where a folder is needed `NotAFolder`, an
///   odd stored name `OddName`, nothing there `Missing` with the name's index (0: the share or the
///   first name below it), a step this account may not even look at `Os(5)` (never passed blind,
///   as `walk` passes one), any other error `Os` with Windows' code (an app answers its own
///   `not_connected` for 53, 64, 67 and the like);
/// - a folder reached is opened again with listing access and proved the same (identity, where
///   the server gives one), and held; each parent is let go as soon as its child is open, so at
///   most the last folder is held (`Walked::folder`), shared every way, as `walk` holds it.
///
/// The `Walked` it gives works with every `*_at` operation (they are relative opens by handle,
/// which the SMB client carries to the server) and `release`; `rewalk` walks the share again and
/// `same_as` asks for the same server and compares by identity, or, where the server gives no file
/// ids at either time, by the stored names step by step. Not measured on a real share in its home
/// repo (no network there): what a NAS answers for file ids, stored names, final paths below a
/// DFS link and OBJ_DONT_REPARSE is the owner's checklist.
pub fn walk_share(path: &Checked, rules: WalkRules) -> Result<Walked, WalkRefusal> {
    let Some((root, names)) = share_parts(path) else { return Err(WalkRefusal::Device) };
    let parts: Vec<Vec<u16>> = names.iter().map(|n| n.encode_wide().collect()).collect();
    if parts.iter().any(|p| odd_name(p)) {
        return Err(WalkRefusal::OddName);
    }
    let h = match open_with(&root, true, STEP_ACCESS, SHARE_ALL) {
        Ok(h) => h,
        Err(e) if missing(&e) => return Err(WalkRefusal::Missing { at: 0 }),
        Err(e) if e.raw_os_error() == Some(267) => return Err(WalkRefusal::NotAFolder),
        Err(e) => return Err(WalkRefusal::Os(e.raw_os_error().unwrap_or(0) as u32)),
    };
    match h.attributes() {
        None => return Err(WalkRefusal::Os(last_code())),
        Some((a, tag)) if a & REPARSE != 0 && tag & SURROGATE != 0 => return Err(WalkRefusal::Link),
        Some((a, _)) if a & DIRECTORY == 0 => return Err(WalkRefusal::NotAFolder),
        Some(_) => {}
    }
    if let Some(r) = share_root_refused(root_of(&raw(&root)).as_ref(), h.root().as_ref(), &drive_server) {
        return Err(r);
    }
    share_below(h, raw(&root), &parts, rules)
}

/// The names below a share's root (held by `root`, its text `root_text` ending in `\`), walked as
/// `walk` walks a drive's parts with no junction judged, every step on the root's own place and
/// none passed blind (`walk_share`).
fn share_below(root: Handle, root_text: Vec<u16>, parts: &[Vec<u16>], rules: WalkRules) -> Result<Walked, WalkRefusal> {
    let id = root.identity();
    let Some(place) = root.root() else { return Err(WalkRefusal::Device) };
    let t = Trail { root: root_text, held: Held(root), names: Vec::new(), ids: vec![id], folder: true, unseen: 0 };
    let mut w = Walker { rules, device: &dos_units, hops: 0, stop: None, share: Some(place.clone()) };
    // `judge_until` 0: no junction is judged on a share; every link is `Link`.
    let t = match w.parts(t, parts, false, 0) {
        Ok(t) => t,
        Err(Stop::Refused(r)) => return Err(r),
        Err(Stop::Missing { at, .. }) => return Err(WalkRefusal::Missing { at }),
        // No stop hook here: never.
        Err(Stop::Halted) => return Err(WalkRefusal::Os(1223)),
    };
    let mut out = walked(t, rules);
    out.share = Some(place);
    Ok(out)
}

// ---------- operations on a held folder ----------

/// Why an operation on a held folder was refused: a code word (`word`), never a sentence.
#[derive(Debug)]
pub enum AtError {
    /// Not one plain name: empty, `.` or `..`, a separator, a colon (a stream), a character no
    /// name has, a trailing dot or space, over 255 characters.
    Name,
    /// Nothing of that name.
    Missing,
    /// Something of that name is there (nothing is ever replaced by accident).
    Exists,
    /// A link (any name surrogate); for a lock, and for a read-only file the operation would make
    /// writable (delete, replace), also a hard link (another name of a file that may be anywhere
    /// on the volume: its flag is never touched).
    Link,
    /// A folder, a cloud placeholder or something not on a disk where a regular file is needed.
    NotAFile,
    /// A file where a folder is needed.
    NotAFolder,
    /// Someone else holds it (a lock taken, a file open without sharing).
    Busy,
    Io(std::io::Error),
}

impl AtError {
    /// The word for `error.state` (`not_found`, `busy` and `io` are the error codes themselves).
    pub fn word(&self) -> &'static str {
        match self {
            AtError::Name => "odd_name",
            AtError::Missing => "not_found",
            AtError::Exists => "exists",
            AtError::Link => "link",
            AtError::NotAFile => "not_a_file",
            AtError::NotAFolder => "not_a_folder",
            AtError::Busy => "busy",
            AtError::Io(_) => "io",
        }
    }

    /// Windows refused this account (access denied): a folder the walk could pass but this
    /// account may not list (`list_at`), a file it may not open. An app that answers `needs_admin`
    /// tells it apart here from every other `io`; a folder held only to open from (reached blind:
    /// `Walked::steps_unseen`) answers `NotAFolder` to `list_at` instead, never this. Refusals that
    /// are not about the account are never this: the person's-folder writers answer a read-only
    /// file in the way as `Io` with ERROR_FILE_READ_ONLY (6009) and a folder where a replace needs
    /// a file as `NotAFile` (`rename_into`, `delete_by_handle`).
    pub fn denied(&self) -> bool {
        matches!(self, AtError::Io(e) if e.raw_os_error() == Some(5))
    }
}

/// An NTSTATUS of an operation as its `AtError`.
fn at_status(s: i32) -> AtError {
    match s {
        STATUS_OBJECT_NAME_COLLISION => AtError::Exists,
        STATUS_SHARING_VIOLATION => AtError::Busy,
        STATUS_FILE_IS_A_DIRECTORY => AtError::NotAFile,
        STATUS_NOT_A_DIRECTORY => AtError::NotAFolder,
        STATUS_OBJECT_NAME_INVALID => AtError::Name,
        _ => match dos(s) {
            2 | 3 => AtError::Missing,
            c => AtError::Io(std::io::Error::from_raw_os_error(c as i32)),
        },
    }
}

/// `at_status` for the person's-folder operations (`look_name`, `open_in`, so `rename_into`'s
/// replace too): a name deleted by another process whose handle is still open is `Busy` (someone
/// else's moment, never this account's rights; Win32 would say access denied). The operations
/// that were there before keep `at_status`'s answer (`Io`, access denied: the family's store lock
/// reads a lock file still being deleted as stuck).
fn at_status_new(s: i32) -> AtError {
    if s == STATUS_DELETE_PENDING { AtError::Busy } else { at_status(s) }
}

fn last_at() -> AtError {
    AtError::Io(std::io::Error::last_os_error())
}

/// A folder's entry, or what a handle says of itself (`stat_at`, `Held::stat`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// As the volume stores it.
    pub name: OsString,
    pub attributes: u32,
    /// The reparse tag when `attributes` has FILE_ATTRIBUTE_REPARSE_POINT, else 0.
    pub tag: u32,
    /// The file id on its volume (FILE_ID_128; a file system with only 64-bit ids fills the first
    /// eight bytes); all zero when not known.
    pub id: [u8; 16],
    pub size: u64,
    pub modified: Option<std::time::SystemTime>,
}

impl Entry {
    /// A name surrogate: a symbolic link, a junction, a mount point.
    pub fn is_link(&self) -> bool {
        self.attributes & REPARSE != 0 && self.tag & SURROGATE != 0
    }

    /// A folder that is no link.
    pub fn is_folder(&self) -> bool {
        self.attributes & DIRECTORY != 0 && !self.is_link()
    }

    /// A cloud placeholder (offline, recall on open, recall on data access).
    pub fn is_placeholder(&self) -> bool {
        self.attributes & PLACEHOLDER != 0
    }

    /// A plain file: no folder, no reparse point of any kind, no placeholder.
    pub fn is_plain_file(&self) -> bool {
        self.attributes & (DIRECTORY | REPARSE) == 0 && !self.is_placeholder()
    }
}

/// A FILETIME (100 ns since 1601) as a time; None for 0 (unknown).
fn filetime(t: i64) -> Option<std::time::SystemTime> {
    use std::time::{Duration, UNIX_EPOCH};
    if t <= 0 {
        return None;
    }
    let since = t - 116_444_736_000_000_000;
    let d = |x: i64| Duration::new((x / 10_000_000) as u64, ((x % 10_000_000) * 100) as u32);
    if since >= 0 { UNIX_EPOCH.checked_add(d(since)) } else { UNIX_EPOCH.checked_sub(d(-since)) }
}

fn entry_of(h: &Handle) -> Result<Entry, AtError> {
    let (attributes, tag) = h.attributes().ok_or_else(last_at)?;
    let name = h.stored_name().ok_or_else(last_at)?;
    Ok(Entry {
        name: OsString::from_wide(&name),
        attributes,
        tag: if attributes & REPARSE != 0 { tag } else { 0 },
        id: h.identity().map_or([0; 16], |i| i.1),
        size: h.standard().map_or(0, |s| s.EndOfFile.max(0) as u64),
        modified: h.basic().and_then(|b| filetime(b.LastWriteTime)),
    })
}

/// A folder's entries (`list_at`): at most `cap`, and whether there were more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub entries: Vec<Entry>,
    pub cut: bool,
}

/// The held folder's entries (names as stored, attributes, reparse tags, ids, sizes, times), read
/// through the held handle itself (never by name), from the top each time; `.` and `..` left out;
/// nothing is opened or followed. At most `cap` (`cut` when there were more). A window's lock file
/// is looked at this way, never opened. A folder the walk could pass but not list (no listing
/// right) is `Io` (access denied); a cloud placeholder folder is `NotAFolder` (never listed: its
/// listing could be fetched from the cloud). One listing at a time per held folder (the listing's place is
/// the handle's). Holds nothing of its own (the held folder stays the caller's).
pub fn list_at(folder: &Held, cap: usize) -> Result<Listing, AtError> {
    list_with(folder, cap, None).map_err(|h| match h {
        Halt::Refused(e) => e,
        // No stop hook here: never.
        Halt::Stopped => AtError::Io(std::io::Error::from_raw_os_error(1223)),
    })
}

/// list_at, asking stop between the pages Windows hands back (list_at_until).
fn list_with(folder: &Held, cap: usize, stop: Option<&dyn Fn() -> bool>) -> Result<Listing, Halt<AtError>> {
    use windows_sys::Win32::Storage::FileSystem::{FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, GetFileInformationByHandleEx};
    let h = &folder.0;
    // A cloud placeholder folder (passed through by `WalkRules::placeholder_folders`) is never
    // listed: its listing may not be on this disk.
    // Nor is a folder held only to open from (the folder of a file reached blind): it is opened from
    // only.
    if h.attributes().is_none_or(|(a, _)| a & PLACEHOLDER != 0) {
        return Err(Halt::Refused(AtError::NotAFolder));
    }
    let mut out: Vec<Entry> = Vec::new();
    let mut buf = vec![0u64; 8 * 1024];
    // FileIdExtdDirectoryInfo (128-bit ids, the tag in its own field) where the file system has
    // it, else FileIdBothDirectoryInfo (the tag in EaSize for a reparse point); the first call
    // restarts the listing from the top.
    let (mut extd, mut first) = (true, true);
    loop {
        if stop.is_some_and(|s| s()) {
            return Err(Halt::Stopped);
        }
        let class = match (extd, first) {
            (true, true) => FileIdExtdDirectoryRestartInfo,
            (true, false) => FileIdExtdDirectoryInfo,
            (false, true) => FileIdBothDirectoryRestartInfo,
            (false, false) => FileIdBothDirectoryInfo,
        };
        // SAFETY: the held folder's handle and an 8-byte aligned buffer of the size given.
        if unsafe { GetFileInformationByHandleEx(h.0, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } == 0 {
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                Some(18) => break, // ERROR_NO_MORE_FILES
                Some(87 | 50 | 124) if extd && first => {
                    extd = false;
                    continue;
                }
                _ => return Err(Halt::Refused(AtError::Io(e))),
            }
        }
        first = false;
        if read_page(&buf, extd, cap, &mut out).map_err(Halt::Refused)? {
            return Ok(Listing { entries: out, cut: true });
        }
    }
    Ok(Listing { entries: out, cut: false })
}

/// One page of a listing (what one `GetFileInformationByHandleEx` call filled: FILE_ID_EXTD_DIR_INFO
/// entries when `extd`, else FILE_ID_BOTH_DIR_INFO) added to `out`, `.` and `..` left out; true
/// when `cap` entries were there before another (the listing is cut). Every entry is checked
/// against the page before any of it is read, so a file system driver that writes a bad page
/// never makes this read past it: the entry 8-byte aligned, its whole struct inside the page, its
/// name inside the page, the next entry's offset 0 or at least a header further, and a name that
/// is not empty. A breach is `Io` with ERROR_INVALID_DATA (13), never an empty or finished
/// listing. Windows does not say how much of the page it filled, so the page's size is the bound.
fn read_page(page: &[u64], extd: bool, cap: usize, out: &mut Vec<Entry>) -> Result<bool, AtError> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_BOTH_DIR_INFO, FILE_ID_EXTD_DIR_INFO};
    let bad = || AtError::Io(std::io::Error::from_raw_os_error(13));
    let size = page.len() * 8;
    let (whole, header) = if extd {
        (size_of::<FILE_ID_EXTD_DIR_INFO>(), std::mem::offset_of!(FILE_ID_EXTD_DIR_INFO, FileName))
    } else {
        (size_of::<FILE_ID_BOTH_DIR_INFO>(), std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName))
    };
    let base = page.as_ptr() as *const u8;
    let mut at = 0usize;
    loop {
        if !at.is_multiple_of(8) || at + whole > size {
            return Err(bad());
        }
        let (next, attributes, bytes, written, name_bytes, tag, id) = if extd {
            // SAFETY: `at..at + whole` lies inside the page (checked above); read_unaligned copies
            // the plain struct out whatever its alignment.
            let e = unsafe { std::ptr::read_unaligned(base.add(at) as *const FILE_ID_EXTD_DIR_INFO) };
            (e.NextEntryOffset as usize, e.FileAttributes, e.EndOfFile, e.LastWriteTime, e.FileNameLength as usize, e.ReparsePointTag, e.FileId.Identifier)
        } else {
            // SAFETY: as above.
            let e = unsafe { std::ptr::read_unaligned(base.add(at) as *const FILE_ID_BOTH_DIR_INFO) };
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&e.FileId.to_le_bytes());
            (e.NextEntryOffset as usize, e.FileAttributes, e.EndOfFile, e.LastWriteTime, e.FileNameLength as usize, e.EaSize, id)
        };
        if at + header + name_bytes > size || name_bytes < 2 || (next != 0 && next < header) {
            return Err(bad());
        }
        // SAFETY: the name's bytes lie inside the page (checked above) and start 2-byte aligned
        // (`at` is a multiple of 8 in an 8-byte aligned page, the header's size is even).
        let name = unsafe { std::slice::from_raw_parts(base.add(at + header) as *const u16, name_bytes / 2) };
        if name != [DOT] && name != [DOT, DOT] {
            if out.len() == cap {
                return Ok(true);
            }
            out.push(Entry {
                name: OsString::from_wide(name),
                attributes,
                tag: if attributes & REPARSE != 0 { tag } else { 0 },
                id,
                size: bytes.max(0) as u64,
                modified: filetime(written),
            });
        }
        if next == 0 {
            return Ok(false);
        }
        at += next;
    }
}

/// What `name` in the held folder is, opened as itself through the folder's handle (attribute
/// access, shared every way): never followed. Holds nothing once it returns.
pub fn stat_at(folder: &Held, name: &OsStr) -> Result<Entry, AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    let n = plain_units(name).ok_or(AtError::Name)?;
    let (h, _) = nt_open(folder.raw(), &n, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(at_status)?;
    entry_of(&h)
}

/// The regular file `name` in the held folder, opened to read: looked at as itself through the
/// folder's handle first (a link of any kind is `Link`, never followed; a folder, a cloud
/// placeholder or a device is `NotAFile`), then opened to read from that same handle (never by
/// name again), shared for reading, writing and deleting, and the same file by identity. A name
/// that is not one plain name is `Io` with ERROR_INVALID_NAME. An online-only (placeholder) file
/// is `NotAFile`: it is never opened to read, so the sync client never downloads it for this.
/// Holds: the `File` it returns, for
/// as long as the caller keeps it (while open, the folders above it cannot be renamed: a file
/// read in parts is better read with `read_part_at`, closed between parts).
pub fn open_at(folder: &Held, name: &OsStr) -> Result<std::fs::File, ReadRefusal> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    let n = plain_units(name).ok_or_else(|| ReadRefusal::Io(std::io::Error::from_raw_os_error(123)))?;
    let (look, _) = nt_open(folder.raw(), &n, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|s| match dos(s) {
        2 | 3 => ReadRefusal::Missing,
        c => ReadRefusal::Io(std::io::Error::from_raw_os_error(c as i32)),
    })?;
    let Some((attrs, tag)) = look.attributes() else { return Err(ReadRefusal::Io(std::io::Error::last_os_error())) };
    if attrs & REPARSE != 0 && tag & SURROGATE != 0 {
        return Err(ReadRefusal::Link);
    }
    if attrs & (DIRECTORY | PLACEHOLDER) != 0 || !look.on_disk() {
        return Err(ReadRefusal::NotAFile);
    }
    let first = look.identity().ok_or(ReadRefusal::NotAFile)?;
    let file = into_file(reopen(&look, GENERIC_READ, SHARE_ALL, FILE_FLAG_OPEN_REPARSE_POINT).map_err(ReadRefusal::Io)?);
    if file_identity(&file) != Some(first) {
        return Err(ReadRefusal::NotAFile);
    }
    Ok(file)
}

/// The regular file `name` in the held folder read whole (`open_at`), at most `cap` bytes, as
/// `read_capped` reads. Holds nothing once it returns.
pub fn read_capped_at(folder: &Held, name: &OsStr, cap: u64) -> Result<Vec<u8>, ReadRefusal> {
    read_whole(open_at(folder, name)?, cap)
}

/// The regular file `name` in the held folder opened for its owner, permissions, attributes and
/// identity only (READ_CONTROL | FILE_READ_ATTRIBUTES: no data access, so an antivirus does not
/// scan its contents for this, as it does for `open_at`'s read access), by the folder's handle, as
/// itself (FILE_OPEN_REPARSE_POINT, OBJ_DONT_REPARSE, no recall), shared every way. Judged
/// through that handle as `open_at` judges: a link of any kind is `Link`, never followed; a
/// folder, a cloud placeholder or a device is `NotAFile`; a file without an identity `NotAFile`.
/// A name that is not one plain name is `Io` with ERROR_INVALID_NAME. The `File` it gives can be
/// asked for its security (`GetSecurityInfo`), its attributes and its identity, never read (a read
/// on it fails: no data access). Holds the `File` for as long as the caller keeps it.
pub fn open_for_security_at(folder: &Held, name: &OsStr) -> Result<std::fs::File, ReadRefusal> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE};
    let n = plain_units(name).ok_or_else(|| ReadRefusal::Io(std::io::Error::from_raw_os_error(123)))?;
    let (h, _) = nt_create(folder.raw(), &n, OBJ_DONT_REPARSE, READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | NO_RECALL).map_err(|s| match s {
        STATUS_REPARSE_POINT_ENCOUNTERED => ReadRefusal::Link,
        s => match dos(s) {
            2 | 3 => ReadRefusal::Missing,
            c => ReadRefusal::Io(std::io::Error::from_raw_os_error(c as i32)),
        },
    })?;
    let Some((attrs, tag)) = h.attributes() else { return Err(ReadRefusal::Io(std::io::Error::last_os_error())) };
    if attrs & REPARSE != 0 && tag & SURROGATE != 0 {
        return Err(ReadRefusal::Link);
    }
    if attrs & (DIRECTORY | PLACEHOLDER) != 0 || !h.on_disk() || h.identity().is_none() {
        return Err(ReadRefusal::NotAFile);
    }
    Ok(into_file(h))
}

/// What a file was when a part of it was read (`read_part_at`): identity, size, last write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub id: [u8; 16],
    pub size: u64,
    pub modified: Option<std::time::SystemTime>,
}

/// One part of a file read in parts (`read_part_at`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    /// The bytes read (fewer than asked at the end of the file, none past it), and the file's
    /// stamp, to hand to the next part.
    Read(Vec<u8>, Stamp),
    /// The file is no longer the one the earlier part saw (another identity, size or last write):
    /// nothing was read. Its stamp now.
    Changed(Stamp),
}

/// Up to `max` bytes of the regular file `name` from `offset`, for a file read in parts that must
/// not be held open between them (a content compare of the person's files): opened as `open_at`
/// opens (as itself, never followed, shared every way), its stamp compared with `seen` (the
/// earlier part's; None for the first part), read, and closed again before it returns. An
/// online-only (placeholder) file is `NotAFile`, as for `open_at`. Holds
/// nothing between parts; for the person's folders the caller also lets go of the folder between
/// parts (walk again, `Walked::rewalk`, for the next one).
pub fn read_part_at(folder: &Held, name: &OsStr, offset: u64, max: usize, seen: Option<&Stamp>) -> Result<Part, ReadRefusal> {
    use std::io::{Read, Seek, SeekFrom};
    let file = open_at(folder, name)?;
    let meta = file.metadata().map_err(ReadRefusal::Io)?;
    let stamp = Stamp { id: file_identity(&file).map_or([0; 16], |i| i.1), size: meta.len(), modified: meta.modified().ok() };
    if seen.is_some_and(|s| *s != stamp) {
        return Ok(Part::Changed(stamp));
    }
    let mut f = file;
    f.seek(SeekFrom::Start(offset)).map_err(ReadRefusal::Io)?;
    let mut buf = Vec::with_capacity(max.min(1 << 20));
    f.take(max as u64).read_to_end(&mut buf).map_err(ReadRefusal::Io)?;
    Ok(Part::Read(buf, stamp))
}

/// For the app's OWN folders only: the folder `name` made new inside the held folder, by its
/// handle (never replacing: `Exists`), then looked at again through its new handle (a plain
/// folder, no reparse point), and held.
pub fn create_dir_at(folder: &Held, name: &OsStr) -> Result<Held, AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    let n = plain_units(name).ok_or(AtError::Name)?;
    let (h, _) = nt_open(folder.raw(), &n, STEP_ACCESS, SHARE_ALL, FILE_CREATE, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(at_status)?;
    match h.attributes() {
        None => Err(last_at()),
        Some((a, _)) if a & DIRECTORY != 0 && a & (REPARSE | PLACEHOLDER) == 0 => Ok(Held(h)),
        Some((a, _)) if a & DIRECTORY == 0 => Err(AtError::NotAFolder),
        Some(_) => Err(AtError::Link),
    }
}

/// For the app's OWN folders only: the file `name` made new inside the held folder, by its handle,
/// never replacing anything (`Exists`), opened for writing (and for its own deletion or renaming,
/// `rename_at` style) with no sharing.
pub fn create_new_at(folder: &Held, name: &OsStr) -> Result<std::fs::File, AtError> {
    let n = plain_units(name).ok_or(AtError::Name)?;
    create_in(&folder.0, &n, true).map_err(|e| match e.raw_os_error() {
        Some(183 | 80) => AtError::Exists,
        Some(2 | 3) => AtError::Missing,
        _ => AtError::Io(e),
    })
}

/// Who may open a file made by `create_shared_at` while its handle is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Share {
    pub read: bool,
    pub write: bool,
    pub delete: bool,
}

/// For the app's OWN folders only: `create_new_at` with the sharing given (a run log others may
/// read while it is written: `Share { read: true, ..Share::default() }`): the same name rule, made
/// new by the folder's handle (FILE_CREATE: nothing is ever replaced, `Exists`; a link of that
/// name is a name taken), FILE_OPEN_REPARSE_POINT and FILE_NON_DIRECTORY_FILE, opened for writing
/// and for its own deletion or renaming. Held by another under that name: `Busy`.
pub fn create_shared_at(folder: &Held, name: &OsStr, share: Share) -> Result<std::fs::File, AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    let n = plain_units(name).ok_or(AtError::Name)?;
    let bits = u32::from(share.read) | u32::from(share.write) << 1 | u32::from(share.delete) << 2;
    let (h, _) = nt_open(folder.raw(), &n, GENERIC_WRITE | DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, bits, FILE_CREATE, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(at_status)?;
    Ok(into_file(h))
}

/// Whether `name` in the held folder is a plain file, looked at as itself (attributes only, no
/// link followed, no recall): the one kind of thing a moment's busy answer is retried for.
fn plain_file_named(folder: &Held, name: &[u16]) -> bool {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT};
    nt_open(folder.raw(), name, LOOK, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | NO_RECALL).is_ok_and(|(h, _)| h.attributes().is_some_and(|(a, _)| a & (DIRECTORY | REPARSE | PLACEHOLDER) == 0))
}

/// For the app's OWN folders only: `from` renamed to `to` inside the held folder, both by the
/// folder's handle; `from` opened as itself (a link is `Link`, never renamed), and nothing at `to`
/// is ever replaced (`Exists`). When `from` is a plain file held a moment by another (busy,
/// access denied), it is tried again after the growing pauses of `RETRY_PAUSES_MS` (about 400 ms
/// in all); a folder or a link is answered at once.
pub fn rename_at(folder: &Held, from: &OsStr, to: &OsStr) -> Result<(), AtError> {
    let (f, t) = (plain_units(from).ok_or(AtError::Name)?, plain_units(to).ok_or(AtError::Name)?);
    let mut pauses = RETRY_PAUSES_MS.iter();
    loop {
        let r = rename_once(folder, &f, &t);
        let transient = match &r {
            Err(AtError::Busy) => true,
            Err(AtError::Io(e)) => matches!(e.raw_os_error(), Some(5 | 32)),
            _ => false,
        };
        if transient
            && plain_file_named(folder, &f)
            && let Some(ms) = pauses.next()
        {
            std::thread::sleep(std::time::Duration::from_millis(*ms));
            continue;
        }
        return r;
    }
}

/// One try of `rename_at`.
fn rename_once(folder: &Held, f: &[u16], t: &[u16]) -> Result<(), AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    let (h, _) = nt_open(folder.raw(), f, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(at_status)?;
    match h.attributes() {
        None => return Err(last_at()),
        Some((a, tag)) if a & REPARSE != 0 && tag & SURROGATE != 0 => return Err(AtError::Link),
        Some(_) => {}
    }
    rename_handle(h.0, folder.raw(), t, false).map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { AtError::Exists } else { AtError::Io(e) })
}

/// A regular file on a disk, through its handle: a link is `Link`, a folder or placeholder
/// `NotAFile`.
fn regular(h: &Handle) -> Result<(), AtError> {
    match h.attributes() {
        None => Err(last_at()),
        Some((a, t)) if a & REPARSE != 0 && t & SURROGATE != 0 => Err(AtError::Link),
        Some((a, _)) if a & (DIRECTORY | PLACEHOLDER) != 0 => Err(AtError::NotAFile),
        Some(_) if !h.on_disk() => Err(AtError::NotAFile),
        Some(_) => Ok(()),
    }
}

/// For the app's OWN folders only: the regular file `name` deleted (`delete_judged` with no further
/// judgement). A read-only one is made writable by its handle first (it is the app's own file);
/// one held by another without delete sharing is `Busy`.
pub fn delete_at(folder: &Held, name: &OsStr) -> Result<(), AtError> {
    delete_judged(folder, name, &|_| true).map(|_| ())
}

/// The file `name` opened as itself by the folder's handle (FILE_OPEN_REPARSE_POINT, never a
/// link's target; a folder refused), judged through that handle (a regular file, then `still`),
/// and marked deleted on that same handle (FileDispositionInfo). Ok(false): `still` said no.
fn delete_judged(folder: &Held, name: &OsStr, still: &dyn Fn(&Handle) -> bool) -> Result<bool, AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_DISPOSITION_INFO, FILE_READ_ATTRIBUTES, SYNCHRONIZE, SetFileInformationByHandle};
    let n = plain_units(name).ok_or(AtError::Name)?;
    let (h, _) = nt_open(folder.raw(), &n, DELETE | FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(at_status)?;
    regular(&h)?;
    if !still(&h) {
        return Ok(false);
    }
    // The app's own file: a read-only one with one name is made writable by its handle, then
    // deleted (a read-only hard link is `Link`: the other name's flag is never touched).
    make_writable(&h)?;
    let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    // SAFETY: the open file (opened with DELETE access) and the struct of the size given (4: FileDispositionInfo).
    if unsafe { SetFileInformationByHandle(h.0, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 {
        return Err(last_at());
    }
    Ok(true)
}

/// An open file (opened as itself) made writable when it is read-only: only a regular file with
/// ONE name (a hard link's other name may be a file anywhere on the volume, anyone's: its
/// read-only flag is never touched: `Link`); a link, a folder or a placeholder is never changed
/// (`Link`, `NotAFile`). The attribute is cleared through a handle opened again from this one
/// (attribute writing only: in no one's way). Ok when it is writable now.
fn make_writable(h: &Handle) -> Result<(), AtError> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_BASIC_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_ATTRIBUTES, SetFileInformationByHandle, SYNCHRONIZE};
    let (a, _) = h.attributes().ok_or_else(last_at)?;
    if a & 1 == 0 {
        return Ok(());
    }
    regular(h)?;
    if a & REPARSE != 0 {
        return Err(AtError::NotAFile);
    }
    if h.standard().is_none_or(|s| s.NumberOfLinks != 1) {
        return Err(AtError::Link);
    }
    let w = reopen(h, FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_FLAG_OPEN_REPARSE_POINT).map_err(AtError::Io)?;
    let rest = a & !1;
    // Times 0: left as they are.
    let b = FILE_BASIC_INFO { CreationTime: 0, LastAccessTime: 0, LastWriteTime: 0, ChangeTime: 0, FileAttributes: if rest == 0 { 0x80 } else { rest } };
    // SAFETY: the open handle (attribute writing) and the struct of the size given (0: FileBasicInfo).
    if unsafe { SetFileInformationByHandle(w.0, 0, (&b as *const FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } == 0 {
        return Err(last_at());
    }
    Ok(())
}

/// Why replacing the app's own `name` in the held folder was refused, looked at as itself: a folder
/// (or a directory link) or a placeholder is `NotAFile`; a read-only file with more names than one
/// is `Link` (never changed); a read-only plain file is made writable (Ok(true): try again);
/// anything else is not told by the thing itself (Ok(false): someone holds it).
fn replace_blocked(folder: &Held, name: &[u16]) -> Result<bool, AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    let Ok((h, _)) = nt_open(folder.raw(), name, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | NO_RECALL) else { return Ok(false) };
    match h.attributes() {
        None => Ok(false),
        Some((a, _)) if a & (DIRECTORY | PLACEHOLDER) != 0 => Err(AtError::NotAFile),
        Some((a, _)) if a & 1 != 0 => make_writable(&h).map(|_| true),
        Some(_) => Ok(false),
    }
}

/// A lock file held (`lock_at`): let go, and the file deleted, when this drops or the process ends.
pub struct Lock {
    _file: std::fs::File,
}

/// For the app's OWN folders only: the lock file `name` taken in the held folder. Opened or made by
/// the folder's handle as itself (FILE_OPEN_REPARSE_POINT): a link of any kind, a folder, a
/// placeholder and a hard link (a file with another name, maybe anyone's) are refused before
/// anything is held; then the same file is opened again through that handle (never by name) for
/// writing with no sharing and delete-on-close, so the delete is of the lock file itself, never a
/// link's target. Held by another: `Busy`. A lock left by a power loss is a plain file and is
/// taken again (a read-only one is made writable by its handle first, once: never a loop).
pub fn lock_at(folder: &Held, name: &OsStr) -> Result<Lock, AtError> {
    lock_with(folder, name, false)
}

/// For the app's OWN folders only: `lock_at`, except that a lock file being let go is `Busy`, the
/// answer a caller can wait out, never `Io` or `Link`. When its holder lets go (delete-on-close)
/// while any other handle is still open on it (another taker's look, antivirus, the indexer), the
/// name stays for that moment, delete-pending: an open of it is refused with STATUS_DELETE_PENDING
/// or, once NTFS's POSIX delete took the file, STATUS_FILE_DELETED (Win32 says access denied, os
/// error 5, for both, the same as a real denial: measured on NTFS and FAT32 by two lockers
/// hammering one lock), a handle opened just before sees `DeletePending` (and on NTFS no name
/// left, a link count of 0), and reopening such a handle is refused the same way. `lock_at` answers
/// those as it always did (`Io` with error 5, or `Link`), and the family's store lock reads them
/// as a lock that is stuck; a caller that reads `Io` as "this cannot be locked at all" takes this
/// one. Every other answer is `lock_at`'s, unchanged.
pub fn lock_or_busy_at(folder: &Held, name: &OsStr) -> Result<Lock, AtError> {
    lock_with(folder, name, true)
}

/// `lock_at` (`pending_busy` false: every answer as it always was) or `lock_or_busy_at` (true: a
/// delete-pending lock file is `Busy`).
fn lock_with(folder: &Held, name: &OsStr, pending_busy: bool) -> Result<Lock, AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_NON_DIRECTORY_FILE, FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Foundation::{GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_FLAG_DELETE_ON_CLOSE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, ReOpenFile, SYNCHRONIZE};
    let n = plain_units(name).ok_or(AtError::Name)?;
    let (look, _) = nt_open(folder.raw(), &n, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT).map_err(|s| match s {
        STATUS_DELETE_PENDING | STATUS_FILE_DELETED if pending_busy => AtError::Busy,
        s => at_status(s),
    })?;
    regular(&look)?;
    let standard = look.standard();
    if pending_busy && standard.as_ref().is_some_and(|s| s.DeletePending != 0) {
        return Err(AtError::Busy);
    }
    if standard.is_none_or(|s| s.NumberOfLinks != 1) {
        return Err(AtError::Link);
    }
    // A read-only lock file left behind (the app's own) is made writable by its handle, once.
    make_writable(&look)?;
    // SAFETY: the open handle `look`; the new handle is owned by `Handle` below.
    let h = unsafe { ReOpenFile(look.0, GENERIC_WRITE | DELETE, 0, FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_OPEN_REPARSE_POINT) };
    if h == INVALID_HANDLE_VALUE {
        // SAFETY: a plain read of this thread's last status, right after the failed call.
        let status = unsafe { RtlGetLastNtStatus() };
        let e = std::io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(32) => AtError::Busy,
            // ERROR_DELETE_PENDING, or access denied that is really a delete pending or a file
            // already deleted.
            Some(303) if pending_busy => AtError::Busy,
            Some(5) if pending_busy && matches!(status, STATUS_DELETE_PENDING | STATUS_FILE_DELETED) => AtError::Busy,
            _ => AtError::Io(e),
        });
    }
    Ok(Lock { _file: into_file(Handle(h)) })
}

// ---------- the person's folders, by handle ----------
//
// The writers above (`create_new_at`, `rename_at`, `delete_at`, `lock_at`, `OwnFolder`) are for the
// app's OWN folders: they judge for the app (a read-only own file is made writable, a lock is
// taken). A writer at window parity works in the PERSON'S folders, where the app decides per row
// what it may touch (the plan's identities, sizes, times) and the guard only makes sure that a
// name never reaches past the folder it is given and is never followed: these four are that
// common primitive (VibeCopy's `nt_open` and VibeRename's `open_rel`/`rename_by` each carried it).
// The folder is any handle on a folder the app holds: a `Held` from `walk` or `walk_share`, or a
// handle opened from one.

/// How `open_in` opens or makes one name inside a folder held open, in NtCreateFile's own values
/// (`windows_sys::Wdk::Storage::FileSystem`: FILE_OPEN, FILE_CREATE, FILE_NON_DIRECTORY_FILE, ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenIn {
    /// The access asked (SYNCHRONIZE is always added: the handle does synchronous I/O).
    pub access: u32,
    /// Who else may open it while the handle is open (FILE_SHARE_READ 1, _WRITE 2, _DELETE 4).
    pub share: u32,
    /// FILE_OPEN (1: never made), FILE_CREATE (2: made new, nothing ever replaced), FILE_OPEN_IF (3).
    pub disposition: u32,
    /// Create options (FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_NO_RECALL,
    /// FILE_OPEN_FOR_BACKUP_INTENT, ...). FILE_OPEN_REPARSE_POINT and FILE_SYNCHRONOUS_IO_NONALERT
    /// are always added: the name is opened as itself, never followed.
    pub options: u32,
    /// The attributes a file made new gets (0: FILE_ATTRIBUTE_NORMAL; FILE_ATTRIBUTE_ENCRYPTED
    /// makes it encrypted for this user, as the window's copy of an encrypted file).
    pub attributes: u32,
}

/// A name from outside as ONE plain name for the person's folders (`plain_units`: no separator,
/// colon, wildcard or control character, not `.`/`..`, no trailing dot or space, at most 255
/// characters), and not a device name, bare or with an extension (a relative open makes a file of
/// that name, which every program on Windows 10 and many tools read as the device): else `Name`.
/// A shell file's name is a plain name here (the person's own `desktop.ini` is copied as the
/// window copies it).
fn person_name(name: &OsStr) -> Result<Vec<u16>, AtError> {
    let n = plain_units(name).ok_or(AtError::Name)?;
    if bare_device(&n) || reserved_device_name(&n) {
        return Err(AtError::Name);
    }
    Ok(n)
}

/// `name` opened or made inside the folder held by `folder`, by that handle (`NtCreateFile` with
/// `RootDirectory`: never a path, never a lookup from the drive again), as itself
/// (FILE_OPEN_REPARSE_POINT: a link of that name is opened, never followed), as `how` asks. The
/// name must be one plain name (`person_name`), so it can never reach past its folder. An entry
/// that is there must be there under THAT name: a short (8.3) name stands for another entry
/// (`REPORT~1.TXT` opens `Report for 2025.txt`), so before any disposition but FILE_CREATE can
/// touch what is there (FILE_OVERWRITE and FILE_SUPERSEDE change it at the open) the entry is
/// looked at as itself and its stored name compared with the name given by Windows' case-blind
/// compare, and the opened entry once more after the open: another name is `Name` (an alias),
/// never opened for the caller. Where Windows will not say a stored name (some servers), a name
/// with a `~` is taken for an alias. A name that cannot be looked at (any answer but "not
/// there": access denied to its attributes, say) is refused with that answer before such a
/// disposition, never opened on the chance it is no alias. FILE_OPEN_BY_FILE_ID (the name is the
/// thing judged) and FILE_DELETE_ON_CLOSE (deleting is `delete_by_handle`'s, after the caller's
/// own proof; a handle let go on a refusal must never delete anything) are taken out of
/// `options`. Nothing else is judged: the caller looks at what it got (`stat_handle`) and proves
/// it is what its plan saw. Errors in the held operations' words (`Exists` for FILE_CREATE over a
/// name taken, a short name included; `Busy` for a sharing violation; `Missing`;
/// `NotAFile`/`NotAFolder` against the options; `Io`).
pub fn open_in(folder: &impl std::os::windows::io::AsRawHandle, name: &OsStr, how: OpenIn) -> Result<std::fs::File, AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_DELETE_ON_CLOSE, FILE_OPEN_BY_FILE_ID, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL, SYNCHRONIZE};
    let n = person_name(name)?;
    let root = folder.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    if how.disposition != FILE_CREATE && look_name(root, &n)? == AtName::Alias {
        return Err(AtError::Name);
    }
    let attributes = if how.attributes == 0 { FILE_ATTRIBUTE_NORMAL } else { how.attributes };
    let options = (how.options & !(FILE_OPEN_BY_FILE_ID | FILE_DELETE_ON_CLOSE)) | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
    let (h, made) = nt_create_as(root, &n, 0, how.access | SYNCHRONIZE, how.share, how.disposition, options, attributes).map_err(at_status_new)?;
    if !made && alias_of(&h, &n) {
        return Err(AtError::Name);
    }
    Ok(into_file(h))
}

/// What is at a name in a held folder, looked at as itself (`look_name`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AtName {
    /// Nothing of that name.
    Absent,
    /// An entry there under that very name (its attributes).
    Here(u32),
    /// An entry there under ANOTHER name: the name given is its alias (a short name).
    Alias,
}

/// Whether the entry opened as `h` under the name `n` is there under another name (`n` an alias:
/// a short name): its stored name differs by Windows' case-blind compare, or, where Windows will
/// not say one, `n` holds a `~` (only a short name can be an alias).
fn alias_of(h: &Handle, n: &[u16]) -> bool {
    match h.stored_name() {
        Some(s) => !same_name(&s, n),
        None => n.contains(&u16::from(b'~')),
    }
}

/// What is at `n` in the folder held by `root`, looked at as itself (attributes only, no link
/// followed, no recall): nothing (only "not found" says so), an entry under that very name, or
/// an alias (`alias_of`). Any other answer is the refusal itself, in the held operations' words:
/// what cannot be looked at is never taken for "no alias".
fn look_name(root: windows_sys::Win32::Foundation::HANDLE, n: &[u16]) -> Result<AtName, AtError> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT};
    match nt_open(root, n, LOOK, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | NO_RECALL) {
        Ok((h, _)) if alias_of(&h, n) => Ok(AtName::Alias),
        Ok((h, _)) => h.attributes().map(|(a, _)| AtName::Here(a)).ok_or_else(last_at),
        Err(s) if matches!(dos(s), 2 | 3) => Ok(AtName::Absent),
        Err(s) => Err(at_status_new(s)),
    }
}

/// ERROR_FILE_READ_ONLY: a read-only file in the way, told apart from a denial of the account's
/// rights (`AtError::denied`).
const READ_ONLY_FILE: i32 = 6009;

/// An access denied on the open item `h` in the held operations' words: a read-only file or
/// folder is `Io(ERROR_FILE_READ_ONLY)` (its flag, not the account, is in the way), anything else
/// stays as it is (`Busy` for a sharing violation).
fn denied_or_read_only(h: windows_sys::Win32::Foundation::HANDLE, e: std::io::Error) -> AtError {
    // Borrowed: never closed here.
    let me = std::mem::ManuallyDrop::new(Handle(h));
    match e.raw_os_error() {
        Some(32) => AtError::Busy,
        Some(5) if asked(&me, |l| l.attributes()).flatten().is_some_and(|(a, _)| a & 1 != 0) => AtError::Io(std::io::Error::from_raw_os_error(READ_ONLY_FILE)),
        _ => AtError::Io(e),
    }
}

/// `ask` put to a handle that can answer about the object behind `h` (attributes, links): `h`
/// itself when it can be asked, else a second handle with read-attributes opened from it
/// (`same_object`: a caller's handle opened for DELETE alone cannot be asked its attributes).
/// None when neither can.
fn asked<T>(h: &Handle, ask: impl FnOnce(&Handle) -> T) -> Option<T> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    if h.attributes().is_some() {
        return Some(ask(h));
    }
    same_object(h, FILE_READ_ATTRIBUTES | SYNCHRONIZE).map(|o| ask(&o))
}

/// Whether the caller's open item is a folder, asked through its handle (or a second one opened
/// from it, `asked`); false when that cannot be told (the rename then answers for itself).
fn item_is_folder(item: &impl std::os::windows::io::AsRawHandle) -> bool {
    // Borrowed: never closed here.
    let me = std::mem::ManuallyDrop::new(Handle(item.as_raw_handle() as _));
    asked(&me, |l| l.attributes()).flatten().is_some_and(|(a, _)| a & DIRECTORY != 0)
}

/// The open item `item` (opened with DELETE access: `open_in`) renamed to `name` inside the folder
/// held by `folder`, by both handles (FILE_RENAME_INFORMATION with the folder as `RootDirectory`):
/// whatever paths now lead to, it lands in that folder under that one name (`person_name`).
/// Without `replace` nothing there is ever replaced (`Exists`); with it the entry there is
/// replaced in one step (POSIX semantics where the file system has them: a reader holding the old
/// file keeps reading it). What is replaced must be there under THAT name, and be a file the
/// replace may take: the entry at `name` is looked at as itself first (`look_name`); one there
/// under another name (`name` a short alias: `REPORT~1.TXT` for `Report for 2025.txt`) is
/// `Exists`, a folder there is `NotAFile`, a read-only file there is `Io` with
/// ERROR_FILE_READ_ONLY (6009; never cleared), a file there under a FOLDER item is `Io` with
/// ERROR_DIRECTORY (267, NTFS's own answer, which FAT would not give), and a name that cannot be looked at is refused
/// with that answer: never replaced. What remains: an entry put at the name between that look and
/// the rename is replaced (the same instant every replace by name has). A share: Windows' SMB
/// protocol wants no root handle for a rename (MS-FSCC), so a server may refuse this (`Io`); not
/// measured here: a share writer keeps its own route until it is.
pub fn rename_into(item: &impl std::os::windows::io::AsRawHandle, folder: &impl std::os::windows::io::AsRawHandle, name: &OsStr, replace: bool) -> Result<(), AtError> {
    let n = person_name(name)?;
    if replace {
        match look_name(folder.as_raw_handle() as _, &n)? {
            AtName::Alias => return Err(AtError::Exists),
            AtName::Here(a) if a & DIRECTORY != 0 => return Err(AtError::NotAFile),
            AtName::Here(a) if a & 1 != 0 => return Err(AtError::Io(std::io::Error::from_raw_os_error(READ_ONLY_FILE))),
            // A FOLDER over a file: NTFS refuses the rename itself (ERROR_DIRECTORY, 267), FAT32
            // replaces the file with the folder (both measured): refused here with NTFS's answer,
            // so both file systems answer alike.
            AtName::Here(_) if item_is_folder(item) => return Err(AtError::Io(std::io::Error::from_raw_os_error(267))),
            AtName::Here(_) | AtName::Absent => {}
        }
    }
    rename_handle_as(item.as_raw_handle() as _, folder.as_raw_handle() as _, &n, replace, true).map_err(|e| match e.raw_os_error() {
        _ if e.kind() == std::io::ErrorKind::AlreadyExists => AtError::Exists,
        Some(32) => AtError::Busy,
        Some(2 | 3) => AtError::Missing,
        _ => AtError::Io(e),
    })
}

/// The open item `item` (opened with DELETE access, as itself: `open_in`) marked deleted on its own
/// handle: POSIX semantics where the file system has them (the name goes at once, a reader keeps
/// what it has open), else the classic delete (gone when the last handle closes). With
/// `ignore_readonly` a read-only file goes too (as the window's engine clears the flag first and
/// deletes): by the extended disposition's own flag (the flag of the file's other names, if it has
/// any, is untouched), else on the classic route (FAT, exFAT, older servers) by clearing the flag
/// on this file's handle first and setting it back when the delete then fails (a process killed
/// in between leaves it cleared); there a read-only file with more names than one is `Link` (its
/// flag is the other names' too: never touched).
/// Without `ignore_readonly` a read-only file or folder is refused as `Io` with
/// ERROR_FILE_READ_ONLY (6009: its flag is in the way, not the account's rights). A link (opened
/// as itself) goes as the link, never its target. A folder goes only when empty. Held by another
/// without delete sharing: `Busy`.
pub fn delete_by_handle(item: &impl std::os::windows::io::AsRawHandle, ignore_readonly: bool) -> Result<(), AtError> {
    use windows_sys::Win32::Storage::FileSystem::SetFileInformationByHandle;
    /// FILE_DISPOSITION_INFO_EX: its one field of flags.
    #[repr(C)]
    struct Ex {
        flags: u32,
    }
    let h: windows_sys::Win32::Foundation::HANDLE = item.as_raw_handle() as _;
    let map = |e: std::io::Error| denied_or_read_only(h, e);
    // FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, and
    // FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE when asked.
    let ex = Ex { flags: 0x1 | 0x2 | if ignore_readonly { 0x10 } else { 0 } };
    // SAFETY: the caller's open handle (DELETE access) and a struct of the size given (21:
    // FileDispositionInfoEx).
    if unsafe { SetFileInformationByHandle(h, 21, (&ex as *const Ex).cast(), size_of::<Ex>() as u32) } != 0 {
        return Ok(());
    }
    let first = std::io::Error::last_os_error();
    // A file system without the extended class answers one of these; any other answer stands.
    if !matches!(first.raw_os_error(), Some(1 | 50 | 87 | 124)) {
        return Err(map(first));
    }
    delete_classic(h, ignore_readonly)
}

/// `delete_by_handle`'s classic route (FileDispositionInfo): where `ignore_readonly` asks and the
/// classic delete is refused on a read-only file with ONE name, the flag is cleared through a
/// handle opened again from this one (attribute writing only; a folder as well as a file), the
/// delete made again, and the flag set back when that fails too. A read-only file with more names
/// is `Link`; without `ignore_readonly` a read-only one is `Io(ERROR_FILE_READ_ONLY)`. What
/// remains: a process killed between clearing the flag and putting it back leaves the file or
/// folder no longer read-only.
fn delete_classic(h: windows_sys::Win32::Foundation::HANDLE, ignore_readonly: bool) -> Result<(), AtError> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_BASIC_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_ATTRIBUTES, SYNCHRONIZE, SetFileInformationByHandle};
    let map = |e: std::io::Error| denied_or_read_only(h, e);
    let delete = || {
        let d = FILE_DISPOSITION_INFO { DeleteFile: 1 };
        // SAFETY: the caller's open handle (DELETE access) and the struct of the size given (4:
        // FileDispositionInfo).
        if unsafe { SetFileInformationByHandle(h, 4, (&d as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) } == 0 { Err(std::io::Error::last_os_error()) } else { Ok(()) }
    };
    let e = match delete() {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    // Borrowed: never closed here.
    let me = std::mem::ManuallyDrop::new(Handle(h));
    // Asked through a second handle where the caller's has DELETE alone (`asked`).
    let (attrs, links) = asked(&me, |l| (l.attributes(), l.standard().map(|s| s.NumberOfLinks))).unwrap_or((None, None));
    let read_only = attrs.is_some_and(|(a, _)| a & 1 != 0);
    if !(ignore_readonly && read_only && e.raw_os_error() == Some(5)) {
        return Err(map(e));
    }
    if links != Some(1) {
        return Err(AtError::Link);
    }
    // Only the attributes a program may set (read-only, hidden, system, archive, temporary,
    // offline, not indexed); the rest is the file system's to keep.
    let Some((attrs, _)) = attrs else { return Err(last_at()) };
    let attrs = attrs & (0x1 | 0x2 | 0x4 | 0x20 | 0x100 | 0x1000 | 0x2000);
    // A file is opened again by `ReOpenFile`; a folder, which it refuses (access denied, measured),
    // by an open relative to its own handle with an empty name (the same object, never by name).
    let w = reopen(&me, FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS).or_else(|e| same_object(&me, FILE_WRITE_ATTRIBUTES | SYNCHRONIZE).ok_or(e)).map_err(AtError::Io)?;
    let set = |a: u32| {
        // Times 0: left as they are.
        let b = FILE_BASIC_INFO { CreationTime: 0, LastAccessTime: 0, LastWriteTime: 0, ChangeTime: 0, FileAttributes: if a == 0 { 0x80 } else { a } };
        // SAFETY: the handle opened again with attribute writing, and the struct of the size given
        // (0: FileBasicInfo).
        unsafe { SetFileInformationByHandle(w.0, 0, (&b as *const FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) != 0 }
    };
    if !set(attrs & !1) {
        return Err(last_at());
    }
    delete().map_err(|e| {
        // Put back as it was: the file stays, read-only. Its answer is the delete's own.
        set(attrs);
        if e.raw_os_error() == Some(32) { AtError::Busy } else { AtError::Io(e) }
    })
}

/// The object behind `h` opened again with `access` by an open relative to `h` itself with an
/// empty name (`NtCreateFile`, FILE_OPEN, as itself, shared every way): the same object, never
/// looked up by name; None when Windows refuses.
fn same_object(h: &Handle, access: u32) -> Option<Handle> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile};
    use windows_sys::Win32::Foundation::UNICODE_STRING;
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let us = UNICODE_STRING { Length: 0, MaximumLength: 0, Buffer: std::ptr::null_mut() };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: h.0, ObjectName: &us, Attributes: 0, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut out: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    // SAFETY: the attributes and the empty name live across the call; the handle is owned by
    // `Handle` below.
    let status = unsafe { NtCreateFile(&mut out, access, &oa, &mut io, std::ptr::null(), 0, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, std::ptr::null(), 0) };
    (status >= 0).then(|| Handle(out))
}

/// The attributes and reparse tag of the open item `item`, asked through its own handle (which
/// needs read-attributes access) and nothing else: FileAttributeTagInfo, or where the volume
/// does not answer that query (errors 1, 50, 87: FAT32, exFAT, some servers) the basic
/// attributes with tag 0, or with the tag `0x2000_0000` (a name surrogate of no known kind: judge
/// it a link) when they carry the reparse bit. None for any other failure (its error is the
/// thread's last). The handle stays the caller's. A test build stands in for a volume without
/// the tag query on NTFS while the thread-local `NO_TAG_QUERY` is set (it answers as error 87).
pub fn attributes_of(item: &impl std::os::windows::io::AsRawHandle) -> Option<(u32, u32)> {
    // Borrowed: never closed here.
    std::mem::ManuallyDrop::new(Handle(item.as_raw_handle() as _)).attributes()
}

/// What an open handle says of itself (attributes, reparse tag, file id, size, last write, and
/// the name the volume stores for it, empty where Windows will not say): for proving that what
/// `open_in` opened is what the plan saw. The handle stays the caller's.
pub fn stat_handle(item: &impl std::os::windows::io::AsRawHandle) -> Result<Entry, AtError> {
    // Borrowed: never closed here (ManuallyDrop keeps `Handle`'s drop from running).
    let h = std::mem::ManuallyDrop::new(Handle(item.as_raw_handle() as _));
    let (attributes, tag) = h.attributes().ok_or_else(last_at)?;
    Ok(Entry {
        name: h.stored_name().map(|n| OsString::from_wide(&n)).unwrap_or_default(),
        attributes,
        tag: if attributes & REPARSE != 0 { tag } else { 0 },
        id: h.identity().map_or([0; 16], |i| i.1),
        size: h.standard().map_or(0, |s| s.EndOfFile.max(0) as u64),
        modified: h.basic().and_then(|b| filetime(b.LastWriteTime)),
    })
}

// ---------- the app's own folder, held ----------

/// No server at all: an own folder is never on a share.
struct Nowhere;

impl Places for Nowhere {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The app's own folder, walked from the drive down and held (`own_folder`).
pub struct OwnFolder {
    walked: Walked,
    held: Held,
}

/// The app's own folder `data` (its `local_data` or `config`, from its own known folders; the dev
/// home in a dev-hooks build), then `parts` below it (`["runs"]`, `["plans"]`), walked FROM THE
/// DRIVE DOWN as `walk` walks, no placeholder passed. ABOVE the data folder (the profile,
/// `AppData`, `Local`) a junction is judged by its target as `WalkRules::junctions` judges (a local
/// drive letter or a local volume by its GUID, walked by the same rule, never followed by the
/// kernel): a profile moved to another local disk by a junction works there. A symbolic link up
/// there is refused (`link`), and a profile or `AppData` redirected to a share answers `network`
/// (fail closed). FROM the data folder down no link of any kind is taken (`link`): that part is
/// made, held and link-free. With `make_missing`, the parts
/// from the data folder itself down that are not there are made one at a time, each inside the one
/// held before it, by that handle (never replacing; one that appears meanwhile is judged as a step
/// is); a missing folder above the data folder is `Missing`. The last folder is held with
/// listing access, shared for reading and writing but not deleting (it cannot be renamed, removed
/// or swapped while held), and every file operation goes through it by handle. That folder is
/// held for as long as the `OwnFolder` lives, DELIBERATELY, unlike a walk of the person's folders:
/// it is the app's own folder, nothing else is meant to rename it, and a swap is exactly what the
/// hold prevents; nothing above it is held (the walk let go of each step). `data` is judged by
/// the path rule with no server known (a share is `Network`, any other refused text `OddName`, a
/// device `Device`).
pub fn own_folder(data: &Path, parts: &[&str], make_missing: bool) -> Result<OwnFolder, WalkRefusal> {
    own_folder_with(data, parts, make_missing, &dos_units)
}

fn own_folder_with(data: &Path, parts: &[&str], make_missing: bool, device: &dyn Fn(&[u16]) -> DosName) -> Result<OwnFolder, WalkRefusal> {
    let c = check_path(data, Path::new(""), &Nowhere).map_err(|r| match r {
        Refusal::UnknownServer | Refusal::VerbatimShare | Refusal::ServerForm => WalkRefusal::Network,
        Refusal::Device => WalkRefusal::Device,
        _ => WalkRefusal::OddName,
    })?;
    let mut v = raw(c.as_path());
    let (_, base) = drive_parts(&v)?;
    for p in parts {
        let u = wide(p);
        if odd_name(&u) {
            return Err(WalkRefusal::OddName);
        }
        if v.last() != Some(&BS) {
            v.push(BS);
        }
        v.extend_from_slice(&u);
    }
    // The data folder's own index: parts before it may be judged junctions; it and every part
    // below it are made when missing and take no link.
    let first_made = base.len().saturating_sub(1);
    let mut w = Walker { rules: WalkRules { junctions: true, placeholder_folders: false }, device, hops: 0, stop: None, share: None };
    let t = match w.path(&v, true, first_made) {
        Ok(t) => t,
        Err(Stop::Missing { at, trail: Some(t) }) if make_missing && at >= first_made => {
            let (_, all) = drive_parts(&v)?;
            make_parts(t, &all[at..])?
        }
        Err(Stop::Missing { at, .. }) => return Err(WalkRefusal::Missing { at }),
        Err(Stop::Refused(r)) => return Err(r),
        Err(Stop::Halted) => return Err(WalkRefusal::Os(1223)),
    };
    if !t.folder {
        return Err(WalkRefusal::NotAFolder);
    }
    let mut walked = walked(t, WalkRules::default());
    let held = walked.folder.take().ok_or(WalkRefusal::NotAFolder)?;
    Ok(OwnFolder { walked, held })
}

/// The missing folders `rest` made one at a time below the trail's last folder, by its handle
/// (the last one opened as an own folder is held: shared for reading and writing only);
/// whatever took a name meanwhile is judged as a walk's step is.
fn make_parts(mut t: Trail, rest: &[Vec<u16>]) -> Result<Trail, WalkRefusal> {
    use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT};
    use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES, SYNCHRONIZE};
    for (k, part) in rest.iter().enumerate() {
        let parent = t.held.raw();
        let pinned = k + 1 == rest.len();
        let share = if pinned { PIN_SHARE } else { SHARE_ALL };
        let (h, made) = match nt_open(parent, part, STEP_ACCESS, share, FILE_CREATE, FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT) {
            Ok((h, _)) => (h, true),
            // Made by someone else meanwhile: looked at with attributes only, as a walk's step.
            Err(STATUS_OBJECT_NAME_COLLISION) => (nt_open(parent, part, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, FILE_OPEN, FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | NO_RECALL).map_err(|s| WalkRefusal::Os(dos(s)))?.0, false),
            Err(s) => return Err(WalkRefusal::Os(dos(s))),
        };
        match h.attributes() {
            None => return Err(WalkRefusal::Os(last_code())),
            Some((a, tag)) if a & REPARSE != 0 && tag & SURROGATE != 0 => return Err(WalkRefusal::Link),
            Some((a, _)) if a & PLACEHOLDER != 0 => return Err(WalkRefusal::Placeholder),
            Some((a, _)) if a & DIRECTORY == 0 => return Err(WalkRefusal::NotAFolder),
            Some(_) => {}
        }
        let h = if made { h } else { listing_handle(parent, part, h, share, pinned, 0)? };
        let name = h.stored_name().ok_or_else(|| WalkRefusal::Os(last_code()))?;
        if odd_name(&name) {
            return Err(WalkRefusal::OddName);
        }
        t.ids.push(h.identity());
        t.names.push(name);
        t.folder = true;
        t.held = Held(h);
    }
    Ok(t)
}

impl OwnFolder {
    /// The folder's verbatim path, built from the stored names (for documents and messages; every
    /// operation goes through the handle).
    pub fn path(&self) -> &Path {
        self.walked.as_path()
    }

    /// The held folder, for the `*_at` operations.
    pub fn held(&self) -> &Held {
        &self.held
    }

    /// The file `name` written whole or not at all: a temporary `~<12 hex>.tmp` made new inside the
    /// held folder by its handle, filled, flushed (`sync_all`), then renamed to `name` by both
    /// handles; without `replace` nothing there is replaced (`Exists`), with it the name's entry
    /// is replaced (a link or hard link there loses its name; its target is never written; a
    /// read-only file of the app's own there with one name is made writable by its handle and
    /// replaced, a read-only one with more names is `Link`; a folder there is `NotAFile`; a plain
    /// file held by another without delete sharing is tried again after the growing pauses of
    /// `RETRY_PAUSES_MS`, about 400 ms in all, then `Busy`). The temporary file is deleted on
    /// every failure.
    pub fn write(&self, name: &str, body: &[u8], replace: bool) -> Result<(), AtError> {
        use std::io::Write;
        let n = plain_units(OsStr::new(name)).ok_or(AtError::Name)?;
        let mut tmp = Temp::create(&self.held.0).map_err(|e| match e {
            WriteError::Io(e) => AtError::Io(e),
            _ => AtError::Exists,
        })?;
        tmp.file.write_all(body).map_err(AtError::Io)?;
        tmp.file.sync_all().map_err(AtError::Io)?;
        let mut pauses = RETRY_PAUSES_MS.iter();
        let mut cleared = false;
        let moved = loop {
            match rename_in(&tmp.file, &self.held.0, &n, replace) {
                // Replacing was refused: told by what is there (`replace_blocked`: a folder, a
                // read-only hard link; a read-only file made writable, once, for another try),
                // else a plain file someone holds a moment without delete sharing: tried again
                // after each pause, then `Busy`.
                Err(e) if replace && matches!(e.raw_os_error(), Some(5 | 32)) => {
                    if !cleared && replace_blocked(&self.held, &n)? {
                        cleared = true;
                        continue;
                    }
                    match pauses.next() {
                        Some(ms) if plain_file_named(&self.held, &n) => {
                            std::thread::sleep(std::time::Duration::from_millis(*ms));
                        }
                        _ => break Err(e),
                    }
                }
                r => break r,
            }
        };
        moved.map_err(|e| match e.raw_os_error() {
            _ if e.kind() == std::io::ErrorKind::AlreadyExists => AtError::Exists,
            Some(5 | 32) if replace => AtError::Busy,
            _ => AtError::Io(e),
        })?;
        tmp.kept = true;
        Ok(())
    }

    /// The regular file `name` read whole, at most `cap` bytes (`read_capped_at`).
    pub fn read_capped(&self, name: &str, cap: u64) -> Result<Vec<u8>, ReadRefusal> {
        read_capped_at(&self.held, OsStr::new(name), cap)
    }

    /// The folder's entries (`list_at`).
    pub fn list(&self, cap: usize) -> Result<Listing, AtError> {
        list_at(&self.held, cap)
    }

    /// The plain files whose name `matches` and that were last written more than `older_than` ago,
    /// deleted by handle: each opened as itself (`delete_judged`), judged again through that handle
    /// (still a plain file, still that old) and marked deleted on it. Folders, links, junctions,
    /// placeholders and other reparse points are left alone, and so is a file whose delete fails
    /// (held by another: busy) or that changed meanwhile; a read-only one (the app's own, one name)
    /// is made writable by its handle and deleted, a read-only hard link is left alone; a hard link
    /// loses only this name. How many went. At most 100 000
    /// entries are read.
    pub fn prune(&self, matches: &dyn Fn(&OsStr) -> bool, older_than: std::time::Duration) -> Result<usize, AtError> {
        let cutoff = std::time::SystemTime::now().checked_sub(older_than);
        let old = |m: Option<std::time::SystemTime>| matches!((m, cutoff), (Some(m), Some(c)) if m <= c);
        let listing = list_at(&self.held, 100_000)?;
        let mut gone = 0;
        // The age is judged on the opened file, never on the listing: a hard link's folder entry
        // keeps the times of when that name last changed, not the file's.
        for e in listing.entries.iter().filter(|e| e.is_plain_file() && matches(&e.name)) {
            let still = |h: &Handle| h.attributes().is_some_and(|(a, _)| a & (DIRECTORY | REPARSE | PLACEHOLDER) == 0) && old(h.basic().and_then(|b| filetime(b.LastWriteTime)));
            if let Ok(true) = delete_judged(&self.held, &e.name, &still) {
                gone += 1;
            }
        }
        Ok(gone)
    }

    /// The lock file `name` taken in the folder (`lock_at`).
    pub fn lock(&self, name: &str) -> Result<Lock, AtError> {
        lock_at(&self.held, OsStr::new(name))
    }

    /// The lock file `name` taken in the folder, a lock file being let go answered `Busy`
    /// (`lock_or_busy_at`).
    pub fn lock_or_busy(&self, name: &str) -> Result<Lock, AtError> {
        lock_or_busy_at(&self.held, OsStr::new(name))
    }
}

// ---------- the app's own folders when the profile is on a server ----------
//
// An app names its own folders without Windows checking that they are there
// (`known_folder_unverified`): that check opens the folder, so a profile or AppData redirected to
// a share would be contacted with the person's sign-in before any rule saw its text. These judge
// the text instead, and the folders that are not on this PC are then never opened: `Protected`
// gets only the ones on this PC, and an output inside one off it is refused by its text alone
// (`cli_core::off_pc_refusal`). One block every companion carried a copy of (the known-folder
// adapt step); here once, with the same behaviour.

/// Whether one of the app's own folders is on this PC, nothing on a server opened: its text passes
/// the path rule with no server known, and the guard's walk from the drive down judges every step
/// local (a junction onto a folder of a local drive is judged by its target and passed, nothing
/// followed). Not there at all counts as on this PC (its text is local; the window makes it
/// there); every other answer of the walk (a share, a mapped network drive, a symbolic link, a
/// junction onto anything else, an odd name, a placeholder, Windows' own error) is not.
pub fn on_this_pc(p: &Path) -> bool {
    let Ok(c) = check_path(p, Path::new(""), &Nowhere) else { return false };
    matches!(walk(&c, WalkRules { junctions: true, ..WalkRules::default() }), Ok(_) | Err(WalkRefusal::Missing { .. }))
}

/// The app's own folders split: those on this PC (`on_this_pc`), and those that are not.
pub fn split_on_pc(own: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    own.iter().cloned().partition(|p| on_this_pc(p))
}

/// The folders no output may go into (`Protected::new` with the own folders on this PC and
/// `elevated`), and the app's own folders that are NOT on this PC. `Protected` opens its own
/// folders as given when an output is checked, so one not on this PC is left out of it and never
/// contacted; an output inside it is refused by its text alone instead (`inside_by_share`,
/// `cli_core::off_pc_refusal`), so a session connected to that server cannot replace the window's
/// files through a share spelling.
pub fn protected_on_pc(own: &[PathBuf], elevated: bool) -> (Protected, Vec<PathBuf>) {
    let (here, off) = split_on_pc(own);
    (Protected::new(here, elevated), off)
}

/// What this logon session's drive table says a drive letter is (`QueryDosDeviceW` on `X:`, read
/// on this PC: nothing is opened or contacted): its first target, as units; None when it names
/// nothing. The buffer is as large as any name the object manager keeps (as `dos_units`'), so a
/// long definition any program of this user made is read, never taken for "nothing".
pub fn dos_target(letter: u16) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let name = [letter, COLON, 0];
    let mut buf = vec![0u16; 32_768];
    // SAFETY: a NUL-ended device name and a buffer of the length given.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(n);
    buf.truncate(end);
    Some(buf)
}

/// A path's text for comparing with a folder off this PC (`share_key_with` on this session's
/// drive table, `dos_target`).
pub fn share_key(p: &Path) -> String {
    share_key_with(p, &dos_target)
}

/// A path's text for comparing with a folder off this PC, nothing opened: absolute and verbatim
/// (`verbatim`, text), the verbatim prefix taken off (`\\?\UNC\srv` is `\\srv`), a drive letter
/// that `table` maps to a share written as that share (the redirector's `\;Z:…\srv\share`, the
/// newer `\Device\Mup\;LanmanRedirector\;Z:…\srv\share`, MUP's plain `\Device\Mup\srv\share`,
/// `\??\UNC\srv\share` for a `subst` onto one) and a `subst` onto a local path followed (at most
/// four times), then folded as Windows compares names (`fold`: each unit in Windows' own upper
/// case, never a fold by context) with no trailing separator. A network target it cannot read as
/// a share keeps the letter here; `inside_by_share` then counts the path as inside.
pub fn share_key_with(p: &Path, table: &dyn Fn(u16) -> Option<Vec<u16>>) -> String {
    share_key_of(p, table).0
}

/// The share a network redirector's name for a drive leads to (`srv\share\...`): what follows
/// the FIRST `\;X:<id>\` part (a folder named `;x` further on is the share's own), or what
/// follows MUP's own `\Device\Mup\` when there is no such part. None for anything else.
fn redirector_share(t: &[u16]) -> Option<Vec<u16>> {
    let semi = u16::from(b';');
    let at = (0..t.len().saturating_sub(3)).find(|&i| t[i] == BS && t[i + 1] == semi && letter(t[i + 2]) && t[i + 3] == COLON);
    let rest: &[u16] = match at {
        Some(i) => {
            let j = t[i + 4..].iter().position(|&c| c == BS)?;
            &t[i + 4 + j + 1..]
        }
        None if starts_ci(t, r"\Device\Mup\") && !t.contains(&semi) => &t[12..],
        None => return None,
    };
    (!rest.is_empty()).then(|| rest.to_vec())
}

/// `share_key_with`, and whether a drive letter's network target could not be read as a share
/// (the key then keeps the letter, which says nothing about where it leads).
fn share_key_of(p: &Path, table: &dyn Fn(u16) -> Option<Vec<u16>>) -> (String, bool) {
    let starts = |v: &[u16], pre: &str| v.len() >= pre.len() && String::from_utf16_lossy(&v[..pre.encode_utf16().count()]).eq_ignore_ascii_case(pre);
    let mut v: Vec<u16> = raw(&verbatim(p, Path::new("")));
    let mut unread = false;
    for _ in 0..4 {
        if starts(&v, r"\\?\UNC\") {
            v = [wide(r"\\"), v[8..].to_vec()].concat();
        } else if starts(&v, r"\\?\") {
            v = v[4..].to_vec();
        }
        let lettered = v.len() >= 2 && v[1] == COLON && letter(v[0]);
        let Some(target) = lettered.then(|| table(v[0])).flatten() else { break };
        let rest = v[2..].to_vec();
        if starts(&target, r"\??\UNC\") {
            v = [wide(r"\\"), target[8..].to_vec(), rest].concat();
            break;
        }
        if starts(&target, r"\??\") {
            v = [target[4..].to_vec(), rest].concat();
            continue;
        }
        // A redirector's name for the drive: the share follows its `\;X:<id>` part.
        match redirector_share(&target) {
            Some(share) => v = [wide(r"\\"), share, rest].concat(),
            None => unread = network_device(&target),
        }
        break;
    }
    (String::from_utf16_lossy(&fold(&v)).trim_end_matches('\\').to_string(), unread)
}

/// `path` is one of `folders` or inside one, by its TEXT only (`share_key`), for the app's own
/// folders that are not on this PC. Those are never opened, and a server may reach one folder
/// under many spellings this test cannot know (another share onto the same folder, `\\nas\homes\
/// ted` beside `\\nas\home`, `\\srv\users$\ted` beside `\\srv\ted$`, an admin share `\\srv\D$`;
/// the server's own rules for case, Unicode forms and ignorable characters), so it FAILS CLOSED
/// and claims only this. With every text folded by Windows' case-blind rule (`fold`) and compared
/// by whole parts, the path counts as inside when:
/// - it is the folder or below it;
/// - it is on the folder's share under any server name (an alias, the server's address) and is
///   the folder or below it there;
/// - it is on ANY share and, among the share's own name and the parts below it, the folder's last
///   name is spelled (`spells`: trailing dots and spaces dropped, and then equal once every
///   non-ASCII unit is dropped from both, or of the same length and different only where one of
///   them has a non-ASCII unit) when that name is distinctive (`distinctive`: it holds a dot and
///   is at least 8 units, as `com.tedkj.vibetoy`; `\\nas\com.tedkj.vibetoy\x.json` is a share
///   that IS the folder), or else its last TWO names are spelled one right after the other
///   (a portable install's `VibeToy\config`: an ordinary `config` or `local` alone never counts);
/// - it is on the folder's share (any server name) or on any share, and the share's name or a
///   part below it has the shape of an alias Windows makes (`short_alias`: at most 8 units, then
///   optionally a dot and at most 3, with a `~` followed by a digit before the dot, such as
///   `COMTED~1.VIB` or `CONFIG~1`): only the server knows which long name it stands for;
/// - its drive letter leads to the network and its target could not be read as a share.
///
/// What it does not catch: a server-side spelling of the folder that keeps none of its distinctive
/// last name's ASCII letters (a share that IS the folder under another name, say `\\srv\toy\x.json`
/// for `...\com.tedkj.vibetoy\x.json`); for a generic last name, one whose last two names are
/// not both spelled in order (`\\srv\cfg\x.json` for `...\VibeToy\config`, or the folder reached
/// as a share named `config` alone); a short name another server makes in its own shape (Samba's
/// hash-mangled `C1F2K~2V`, letters after the `~`). A drive-letter text no table could map keeps
/// its letter as the root of the same rules.
pub fn inside_by_share(path: &Path, folders: &[PathBuf]) -> bool {
    inside_by_share_with(path, folders, &dos_target)
}

/// `inside_by_share` with the drive table given (tests: a fake table).
pub fn inside_by_share_with(path: &Path, folders: &[PathBuf], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> bool {
    let keys: Vec<String> = folders.iter().map(|f| share_key_with(f, table)).filter(|f| !f.is_empty()).collect();
    if keys.is_empty() {
        return false;
    }
    let (k, unread) = share_key_of(path, table);
    if unread {
        return true;
    }
    let (k_root, k_parts) = key_split(&k);
    let on_share = k.starts_with(r"\\") && k_root.is_some();
    // The share's own name is judged as a part below it is (a share may be the folder itself).
    let share_name = k_root.as_deref().and_then(|r| r.strip_prefix(r"\\*\"));
    let named: Vec<&str> = share_name.into_iter().chain(k_parts.iter().copied()).collect();
    keys.iter().any(|f| {
        if k == *f || k.strip_prefix(f.as_str()).is_some_and(|r| r.starts_with('\\')) {
            return true;
        }
        let (f_root, f_parts) = key_split(f);
        let below = f_parts.len() <= k_parts.len() && f_parts.iter().zip(&k_parts).all(|(a, b)| a == b);
        if f_root.is_some() && f_root == k_root && (below || k_parts.iter().any(|p| short_alias(p))) {
            return true;
        }
        on_share && (named.iter().any(|p| short_alias(p)) || spelled(&named, &f_parts))
    })
}

/// Whether the own folder's name is spelled among `named` (`inside_by_share`): a distinctive last
/// name by itself, else its last two names one right after the other; a folder of one generic
/// name is never judged this way.
fn spelled(named: &[&str], f_parts: &[&str]) -> bool {
    match f_parts {
        [.., last] if distinctive(last) => named.iter().any(|p| spells(p, last)),
        [.., up, last] => named.windows(2).any(|w| spells(w[0], up) && spells(w[1], last)),
        _ => false,
    }
}

/// A last name distinctive enough to stand for the folder by itself: it holds a dot and is at
/// least 8 units long (`com.tedkj.vibetoy`); `config`, `local` and the like are not.
fn distinctive(name: &str) -> bool {
    name.contains('.') && name.encode_utf16().count() >= 8
}

/// A name in the shape of an alias Windows makes (8.3): 1 to 8 units, then optionally one dot and
/// 1 to 3 more, with a `~` followed by a digit before the dot (`COMTED~1.VIB`, `CONFIG~1`,
/// `CO8F2A~1`). `~archive` and `Report~final.csv` are not.
fn short_alias(part: &str) -> bool {
    let (base, ext) = match part.split_once('.') {
        Some((b, e)) => (b, Some(e)),
        None => (part, None),
    };
    let fits = |s: &str, max: usize| (1..=max).contains(&s.encode_utf16().count());
    fits(base, 8) && ext.is_none_or(|e| fits(e, 3) && !e.contains('.')) && base.char_indices().any(|(i, c)| c == '~' && base[i + 1..].starts_with(|d: char| d.is_ascii_digit()))
}

/// Whether the folded name `part` spells the folded name `own` for `inside_by_share`: trailing
/// dots and spaces dropped from both, then either the two are equal once every non-ASCII unit
/// is dropped from both, or they have the same length and differ only where one of them has a
/// non-ASCII unit (so `ı` for `i`, a combining mark, an invisible character or a decomposed
/// letter never hide the name).
fn spells(part: &str, own: &str) -> bool {
    let trim = |s: &str| s.trim_end_matches(['.', ' ']).encode_utf16().collect::<Vec<u16>>();
    let (p, o) = (trim(part), trim(own));
    if o.is_empty() {
        return false;
    }
    let ascii = |v: &[u16]| v.iter().copied().filter(|&c| c < 0x80).collect::<Vec<u16>>();
    let (pa, oa) = (ascii(&p), ascii(&o));
    (!oa.is_empty() && pa == oa) || (p.len() == o.len() && p.iter().zip(&o).all(|(&a, &b)| a == b || a >= 0x80 || b >= 0x80))
}

/// A key's root with any server name left out (`\\server\share\...` is `\\*\share`; `X:\...` is
/// `X:`), and its parts below that root; no root for anything else.
fn key_split(k: &str) -> (Option<String>, Vec<&str>) {
    if let Some(rest) = k.strip_prefix(r"\\") {
        let mut it = rest.split('\\');
        let _server = it.next();
        return match it.next().filter(|s| !s.is_empty()) {
            Some(share) => (Some(format!(r"\\*\{share}")), it.filter(|p| !p.is_empty()).collect()),
            None => (None, Vec::new()),
        };
    }
    match k.char_indices().nth(1) {
        Some((i, ':')) if k.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) => (Some(k[..=i].to_string()), k[i + 1..].split('\\').filter(|p| !p.is_empty()).collect()),
        _ => (None, Vec::new()),
    }
}

// ---------- rights ----------

/// Whether this process's token is elevated (TokenElevation): Some(true|false), or None when it
/// cannot be read. The companion never elevates and has no route to; this only says what an
/// elevated caller handed it.
pub fn elevation() -> Option<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: this process's pseudo handle and an out-pointer; the token is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut len = 0u32;
    // SAFETY: the open token and a struct of the size given.
    let ok = unsafe { GetTokenInformation(token, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut len) } != 0;
    // SAFETY: the token opened above, closed once.
    unsafe { CloseHandle(token) };
    ok.then_some(e.TokenIsElevated != 0)
}

/// Whether this process's token is elevated, for the document (`elevation`; false when it cannot
/// be read: protection uses `Protected::for_this_process`, which fails closed).
pub fn elevated() -> bool {
    elevation() == Some(true)
}
