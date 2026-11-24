//! The path and output-file rules of every VibeWare command line (`Vibe<Name>-cli.exe`, the
//! family's contract 2, rules F12 and F13): a textual test of each path argument that runs before
//! anything opens the path, the output-file and output-folder rules, the checked writers that
//! never replace by accident, `elevated()`, and the capped reader for files read as input.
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
//!   refusal here is a code word (`Refusal::word`, `ReadRefusal::word`), and the app's `cli.rs`
//!   owns the fixed sentence for each.
//!
//! Builds with edition 2024 and Rust 1.88 or newer (let chains), std and windows-sys 0.61 with the
//! features Win32_Foundation, Win32_Security, Win32_Storage_FileSystem, Win32_System_IO,
//! Win32_System_Threading, Win32_System_Com, Win32_UI_Shell, Win32_NetworkManagement_NetManagement,
//! Wdk_Foundation and Wdk_Storage_FileSystem (`NtCreateFile`, for files made inside a folder held
//! open).
//!
//! The order is a fact of the types: `check_path` is the one maker of a `Checked` path, it reads
//! only the text, and every function here that opens or resolves anything (`probe`, `inside`,
//! `contains`, `same_output`, `open_input`, `read_capped`, `write_output`, `write_output_with`,
//! `create_new_in`, `check_output`, `check_output_folder`, `Protected::refuses`) takes a `Checked`.
//! An app never opens a caller-given path that is not a `Checked`. Documents show
//! `Checked::shown()` (the path as a person writes it); opens use `Checked::as_path()` (the
//! verbatim form). A probe that gets no answer (`Probe::Unknown`) is a refusal in every app,
//! never a go-ahead.
//!
//! For an output file: `check_path`, then `check_output` (the name rule, text, then the file
//! system: folder there, not protected, nothing in the way), and at the end `write_output` or
//! `write_output_with`, which hold the folder open, judge the held folder, make the temporary file
//! inside it by its handle and move it into place by that same handle. For an output folder:
//! `check_path`, then `check_output_folder`; files under names from outside go in with
//! `create_new_in`.
//!
//! What remains: a directory link inside an accepted drive path is only seen once it is opened.
//! The first open of such a path follows the link wherever it leads (that open is how Windows
//! tells where it leads); right after it the guard compares where the handle really is with the
//! drive or server the text named and refuses one that left it (`link_elsewhere`), before
//! anything is read or written there. A share that hands its client on to another server (DFS, an
//! alias) counts as leaving it and is refused. A writer killed mid-write can leave one `~*.tmp`
//! file in the output folder (every failure it lives through removes it).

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
                if let Some(server) = session_row(local.as_deref(), remote.as_deref()) {
                    out.push(server);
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
    if h == INVALID_HANDLE_VALUE { Err(std::io::Error::last_os_error()) } else { Ok(Handle(h)) }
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

    /// FileAttributeTagInfo: attributes and reparse tag.
    fn attributes(&self) -> Option<(u32, u32)> {
        use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, GetFileInformationByHandleEx};
        let mut t: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: the open handle and a buffer of the size given (9: FileAttributeTagInfo).
        let ok = unsafe { GetFileInformationByHandleEx(self.0, 9, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } != 0;
        ok.then_some((t.FileAttributes, t.ReparseTag))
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

/// A path as text for comparing: verbatim, then plain, lower case, no trailing separator.
fn key(p: &Path) -> String {
    let v = plain(&verbatim(p, &std::env::current_dir().unwrap_or_default()));
    let s = raw(&v);
    let s = if starts_ci(&s, r"\\?\") { s[4..].to_vec() } else { s };
    String::from_utf16_lossy(&s).to_lowercase().trim_end_matches('\\').to_string()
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
/// folder that is there but cannot be opened is not known (`Err(UnknownFolder)`).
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
}

impl Protected {
    /// The app's own folders, and the system folders when `elevated` (an app that read the token
    /// itself; `for_this_process` reads it and fails closed).
    pub fn new(own: Vec<PathBuf>, elevated: bool) -> Protected {
        Protected { own, system: if elevated { system_folders() } else { Vec::new() } }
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
            Ok(false) => None,
        }
    }

    /// The same for a folder held open (`hold_output_folder`): judged on where the handle really is.
    fn refuses_held(&self, h: &Handle) -> Option<Refusal> {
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
/// users' Startup folder, as Windows names them (known folders; none read from the environment,
/// which the caller sets).
fn system_folders() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX64, FOLDERID_ProgramFilesX86, FOLDERID_Startup, FOLDERID_Windows, SHGetKnownFolderPath};
    let mut out = Vec::new();
    for id in [FOLDERID_Windows, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_ProgramFilesX64, FOLDERID_Startup, FOLDERID_CommonStartup] {
        let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
        // SAFETY: a known folder id and an out-pointer; the string is freed below on every path.
        let hr = unsafe { SHGetKnownFolderPath(&id, 0, std::ptr::null_mut(), &mut p) };
        // SAFETY: the NUL-ended string Windows handed back (or null).
        if hr >= 0
            && let Some(s) = unsafe { wide_z(p) }
            && !s.is_empty()
        {
            out.push(PathBuf::from(s));
        }
        // SAFETY: the buffer SHGetKnownFolderPath allocated (null is allowed).
        unsafe { CoTaskMemFree(p.cast()) };
    }
    out
}

/// A file the shell acts on when it merely shows or opens a folder (or a drive): `desktop.ini`,
/// `autorun.inf`, and `.url`, `.lnk`, `.scf`, `.library-ms`, `.searchConnector-ms` files
/// (case-blind; trailing dots and spaces dropped, as Windows drops them). For an app that saves
/// files under names from outside, as well as for `check_output_name` and `create_new_in`.
pub fn shell_file(name: &str) -> bool {
    let n = name.trim_end_matches(['.', ' ']).to_lowercase();
    n == "desktop.ini" || n == "autorun.inf" || n.rsplit_once('.').is_some_and(|(_, e)| ["url", "lnk", "scf", "library-ms", "searchconnector-ms"].contains(&e))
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
/// file by identity.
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
    let id = |p: &Path| open_checked(p, false).ok().and_then(|h| h.identity());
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
            (*info).RootDirectory = held.0;
            (*info).FileNameLength = (name.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(name.as_ptr(), std::ptr::addr_of_mut!((*info).FileName) as *mut u16, name.len());
        }
        let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: the open file (with DELETE access), a status block and the buffer of the size given.
        let status = unsafe { NtSetInformationFile(file.as_raw_handle() as _, &mut io, info as *const _, size as u32, class) };
        // SAFETY: a plain conversion of a status code.
        if status >= 0 { Ok(()) } else { Err(std::io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)) }
    };
    let r = if replace {
        attempt(FileRenameInformationEx, FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS).or_else(|_| attempt(FileRenameInformation, 1))
    } else {
        attempt(FileRenameInformation, 0)
    };
    r.map_err(|e| if matches!(e.raw_os_error(), Some(183 | 80)) { std::io::Error::from(std::io::ErrorKind::AlreadyExists) } else { e })
}

/// Marks an open file for deletion (FileDispositionInfo): gone when its handle closes.
fn delete_open(file: &std::fs::File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, SetFileInformationByHandle};
    let d = FILE_DISPOSITION_INFO { DeleteFile: true };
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
/// (a file that appeared since the check is kept: `Exists`). No folder is made; the temporary file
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
    rename_in(&tmp.file, &held, &name, overwrite).map_err(|e| if e.kind() == std::io::ErrorKind::AlreadyExists { WriteError::Exists } else { WriteError::Io(e) })?;
    tmp.kept = true;
    drop(tmp);
    drop(held);
    Ok(())
}

/// A file name from outside, for a file made inside a checked folder (`create_new_in`): one name
/// (no `\`, `/`, `:` or characters Windows refuses in names, not `.` or `..`, no trailing dot or
/// space, at most 255 characters), not a bare device name, not a shell file.
pub fn check_new_name(name: &OsStr) -> Result<(), Refusal> {
    let u: Vec<u16> = name.encode_wide().collect();
    if u.contains(&COLON) {
        return Err(Refusal::Stream);
    }
    let bad = |c: u16| c < 32 || "\\/*?\"<>|".encode_utf16().any(|b| b == c);
    if u.is_empty() || u.len() > 255 || u.iter().any(|&c| bad(c)) || u == [DOT] || u == [DOT, DOT] || matches!(u.last(), Some(&c) if c == DOT || c == u16::from(b' ')) {
        return Err(Refusal::NotAPath);
    }
    if bare_device(&u) {
        return Err(Refusal::Device);
    }
    if shell_file(&String::from_utf16_lossy(&u)) {
        return Err(Refusal::ShellFile);
    }
    Ok(())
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
/// the same file (by identity). Size is the caller's to judge (`read_capped`).
///
/// A file another process replaces whole by a move (a run file saved once a second) can vanish
/// for the moment of the move at the look, or be held or deleted by the move between the look and
/// the reopen: then the whole checked open is made again, up to three more times, each one fully
/// checked, and only then refused (`Missing`, or Windows' error).
pub fn open_input(path: &Checked) -> Result<std::fs::File, ReadRefusal> {
    let mut retries = 0;
    loop {
        match open_input_once(path) {
            Ok(file) => return Ok(file),
            Err((_, true)) if retries < 3 => {
                retries += 1;
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            Err((r, _)) => return Err(r),
        }
    }
}

/// One checked open of `open_input`: the refusal, and whether a file being replaced by a move can
/// explain it (worth another try).
fn open_input_once(path: &Checked) -> Result<std::fs::File, (ReadRefusal, bool)> {
    use std::os::windows::io::AsRawHandle;
    // Held by a move under way (sharing violation, a delete pending): another try may see the
    // file that took the name.
    let busy = |e: &std::io::Error| matches!(e.raw_os_error(), Some(5 | 32));
    let full = path.as_path();
    if classify(full) == Err(Refusal::Device) {
        return Err((ReadRefusal::Device, false));
    }
    let itself = match open_checked(full, true) {
        Ok(h) => h,
        // Not there at the look: gone for the moment of a move, possibly (a real miss costs the
        // three short tries, under 50 ms, before `not_found`).
        Err(Opened::Missing) => return Err((ReadRefusal::Missing, true)),
        Err(Opened::Elsewhere) => return Err((ReadRefusal::Elsewhere, false)),
        Err(Opened::Failed(e)) => {
            let again = busy(&e);
            return Err((ReadRefusal::Io(e), again));
        }
    };
    if !itself.on_disk() {
        return Err((ReadRefusal::Device, false));
    }
    let Some((attrs, tag)) = itself.attributes() else { return Err((ReadRefusal::Io(std::io::Error::last_os_error()), false)) };
    if attrs & DIRECTORY != 0 {
        return Err((ReadRefusal::NotAFile, false));
    }
    if attrs & REPARSE != 0 && tag & SURROGATE != 0 {
        return Err((ReadRefusal::Link, false));
    }
    let first = itself.identity();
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
            let e = std::io::Error::last_os_error();
            let again = busy(&e) || missing(&e);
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
        return Err((ReadRefusal::Elsewhere, false));
    }
    if !disk {
        return Err((ReadRefusal::Device, false));
    }
    if first.is_none() {
        return Err((ReadRefusal::NotAFile, false));
    }
    // Never another file (the reopen is of the same one): kept as a last check.
    if first != now {
        return Err((ReadRefusal::NotAFile, true));
    }
    if !file.metadata().map_err(|e| (ReadRefusal::Io(e), false))?.is_file() {
        return Err((ReadRefusal::NotAFile, false));
    }
    Ok(file)
}

/// A file read whole as input (`open_input`), at most `cap` bytes: checked on the open file and
/// while reading, so no more than `cap` and one byte is ever read.
pub fn read_capped(path: &Checked, cap: u64) -> Result<Vec<u8>, ReadRefusal> {
    use std::io::Read;
    let file = open_input(path)?;
    let len = file.metadata().map_err(ReadRefusal::Io)?.len();
    if len > cap {
        return Err(ReadRefusal::TooBig);
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(cap.saturating_add(1)).read_to_end(&mut buf).map_err(ReadRefusal::Io)?;
    if buf.len() as u64 > cap {
        return Err(ReadRefusal::TooBig);
    }
    Ok(buf)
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
