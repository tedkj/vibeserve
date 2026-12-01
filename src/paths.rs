//! The one path validator TFTP and HTTP share, and the file system side behind it.
//!
//! A request names a file under the root folder. `validate` is pure: it splits on `/` and `\`,
//! takes a single leading separator as the root (every TFTP and HTTP client sends one), and
//! refuses everything that is not a plain relative name: drive letters, UNC and `\\?\` forms, `.`
//! and `..`, empty components, `:` anywhere (alternate data streams), DOS device names with any
//! extension (and their superscript-digit forms), trailing dots or spaces, control characters and
//! the characters Windows does not allow in names.
//!
//! Then the file is reached from the root folder's handle one name at a time, each opened as
//! itself relative to the folder above it (`Root::walk`, SERVE-W-1): a junction, symlink or mount
//! point is read, never followed by Windows, and only a target inside the root is walked on, so
//! one that leads out (another drive, `\\host\share`) is refused before anything there is
//! touched. The opened file's own final path (`GetFinalPathNameByHandleW`) must still lie inside
//! the root's, compared component by component without regard to case. Hidden and system files
//! and folders are treated as not there.
//!
//! Writes create new files only: they stream into `<name>.<6 hex>.vstmp` beside the target (the 6
//! hex are the transfer's own id), which is deleted by the system if the app dies (delete on
//! close) and by the app if the transfer fails; on success it is renamed by handle, without
//! replacing anything, and only then kept.

use std::fs::File;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};

/// Per file, at most 4 GiB.
pub const MAX_FILE: u64 = 4 * 1024 * 1024 * 1024;
/// A write never leaves less than 1 GiB free.
pub const MIN_FREE: u64 = 1024 * 1024 * 1024;
/// How often a running write asks for the free space again.
const FREE_CHECK_EVERY: u64 = 16 * 1024 * 1024;
/// A listing shows at most this many entries (and says how many it left out).
pub const MAX_LISTING: usize = 10_000;
/// The longest request taken (UTF-16 units of the joined relative path).
pub const MAX_REQUEST: usize = 4096;

// ---------- the validator (pure) ----------

/// Why a requested path was refused (said in the activity log, never to the client in detail).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    DriveLetter,
    Unc,
    Verbatim,
    DotComponent,
    EmptyComponent,
    Colon,
    Device,
    TrailingDotOrSpace,
    Control,
    BadCharacter,
    TooLong,
}

impl Refused {
    pub fn words(self) -> &'static str {
        match self {
            Refused::DriveLetter => "a drive letter",
            Refused::Unc => "a network path",
            Refused::Verbatim => r"a \\?\ path",
            Refused::DotComponent => "a . or .. step",
            Refused::EmptyComponent => "an empty step (//)",
            Refused::Colon => "a colon (stream or drive)",
            Refused::Device => "a device name (CON, NUL, COM1…)",
            Refused::TrailingDotOrSpace => "a name ending in a dot or space",
            Refused::Control => "a control character",
            Refused::BadCharacter => "a character Windows does not allow in names",
            Refused::TooLong => "too long",
        }
    }
}

/// A request that passed: the names under the root, in order (none: the root itself), and
/// whether it ended in a separator (a folder, for HTTP).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub parts: Vec<String>,
    pub dir: bool,
}

impl Request {
    /// As the logs write it: `/firmware/c9300.bin`.
    pub fn shown(&self) -> String {
        let mut s = String::from("/");
        s.push_str(&self.parts.join("/"));
        if self.dir && !self.parts.is_empty() {
            s.push('/');
        }
        s
    }
}

fn is_sep(c: char) -> bool {
    c == '/' || c == '\\'
}

/// A DOS device name, whatever follows its first dot: CON, PRN, AUX, NUL, COM0-9, LPT0-9 (and the
/// superscript ¹ ² ³ forms), CONIN$, CONOUT$. Spaces before the dot count as nothing ("nul .txt").
pub fn is_device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let up = base.to_uppercase();
    if matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return true;
    }
    let mut cs = up.chars();
    let head: String = cs.by_ref().take(3).collect();
    let rest: Vec<char> = cs.collect();
    (head == "COM" || head == "LPT") && rest.len() == 1 && matches!(rest[0], '0'..='9' | '\u{00B9}' | '\u{00B2}' | '\u{00B3}')
}

/// Check one requested path. Pure: nothing is looked up.
pub fn validate(request: &str) -> Result<Request, Refused> {
    if request.encode_utf16().count() > MAX_REQUEST {
        return Err(Refused::TooLong);
    }
    if request.chars().any(|c| c.is_control()) {
        return Err(Refused::Control);
    }
    let mut s = request;
    let mut chars = s.chars();
    match (chars.next(), chars.next(), chars.next()) {
        // \\?\C:\..., //?/..., \\.\COM1
        (Some(a), Some(b), Some('?' | '.')) if is_sep(a) && is_sep(b) => return Err(Refused::Verbatim),
        (Some(a), Some(b), _) if is_sep(a) && is_sep(b) => return Err(Refused::Unc),
        (Some(a), _, _) if is_sep(a) => s = &s[a.len_utf8()..],
        _ => {}
    }
    if s.is_empty() {
        return Ok(Request { parts: Vec::new(), dir: true });
    }
    let dir = s.ends_with(is_sep);
    let body = if dir { &s[..s.len() - 1] } else { s };
    let mut parts = Vec::new();
    for (i, part) in body.split(is_sep).enumerate() {
        if part.is_empty() {
            return Err(Refused::EmptyComponent);
        }
        if part == "." || part == ".." {
            return Err(Refused::DotComponent);
        }
        if i == 0 && part.len() >= 2 && part.as_bytes()[0].is_ascii_alphabetic() && part.as_bytes()[1] == b':' {
            return Err(Refused::DriveLetter);
        }
        if part.contains(':') {
            return Err(Refused::Colon);
        }
        if part.chars().any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*')) {
            return Err(Refused::BadCharacter);
        }
        if part.ends_with('.') || part.ends_with(' ') {
            return Err(Refused::TrailingDotOrSpace);
        }
        if is_device_name(part) {
            return Err(Refused::Device);
        }
        if part.encode_utf16().count() > 255 {
            return Err(Refused::TooLong);
        }
        parts.push(part.to_string());
    }
    Ok(Request { parts, dir })
}

// ---------- the file system ----------

/// Why an open found nothing to serve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Miss {
    /// Not there, hidden or system (the client is never told which).
    NotFound,
    /// It leads out of the root (a junction, symlink, mount point).
    Outside,
    /// Windows refused (permissions).
    Denied,
    /// Another program holds it.
    Busy,
    Io(String),
}

impl Miss {
    pub fn words(&self) -> String {
        match self {
            Miss::NotFound => "not found".into(),
            Miss::Outside => "refused: leads out of the root".into(),
            Miss::Denied => "access denied by Windows".into(),
            Miss::Busy => "in use by another program".into(),
            Miss::Io(e) => e.clone(),
        }
    }
}

fn miss_of(e: &std::io::Error) -> Miss {
    match e.raw_os_error() {
        Some(2 | 3 | 123 | 161 | 67 | 53) => Miss::NotFound, // file, path, name invalid, bad path, net name, net path
        Some(5) => Miss::Denied,
        Some(32 | 33) => Miss::Busy,
        _ => Miss::Io(e.to_string()),
    }
}

fn wide_of(units: &[u16]) -> Vec<u16> {
    units.iter().copied().chain(std::iter::once(0)).collect()
}

/// `CreateFileW` on exact units; the handle as a File.
fn create(path: &[u16], access: u32, share: u32, disposition: u32, flags: u32) -> std::io::Result<File> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::CreateFileW;
    let w = wide_of(path);
    // SAFETY: a NUL-terminated path; the handle goes to the File, which closes it.
    let h = unsafe { CreateFileW(w.as_ptr(), access, share, std::ptr::null(), disposition, flags, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(h as _) })
}

/// The final path of an open file or folder, `\\?\C:\...` or `\\?\UNC\server\share\...`.
pub fn final_path(f: &File) -> std::io::Result<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_DOS};
    let mut buf = vec![0u16; 1024];
    for _ in 0..3 {
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle() as _, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
        if n == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if n < buf.len() {
            buf.truncate(n);
            return Ok(buf);
        }
        buf = vec![0u16; n + 1];
    }
    Err(std::io::Error::other("the final path kept growing"))
}

/// Two names equal as Windows compares them (ordinal, ignoring case).
pub fn same_name(a: &[u16], b: &[u16]) -> bool {
    use windows_sys::Win32::Globalization::CompareStringOrdinal;
    // SAFETY: two buffers with their lengths.
    unsafe { CompareStringOrdinal(a.as_ptr(), a.len() as i32, b.as_ptr(), b.len() as i32, 1) == 2 }
}

fn components(p: &[u16]) -> Vec<&[u16]> {
    let mut v: Vec<&[u16]> = p.split(|&c| c == b'\\' as u16).collect();
    while v.last().is_some_and(|c| c.is_empty()) {
        v.pop();
    }
    v
}

/// A final path (`\\?\C:\`, `\\?\UNC\server\share`, `\\?\Volume{…}\`) that names a whole
/// volume or a whole network share: never a root (SEC-Serve-1). Pure.
pub fn volume_root(fin: &[u16]) -> bool {
    let s = String::from_utf16_lossy(fin).replace('/', "\\");
    let (unc, rest) = match s.strip_prefix(r"\\?\").or_else(|| s.strip_prefix(r"\\.\")) {
        Some(r) => match r.get(..4) {
            Some(p) if p.eq_ignore_ascii_case(r"UNC\") => (true, &r[4..]),
            _ => (false, r),
        },
        None => match s.strip_prefix(r"\\") {
            Some(r) => (true, r),
            None => (false, s.as_str()),
        },
    };
    let parts: Vec<&str> = rest.split('\\').filter(|c| !c.is_empty()).collect();
    if unc {
        parts.len() <= 2 // \\server\share
    } else if parts.first().is_some_and(|f| f.eq_ignore_ascii_case("GLOBALROOT")) {
        parts.len() <= 3 // \\?\GLOBALROOT\Device\HarddiskVolume3
    } else {
        parts.len() <= 1 // C:, Volume{…}
    }
}

/// The folder is the root of its volume wherever that is mounted (a drive letter, a folder, no
/// letter at all): its path within the volume is `\`.
fn at_volume_root(f: &File) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW, VOLUME_NAME_NONE};
    let mut buf = [0u16; 8];
    // SAFETY: a buffer and its length in units.
    let n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle() as _, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_NONE) } as usize;
    n > 0 && n < buf.len() && buf[..n].iter().all(|&c| c == b'\\' as u16)
}

/// Two final paths name the same folder (component by component, ignoring case).
fn same_path(a: &[u16], b: &[u16]) -> bool {
    inside(a, b) && inside(b, a)
}

/// An open file's or folder's identity: `FILE_ID_INFO` (volume serial, 128-bit id), else the
/// serial and the 64-bit index (FAT); None when it cannot be asked.
fn handle_id(f: &File) -> Option<crate::helper::FileIdent> {
    use windows_sys::Win32::Storage::FileSystem::*;
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // SAFETY: plain structs filled by the calls, their sizes given; our open handle.
    unsafe {
        let mut info: FILE_ID_INFO = std::mem::zeroed();
        if GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 {
            return Some((info.VolumeSerialNumber, info.FileId.Identifier));
        }
        let mut bh: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        (GetFileInformationByHandle(h, &mut bh) != 0).then(|| crate::helper::fallback_id(bh.dwVolumeSerialNumber, bh.nFileIndexHigh, bh.nFileIndexLow))
    }
}

/// The identity of the folder at `units` (exact units, no NUL), None when it cannot be opened.
fn folder_id(units: &[u16]) -> Option<crate::helper::FileIdent> {
    let f = create(units, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS).ok()?;
    handle_id(&f)
}

/// `p` as a final path would spell it when it cannot be opened: absolute, `\\?\C:\…` or
/// `\\?\UNC\server\share\…`.
fn spelled_final(p: &Path) -> Vec<u16> {
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let s = abs.to_string_lossy().replace('/', "\\");
    let s = if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") {
        s
    } else if let Some(unc) = s.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}")
    } else {
        format!(r"\\?\{s}")
    };
    s.encode_utf16().collect()
}

/// How a root relates to a user's profile folder (SEC-Serve-1, RIN1-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holds {
    /// The root is the profile folder.
    Profile,
    /// The profile lies inside the root (`C:\Users`, `D:\Homes`).
    Parent,
}

/// Whether the root (its final path `fin`, its identity `id`) is the profile folder `p` or a
/// folder `p` lies inside. Judged on final paths, and by identity for `p` and every folder above
/// it up to its volume, so no other path to them (a share of this PC, `\\localhost\C$\Users`, a
/// mapped drive to one) is taken for a different folder (RIN1-2).
fn holds_profile(fin: &[u16], id: Option<crate::helper::FileIdent>, p: &Path) -> Option<Holds> {
    use std::os::windows::ffi::OsStrExt;
    let units: Vec<u16> = p.as_os_str().encode_wide().collect();
    let opened = create(&units, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS).ok();
    let pf = opened.as_ref().and_then(|f| final_path(f).ok()).unwrap_or_else(|| spelled_final(p));
    if inside(fin, &pf) {
        return Some(if same_path(fin, &pf) { Holds::Profile } else { Holds::Parent });
    }
    let id = id.filter(|&i| crate::helper::same_id(i, i))?;
    let parts = components(&pf);
    for n in (1..=parts.len()).rev() {
        let above = parts[..n].join(&(b'\\' as u16));
        if volume_root(&above) {
            break; // a whole volume or share is refused already
        }
        let theirs = if n == parts.len() { opened.as_ref().and_then(handle_id) } else { folder_id(&above) };
        if theirs.is_some_and(|t| crate::helper::same_id(t, id)) {
            return Some(if n == parts.len() { Holds::Profile } else { Holds::Parent });
        }
    }
    None
}

/// `inner` is `outer` or lies inside it, component by component, case-insensitively. A prefix of
/// characters is not enough: `C:\root2` is not inside `C:\root`.
pub fn inside(outer: &[u16], inner: &[u16]) -> bool {
    let (o, i) = (components(outer), components(inner));
    o.len() <= i.len() && o.iter().zip(i.iter()).all(|(a, b)| same_name(a, b))
}

const HIDDEN_OR_SYSTEM: u32 = 0x2 | 0x4;
const DIRECTORY: u32 = 0x10;

/// Why a root folder could not be opened (`Root::open_why`); `words` says it as the window does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RootError {
    /// It could not be made (Windows' words).
    NotMade(String),
    NotThere,
    Denied,
    /// It could not be opened otherwise (Windows' words).
    NotOpened(String),
    /// Opened, it could not be read (Windows' words).
    NotRead(String),
    /// A file, not a folder.
    File,
    /// A whole drive or network share (SEC-Serve-1).
    WholeDrive,
    /// A user's profile folder.
    Profile,
    /// A folder that holds a user's profile folder.
    HoldsProfile,
}

impl RootError {
    /// The window's sentence, with the folder as shown.
    pub fn words(&self, shown: &str) -> String {
        match self {
            RootError::NotMade(e) => format!("The root folder {shown} could not be made: {e}"),
            RootError::NotThere => format!("The root folder {shown} is not there."),
            RootError::Denied => format!("Windows refused to open the root folder {shown}."),
            RootError::NotOpened(e) => format!("The root folder {shown} could not be opened: {e}"),
            RootError::NotRead(e) => format!("The root folder {shown} could not be read: {e}"),
            RootError::File => format!("The root {shown} is a file, not a folder."),
            RootError::WholeDrive => format!("VibeServe never shares a whole drive or network share ({shown}): pick a folder in it."),
            RootError::Profile => format!("VibeServe never shares a whole user folder ({shown}): pick a folder in it."),
            RootError::HoldsProfile => format!("VibeServe never shares a folder that holds a user folder ({shown}): pick a folder inside a user folder, or elsewhere."),
        }
    }
}

/// The root folder, held open (read, write and delete shared, so the user can still rename or
/// remove it; its final path follows a rename).
pub struct Root {
    dir: File,
    /// The folder as the user named it (for messages).
    pub shown: PathBuf,
}

const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const SYNCHRONIZE: u32 = 0x0010_0000;
const OPEN_EXISTING: u32 = 3;

impl Root {
    /// Open the root folder, creating it (and its parents) first when `create` is set. It must
    /// be a folder, and neither a whole volume nor any of `profiles` nor a folder that holds one.
    /// Why not, in the window's words (`open_why` says it as a `RootError`).
    pub fn open(path: &Path, create_it: bool, profiles: &[PathBuf]) -> Result<Root, String> {
        Root::open_why(path, create_it, profiles).map_err(|e| e.words(&crate::text::clean_path(path)))
    }

    /// `open`, with why not as a `RootError`: the command line's `status` and `path`
    /// (src/cli.rs) say it as a code, `open` words it for the window.
    pub fn open_why(path: &Path, create_it: bool, profiles: &[PathBuf]) -> Result<Root, RootError> {
        use std::os::windows::ffi::OsStrExt;
        if create_it && let Err(e) = std::fs::create_dir_all(path) {
            return Err(RootError::NotMade(e.to_string()));
        }
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        let dir = create(&units, FILE_READ_ATTRIBUTES | SYNCHRONIZE | 0x1 /* FILE_LIST_DIRECTORY */, SHARE_ALL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS).map_err(|e| match miss_of(&e) {
            Miss::NotFound => RootError::NotThere,
            Miss::Denied => RootError::Denied,
            _ => RootError::NotOpened(e.to_string()),
        })?;
        let info = file_info(&dir).map_err(|e| RootError::NotRead(e.to_string()))?;
        if info.attributes & DIRECTORY == 0 {
            return Err(RootError::File);
        }
        // SEC-Serve-1 (Ted, 2026-10-28): never a whole drive or share, never the profile itself.
        // Judged by where the handle really is (Windows resolves junctions, symlinks, subst
        // drives, 8.3 names, case, `.`, `..` and separators), never by the spelling.
        let fin = final_path(&dir).map_err(|e| RootError::NotRead(e.to_string()))?;
        if volume_root(&fin) || at_volume_root(&dir) {
            return Err(RootError::WholeDrive);
        }
        // Never a user's profile folder, nor a folder one lies inside (`C:\Users`): RIN1-1/2.
        let id = handle_id(&dir);
        for p in profiles {
            match holds_profile(&fin, id, p) {
                Some(Holds::Profile) => return Err(RootError::Profile),
                Some(Holds::Parent) => return Err(RootError::HoldsProfile),
                None => {}
            }
        }
        Ok(Root { dir, shown: path.to_path_buf() })
    }

    /// The root's final path now (it follows a rename of the folder).
    pub fn final_path(&self) -> Result<Vec<u16>, Miss> {
        final_path(&self.dir).map_err(|e| miss_of(&e))
    }

    /// The final path of what the walk opened, checked to lie inside the root (the walk itself
    /// found every step neither hidden nor system).
    fn checked(&self, root: &[u16], f: &File) -> Result<Vec<u16>, Miss> {
        let fin = final_path(f).map_err(|e| miss_of(&e))?;
        if !inside(root, &fin) {
            return Err(Miss::Outside);
        }
        Ok(fin)
    }

    fn target(root: &[u16], parts: &[String]) -> Vec<u16> {
        let mut t = root.to_vec();
        for p in parts {
            if t.last() != Some(&(b'\\' as u16)) {
                t.push(b'\\' as u16);
            }
            t.extend(p.encode_utf16());
        }
        t
    }

    /// SERVE-W-1: the file or folder `parts` names under the root (`root`, its final path), reached
    /// one step at a time, each step opened as itself relative to the folder above it (never a
    /// path from the drive, so Windows follows nothing on the way; a step that is not the last is
    /// opened for its attributes only, so a folder held by another program or one whose listing
    /// is denied is passed through as a whole path was). A link (junction, symbolic link, mount
    /// point) is read, not followed: a target inside the root's own final path is walked, again
    /// from the root, by the same steps; a volume mounted at a folder inside the root (a target
    /// `\??\Volume{..}\` on one of this PC's own disks, which Windows names through that folder)
    /// is walked from that volume's root; any other target (another folder, drive or computer,
    /// `\\host\share`) is `Outside` before anything there is touched, or `NotFound` when it is a
    /// folder of this PC's own disks that is not there (as a dangling link answered before).
    /// Hidden and system steps are not there. The last step, found to be no link, is opened a
    /// second time THROUGH ITS OWN HANDLE without the reparse flag (`access`, `share`, `flags`; a
    /// file by `ReOpenFile`, a folder by an empty name relative to its handle), so a cloud
    /// placeholder or anything else a filter keeps is read the ordinary way and a name swapped for
    /// a link meanwhile is never what is opened. The two handles must name the same file.
    ///
    /// ON A SHARE (a root `\\?\UNC\...`, review round 3): an open "through a handle" goes to the
    /// server by NAME (measured on the loopback share: after the name was swapped for a junction,
    /// the empty-name reopen landed in the junction's target), so there nothing is reopened
    /// without the reparse flag: a folder is served through the very handle that judged it, a file
    /// through a second open of its name AS ITSELF (never followed) that must be no link and the
    /// same file. A junction or a mount point stored on the server names the server's own disks
    /// and is refused at once (`Outside`), never looked for on this PC.
    fn walk(&self, root: &[u16], parts: &[String], access: u32, share: u32, flags: u32) -> Result<File, Miss> {
        let unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
        let remote = root.len() >= unc.len() && same_name(&root[..unc.len()], &unc);
        let sequential = if flags & 0x0800_0000 != 0 { 0x4 /* FILE_SEQUENTIAL_ONLY */ } else { 0 };
        let mut todo: Vec<String> = parts.to_vec();
        // Where the steps start: the root (None), or a volume mounted inside it (its root's handle
        // and final path).
        let mut base: Option<(File, Vec<u16>)> = None;
        let mut links = 0usize;
        'again: loop {
            let base_path = base.as_ref().map_or(root.to_vec(), |b| b.1.clone());
            if todo.is_empty() {
                // The root itself (or the mounted volume's), a folder, shared every way: through
                // its own held handle on this PC; on a share by its final path as itself, which
                // must be no link and the root.
                if !remote {
                    return nt_reopen(base.as_ref().map_or(&self.dir, |b| &b.0), access, SHARE_ALL, 0x1 /* FILE_DIRECTORY_FILE */);
                }
                let f = create(root, access, SHARE_ALL, OPEN_EXISTING, flags | 0x0020_0000 /* open reparse point */).map_err(|e| miss_of(&e))?;
                let (attrs, tag) = attr_tag(&f).map_err(|e| miss_of(&e))?;
                if attrs & REPARSE_POINT != 0 && tag & NAME_SURROGATE != 0 {
                    return Err(Miss::Outside);
                }
                same_file(&self.dir, &f)?;
                return Ok(f);
            }
            let mut cur: Option<File> = None;
            for i in 0..todo.len() {
                let last = i + 1 == todo.len();
                // The look at the last step shares everything too (the second open below carries
                // the sharing asked for).
                let (acc, sh) = if last { (access, SHARE_ALL) } else { (FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL) };
                let parent = cur.as_ref().or(base.as_ref().map(|b| &b.0)).unwrap_or(&self.dir);
                let f = nt_rel(parent, &todo[i], acc, sh, FILE_OPEN_DISPOSITION, 0)?;
                let (attrs, tag) = attr_tag(&f).map_err(|e| miss_of(&e))?;
                if attrs & REPARSE_POINT != 0 && tag & NAME_SURROGATE != 0 {
                    links += 1;
                    if links > MAX_LINKS {
                        return Err(Miss::Outside);
                    }
                    let here = Self::target(&base_path, &todo[..i]);
                    let rest = todo[i + 1..].to_vec();
                    match link_target(&f, &here) {
                        // A junction or mount point on a share names the server's own disks.
                        _ if remote && tag == MOUNT_POINT => return Err(Miss::Outside),
                        Some(Target::Path(t)) if inside(root, &t) => {
                            let mut next = under(root, &t)?;
                            next.extend(rest);
                            todo = next;
                            base = None;
                        }
                        // Never looked for on this PC when the link is a server's.
                        Some(Target::Path(_)) | Some(Target::Volume(_)) if remote => return Err(Miss::Outside),
                        Some(Target::Path(t)) => {
                            // Another spelling of a place inside the root (an 8.3 name): judged by
                            // where it really is, each step looked at as itself.
                            let mut next = outside_or_inside(root, &t)?;
                            next.extend(rest);
                            todo = next;
                            base = None;
                        }
                        Some(Target::Volume(v)) => {
                            // The mount folder itself is judged as a whole path judged it.
                            if attrs & HIDDEN_OR_SYSTEM != 0 {
                                return Err(Miss::NotFound);
                            }
                            base = Some(mounted_inside(root, &v)?);
                            todo = rest;
                        }
                        None => return Err(Miss::Outside),
                    }
                    continue 'again;
                }
                if attrs & HIDDEN_OR_SYSTEM != 0 || (!last && attrs & DIRECTORY == 0) {
                    return Err(Miss::NotFound);
                }
                if last {
                    TEST_BEFORE_SECOND_OPEN.with(|c| {
                        if let Some(hook) = c.borrow_mut().as_mut() {
                            hook();
                        }
                    });
                    let dir = attrs & DIRECTORY != 0;
                    let again = match (remote, dir) {
                        // Through its own handle, no name: a folder by an empty name relative to
                        // it, shared every way (a listing kept open never stands in an upload's
                        // way); a file by `ReOpenFile`.
                        (false, true) => nt_reopen(&f, access, SHARE_ALL, 0x1 /* FILE_DIRECTORY_FILE */)?,
                        (false, false) => reopen(&f, access, share, flags).ok_or_else(|| miss_of(&std::io::Error::last_os_error()))?,
                        // On a share: the folder handle that judged it.
                        (true, true) => return Ok(f),
                        // On a share: its name again, as itself, with the sharing asked for.
                        (true, false) => {
                            let g = nt_rel(parent, &todo[i], access, share, FILE_OPEN_DISPOSITION, FILE_NON_DIRECTORY | sequential)?;
                            let (a, t) = attr_tag(&g).map_err(|e| miss_of(&e))?;
                            if a & REPARSE_POINT != 0 && t & NAME_SURROGATE != 0 {
                                return Err(Miss::Io("it changed while it was opened".into()));
                            }
                            g
                        }
                    };
                    same_file(&f, &again)?;
                    return Ok(again);
                }
                cur = Some(f);
            }
            unreachable!("the last step returns or starts again");
        }
    }

    /// Open what `req` names for reading: a file (with its size and time) or a folder.
    pub fn open_read(&self, req: &Request) -> Result<Found, Miss> {
        let root = self.final_path()?;
        let f = self.walk(&root, &req.parts, GENERIC_READ, 0x1 | 0x4 /* read, delete */, FILE_FLAG_BACKUP_SEMANTICS | 0x0800_0000 /* sequential */)?;
        let fin = self.checked(&root, &f)?;
        let info = file_info(&f).map_err(|e| miss_of(&e))?;
        if info.attributes & DIRECTORY != 0 {
            return Ok(Found::Dir(Folder { path: fin, at_root: req.parts.is_empty(), dir: f }));
        }
        Ok(Found::File(Opened { file: f, size: info.size, modified: info.modified }))
    }

    /// Start a new file at `req` (create-new: an existing name is refused). `size` is the
    /// announced size when the client gave one (TFTP tsize, HTTP Content-Length).
    pub fn create_upload(&self, req: &Request, size: Option<u64>, limits: Limits) -> Result<Upload, WriteError> {
        let Some((name, folder)) = req.parts.split_last() else { return Err(WriteError::NotAFile) };
        if req.dir {
            return Err(WriteError::NotAFile);
        }
        // IN-VibeServe-1: a name that hides characters (a bidi override faking the extension)
        // is never made.
        if req.parts.iter().any(|p| p.chars().any(crate::text::invisible)) {
            return Err(WriteError::Invisible);
        }
        // SNA3: nothing Explorer acts on just by showing the folder.
        if explorer_acts_on(name) {
            return Err(WriteError::ExplorerActs);
        }
        if let Some(n) = size
            && n > limits.max_file {
                return Err(WriteError::TooBig);
            }
        let root = self.final_path().map_err(WriteError::Miss)?;
        let parent = self.walk(&root, folder, FILE_READ_ATTRIBUTES | SYNCHRONIZE | 0x1 | 0x2 | 0x4 /* list, add file, add subdir */, SHARE_ALL, FILE_FLAG_BACKUP_SEMANTICS).map_err(WriteError::Miss)?;
        let parent_fin = self.checked(&root, &parent).map_err(WriteError::Miss)?;
        if file_info(&parent).map_err(|e| WriteError::Miss(miss_of(&e)))?.attributes & DIRECTORY == 0 {
            return Err(WriteError::Miss(Miss::NotFound));
        }
        // Anything at the name, looked at as itself through the held folder.
        if nt_rel(&parent, name, FILE_READ_ATTRIBUTES, SHARE_ALL, FILE_OPEN_DISPOSITION, 0).is_ok() {
            return Err(WriteError::Exists);
        }
        let free = free_space_of(&parent).ok_or(WriteError::Miss(Miss::Io("the free space could not be read".into())))?;
        if free < limits.min_free || free - limits.min_free < size.unwrap_or(0) {
            return Err(WriteError::DiskFull);
        }
        // The temp name: the target's name, the transfer's own 6 hex, ".vstmp".
        let mut id = [0u8; 3];
        crate::host::random_bytes(&mut id);
        let tag: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let temp_name = format!("{name}.{tag}.vstmp");
        if temp_name.encode_utf16().count() > 255 {
            return Err(WriteError::Miss(Miss::Io("the name is too long for a temporary file beside it".into())));
        }
        // On a local NTFS or ReFS volume the system deletes the temp when its handle closes,
        // however the app ends (delete on close, cleared on success); elsewhere (FAT, exFAT,
        // shares) clearing it may not be offered, so the app deletes it by handle itself.
        let on_close = local_ntfs(&parent, &parent_fin);
        // Two handles to the one new file, together shared with nobody (nobody reads it
        // half-written, renames or deletes it): the bytes go through one with write access that
        // lets only delete access in, rename and delete go through the other, with delete access
        // only, which lets only the first one's writes in. One handle could not do both: while a
        // handle with delete access is open, NTFS lets no other stream of the file be opened, and
        // the Mark of the Web is one (SNA3), written between the two opens.
        // Made new inside the held folder, by its handle: on this PC's volumes never a path again;
        // on a share the redirector sends the folder's path with the name, so it is proved below
        // (`Upload::proved`) before a byte is written, as are the mark and the second handle.
        let file = nt_rel(&parent, &temp_name, 0x4000_0000 /* GENERIC_WRITE */ | FILE_READ_ATTRIBUTES, 0x4 /* share delete */, FILE_CREATE_DISPOSITION, FILE_NON_DIRECTORY).map_err(WriteError::Miss)?;
        // SNA3: marked before a byte comes; a mark that failed takes the temp with it (the
        // Upload's Drop, below).
        let marked = mark_from_elsewhere(&temp_name, &parent);
        let Some(del) = reopen(&file, 0x0001_0000 /* DELETE */ | FILE_READ_ATTRIBUTES | SYNCHRONIZE, 0x2 /* share write */, if on_close { FILE_FLAG_DELETE_ON_CLOSE } else { 0 }) else {
            let e = std::io::Error::last_os_error();
            // No handle that can delete it: opened again as itself inside the held folder, by
            // the name only this handle holds open, and deleted by that handle.
            if let Ok(d) = nt_rel(&parent, &temp_name, 0x0001_0000 /* DELETE */ | FILE_READ_ATTRIBUTES, SHARE_ALL, FILE_OPEN_DISPOSITION, FILE_NON_DIRECTORY) {
                let _ = delete_by_handle(&d);
            }
            drop(file);
            return Err(WriteError::Miss(miss_of(&e)));
        };
        let up = Upload { file: Some(file), del: Some(del), parent: Some(parent), name: name.clone(), temp_name, on_close, written: 0, checked_at: 0, limits, parent_path: parent_fin };
        marked?;
        // On a share every name above went to the server as a PATH (measured: with the held folder
        // renamed away and a junction put at its name, the temp was made in the junction's
        // target): before a byte is written the temp must be where it was asked for, and both
        // handles the one file; else the upload is refused, and dropping it deletes what `del`
        // holds through its own handle (a stray only `file` holds, with no right to delete,
        // stays: review round 4).
        up.proved()?;
        Ok(up)
    }
}

/// The upload's temp, held as `file` (its bytes) and `del` (its rename and delete): `file`'s final
/// path is `folder\temp_name` (component by component, no case) and `del` is the same file; else
/// "it changed while it was opened" (a name that went to the server as a path landed elsewhere).
fn temp_proved(file: &File, del: &File, folder: &[u16], temp_name: &str) -> Result<(), WriteError> {
    let mut want = folder.to_vec();
    if want.last() != Some(&(b'\\' as u16)) {
        want.push(b'\\' as u16);
    }
    want.extend(temp_name.encode_utf16());
    for h in [file, del] {
        let here = final_path(h).map_err(|e| WriteError::Miss(miss_of(&e)))?;
        if !same_path(&here, &want) {
            return Err(WriteError::Miss(Miss::Io("it changed while it was opened".into())));
        }
    }
    same_file(file, del).map_err(WriteError::Miss)
}

/// A final path on a share (`\\?\UNC\...`).
fn on_share(p: &[u16]) -> bool {
    let unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    p.len() >= unc.len() && same_name(&p[..unc.len()], &unc)
}

/// `ReOpenFile`: the same file again with other access, never another file of its name.
fn reopen(f: &File, access: u32, share: u32, flags: u32) -> Option<File> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::ReOpenFile;
    // SAFETY: our open handle; the new one goes to the File, which closes it.
    let h = unsafe { ReOpenFile(f.as_raw_handle() as _, access, share, flags) };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return None;
    }
    Some(unsafe { File::from_raw_handle(h as _) })
}

/// How many links one request may pass through (`Root::walk`; Windows itself gives up at 63).
const MAX_LINKS: usize = 32;
const REPARSE_POINT: u32 = 0x400;
/// A reparse tag that names another place (junction, symbolic link, mount point).
const NAME_SURROGATE: u32 = 0x2000_0000;
/// IO_REPARSE_TAG_MOUNT_POINT: a junction or a volume's mount point.
const MOUNT_POINT: u32 = 0xA000_0003;

/// The two handles name the same file (volume serial and file id), where both can say;
/// "it changed while it was opened" otherwise.
fn same_file(a: &File, b: &File) -> Result<(), Miss> {
    let known = |i: crate::helper::FileIdent| crate::helper::same_id(i, i);
    match (handle_id(a).filter(|&i| known(i)), handle_id(b).filter(|&i| known(i))) {
        (Some(x), Some(y)) if !crate::helper::same_id(x, y) => Err(Miss::Io("it changed while it was opened".into())),
        _ => Ok(()),
    }
}

thread_local! {
    /// A test's hook, run in `Root::walk` between the judgement of the last step and its second
    /// open (a name swapped right there). Never set outside the tests; not behind `cfg(test)` so
    /// the shipped code is the code tested.
    pub(crate) static TEST_BEFORE_SECOND_OPEN: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
}
/// NtCreateFile's FILE_OPEN (never made) and FILE_CREATE (made new, nothing replaced).
const FILE_OPEN_DISPOSITION: u32 = 1;
const FILE_CREATE_DISPOSITION: u32 = 2;
const FILE_NON_DIRECTORY: u32 = 0x40;

/// One name opened (FILE_OPEN) or made (FILE_CREATE) inside the folder `dir` holds, by that handle
/// (`NtCreateFile` with RootDirectory: never a path from the drive again), as itself
/// (FILE_OPEN_REPARSE_POINT: a link of that name is opened, never followed), for backup intent as
/// `FILE_FLAG_BACKUP_SEMANTICS` asks (a folder opens too), with `options` added. The name is one
/// the validator passed (or that name with a `:stream`); it never holds a separator. An 8.3 alias
/// opens its entry, as a path did. ON A SHARE the redirector sends the folder's PATH with the name
/// (measured, review round 4): a held folder renamed on the server and a junction put at its name
/// sends the open into the junction's target. The walk opens every step as itself there (a link
/// met is refused, never followed); an upload proves where its temp landed (`temp_proved`).
fn nt_rel(dir: &File, name: &str, access: u32, share: u32, disposition: u32, options: u32) -> Result<File, Miss> {
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.is_empty() || units.len() > 512 || units.iter().any(|&c| c == b'\\' as u16 || c == b'/' as u16) {
        return Err(Miss::NotFound);
    }
    nt_call(dir, &units, access, share, disposition, options | windows_sys::Wdk::Storage::FileSystem::FILE_OPEN_REPARSE_POINT)
}

/// The object `f` holds opened again THROUGH ITS HANDLE (`NtCreateFile` with RootDirectory = `f`
/// and an empty name: no name is looked up, so a name swapped for a link meanwhile is never what
/// is opened; measured on this PC's volumes), WITHOUT the reparse flag (a filter that keeps the
/// object hands it over the ordinary way), with `options` (FILE_DIRECTORY_FILE for a folder).
/// Over SMB the redirector sends the NAME again (measured): `Root::walk` never calls this there.
fn nt_reopen(f: &File, access: u32, share: u32, options: u32) -> Result<File, Miss> {
    nt_call(f, &[], access, share, FILE_OPEN_DISPOSITION, options)
}

/// The one `NtCreateFile` behind `nt_rel` and `nt_reopen`: `units` relative to `dir`, with exactly
/// `options` plus synchronous I/O and backup intent.
fn nt_call(dir: &File, units: &[u16], access: u32, share: u32, disposition: u32, options: u32) -> Result<File, Miss> {
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN_FOR_BACKUP_INTENT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile};
    use windows_sys::Win32::Foundation::{OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, UNICODE_STRING};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    let bytes = (units.len() * 2) as u16;
    let us = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: if units.is_empty() { std::ptr::null_mut() } else { units.as_ptr() as *mut u16 } };
    let oa = OBJECT_ATTRIBUTES { Length: size_of::<OBJECT_ATTRIBUTES>() as u32, RootDirectory: dir.as_raw_handle() as _, ObjectName: &us, Attributes: OBJ_CASE_INSENSITIVE, SecurityDescriptor: std::ptr::null(), SecurityQualityOfService: std::ptr::null() };
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: windows_sys::Win32::Foundation::HANDLE = std::ptr::null_mut();
    let opts = options | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_FOR_BACKUP_INTENT;
    // SAFETY: the name and attributes live across the call; the handle goes to the File below.
    let status = unsafe { NtCreateFile(&mut h, access | SYNCHRONIZE, &oa, &mut io, std::ptr::null(), 0x80 /* normal */, share, disposition, opts, std::ptr::null(), 0) };
    if status < 0 {
        // SAFETY: a plain conversion of a status code.
        let code = unsafe { RtlNtStatusToDosError(status) };
        return Err(miss_of(&std::io::Error::from_raw_os_error(code as i32)));
    }
    // SAFETY: a handle NtCreateFile just made, owned from here by the File.
    Ok(unsafe { File::from_raw_handle(h as _) })
}

thread_local! {
    /// A test's stand-in for a volume that answers no attribute-and-tag query (FAT, exFAT: error
    /// 87). Never set outside the tests; not behind `cfg(test)` so the shipped code is the code
    /// tested.
    pub(crate) static TEST_NO_TAG_QUERY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// An open item's attributes and reparse tag (one `FileAttributeTagInfo` query). FAT and exFAT
/// answer that query with error 87 (some servers with 1 or 50): there the attributes come from
/// `FileBasicInfo` and the tag is 0 (such a volume holds no reparse point).
fn attr_tag(f: &File) -> std::io::Result<(u32, u32)> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, FILE_BASIC_INFO, FileAttributeTagInfo, FileBasicInfo, GetFileInformationByHandleEx};
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // SAFETY: plain data, filled by the call.
    let mut t: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    // The seam is read first, the call's own error right after the call (nothing in between).
    let e = if TEST_NO_TAG_QUERY.with(|c| c.get()) {
        std::io::Error::from_raw_os_error(87)
    } else {
        // SAFETY: our open handle and a buffer of the size given.
        if unsafe { GetFileInformationByHandleEx(h, FileAttributeTagInfo, (&mut t as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } != 0 {
            return Ok((t.FileAttributes, if t.FileAttributes & REPARSE_POINT != 0 { t.ReparseTag } else { 0 }));
        }
        std::io::Error::last_os_error()
    };
    if !matches!(e.raw_os_error(), Some(87 | 1 | 50)) {
        return Err(e);
    }
    // SAFETY: plain data, filled by the call.
    let mut b: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: our open handle and a buffer of the size given.
    if unsafe { GetFileInformationByHandleEx(h, FileBasicInfo, (&mut b as *mut FILE_BASIC_INFO).cast(), size_of::<FILE_BASIC_INFO>() as u32) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    // No tag known: a reparse bit here (a volume that should hold none) counts as a link of an
    // unknown kind, never walked.
    Ok((b.FileAttributes, if b.FileAttributes & REPARSE_POINT != 0 { NAME_SURROGATE } else { 0 }))
}

/// Where a link points (`link_target`, `parse_reparse`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A drive or share path as a final path spells it (`\\?\C:\x`, `\\?\UNC\host\share\x`).
    Path(Vec<u16>),
    /// The root of a volume by its GUID (`\\?\Volume{...}\`): a mount point.
    Volume(Vec<u16>),
}

/// Where the link held open as itself (`f`) points (`parse_reparse`); `here` is the folder the
/// link is in. None for a link of another kind or a target that cannot be read: never walked.
fn link_target(f: &File, here: &[u16]) -> Option<Target> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
    let mut buf = vec![0u8; 16 * 1024];
    let mut got = 0u32;
    // SAFETY: our open handle, no input, an output buffer of the length given.
    let ok = unsafe { DeviceIoControl(f.as_raw_handle() as _, FSCTL_GET_REPARSE_POINT, std::ptr::null(), 0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut got, std::ptr::null_mut()) } != 0;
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
pub fn parse_reparse(buf: &[u8], here: &[u16]) -> Option<Target> {
    let u16_at = |o: usize| buf.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]]));
    let u32_at = |o: usize| buf.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
    let (names, relative) = match u32_at(0)? {
        0xA000_0003 => (16, false),                // a junction or mount point
        0xA000_000C => (20, u32_at(16)? & 1 != 0), // a symbolic link (SYMLINK_FLAG_RELATIVE)
        _ => return None,
    };
    let (off, len) = (usize::from(u16_at(8)?), usize::from(u16_at(10)?));
    let raw = buf.get(names..)?.get(off..off.checked_add(len)?)?;
    let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    resolve_target(&units, relative, here)
}

/// The local block devices a mounted volume may be (the shared guard's own list, by the start of
/// the device name `QueryDosDeviceW` gives): hard disk volumes, CD and DVD drives, floppies,
/// VeraCrypt volumes, ImDisk disks. Anything else (a network redirector, a user-mode file system,
/// an unknown device) is not this PC's own disk.
const LOCAL_DEVICES: &[&str] = &[r"\Device\Harddisk", r"\Device\CdRom", r"\Device\Floppy", r"\Device\VeraCryptVolume", r"\Device\ImDisk"];

/// A device name (`\Device\HarddiskVolume3`) that is one of this PC's own disks. Pure.
pub fn local_device(dev: &[u16]) -> bool {
    let d = String::from_utf16_lossy(dev);
    LOCAL_DEVICES.iter().any(|p| d.len() >= p.len() && d[..p.len()].eq_ignore_ascii_case(p))
}

/// The device behind a DOS device name (`C:`, `Volume{...}`), as `QueryDosDeviceW` gives it.
fn dos_device(name: &str) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let w: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut buf = vec![0u16; 4096];
    // SAFETY: a NUL-terminated name and a buffer of the length given.
    let n = unsafe { QueryDosDeviceW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(n);
    buf.truncate(end);
    Some(buf)
}

/// A volume mounted at a folder inside the root (`v`: `\\?\Volume{...}\`): one of this PC's own
/// disks, opened at its root (a volume, never a share), and named by Windows through a folder
/// inside the root (its final path; a volume with a drive letter is named by the letter, so it is
/// not served this way, as before). Its root's handle and final path; else `Outside`.
fn mounted_inside(root: &[u16], v: &[u16]) -> Result<(File, Vec<u16>), Miss> {
    let s = String::from_utf16_lossy(v);
    let name = s.strip_prefix(r"\\?\").map(|r| r.trim_end_matches('\\')).ok_or(Miss::Outside)?;
    if !dos_device(name).is_some_and(|d| local_device(&d)) {
        return Err(Miss::Outside);
    }
    let vh = create(v, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS).map_err(|_| Miss::Outside)?;
    let fin = final_path(&vh).map_err(|_| Miss::Outside)?;
    if !inside(root, &fin) {
        return Err(Miss::Outside);
    }
    Ok((vh, fin))
}

/// A link's target outside the root, answered without following anything: on one of this PC's
/// own disks (`\\?\X:\...`, its drive a local device) each step is looked at as itself from the
/// drive's root, and a step that is not there is `NotFound` (a dangling link, as before); anything
/// else (it is there, a link on the way, another computer, an answer that is no "not there") is
/// `Outside`. A target that is there, reached with no link on the way, and whose real final path
/// lies inside the root (an 8.3 spelling of a folder in it, review round 3) is the names below the
/// root to walk on (`Ok`). Called only for a root on this PC: a server's link is never looked for
/// here.
fn outside_or_inside(root: &[u16], t: &[u16]) -> Result<Vec<String>, Miss> {
    let s = String::from_utf16_lossy(t);
    let Some(rest) = s.strip_prefix(r"\\?\") else { return Err(Miss::Outside) };
    let b = rest.as_bytes();
    if !(b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && dos_device(&rest[..2]).is_some_and(|d| local_device(&d))) {
        return Err(Miss::Outside);
    }
    let drive: Vec<u16> = format!(r"\\?\{}\", &rest[..2]).encode_utf16().collect();
    let Ok(mut cur) = create(&drive, FILE_READ_ATTRIBUTES | SYNCHRONIZE, SHARE_ALL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS) else { return Err(Miss::Outside) };
    for name in rest[2..].split('\\').filter(|n| !n.is_empty()) {
        match nt_rel(&cur, name, FILE_READ_ATTRIBUTES, SHARE_ALL, FILE_OPEN_DISPOSITION, 0) {
            Err(Miss::NotFound) => return Err(Miss::NotFound),
            Err(_) => return Err(Miss::Outside),
            Ok(f) => match attr_tag(&f) {
                Ok((a, tag)) if !(a & REPARSE_POINT != 0 && tag & NAME_SURROGATE != 0) => cur = f,
                _ => return Err(Miss::Outside),
            },
        }
    }
    // There, and no link on the way: where it really is.
    match final_path(&cur) {
        Ok(fin) if inside(root, &fin) => under(root, &fin),
        _ => Err(Miss::Outside),
    }
}

/// A link's substitute name as a final path spells it, its `.` and `..` steps taken out: an
/// absolute one (`\??\C:\x`, `\??\UNC\host\share\x`) with `\\?\` for `\??\`, a volume's root by
/// its GUID (`\??\Volume{...}\`, a mount point) as `Target::Volume`; a relative symbolic link's
/// joined to `here` (the folder it is in). None for anything else (a name relative to a drive's
/// root or current folder, `/` in it, an empty step, `..` past the drive or share, a folder below
/// a volume's GUID, another object namespace): never walked. Pure.
pub fn resolve_target(raw: &[u16], relative: bool, here: &[u16]) -> Option<Target> {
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
    let lettered = first.len() == 2 && first.as_bytes()[0].is_ascii_alphabetic() && first.as_bytes()[1] == b':';
    let unc = first.eq_ignore_ascii_case("UNC") && out.len() >= 3;
    let fb = first.as_bytes();
    let volume = !relative
        && out.len() == 1
        && fb.len() == 44
        && fb[..7].eq_ignore_ascii_case(b"Volume{")
        && fb[43] == b'}'
        && fb[7..43].iter().all(|&c| c == b'-' || c.is_ascii_hexdigit());
    if volume {
        return Some(Target::Volume(format!(r"\\?\{first}\").encode_utf16().collect()));
    }
    if !lettered && !unc {
        return None;
    }
    Some(Target::Path(format!(r"\\?\{}", out.join("\\")).encode_utf16().collect()))
}

/// The names of `target` below `root` (both final paths), each one the validator passes; a target
/// that is not inside the root (another folder, drive or computer) is `Outside`, the root itself
/// no names.
fn under(root: &[u16], target: &[u16]) -> Result<Vec<String>, Miss> {
    if !inside(root, target) {
        return Err(Miss::Outside);
    }
    let skip = components(root).len();
    components(target)[skip..]
        .iter()
        .map(|c| match String::from_utf16(c) {
            Ok(n) if validate(&n).is_ok_and(|r| r.parts.len() == 1 && !r.dir) => Ok(n),
            _ => Err(Miss::NotFound),
        })
        .collect()
}

/// What an uploader is told when the name is one Explorer acts on (SNA3).
pub const EXPLORER_ACTS: &str = "VibeServe doesn't take shortcuts, .url, .website, .pif, .scf, .library-ms, .searchConnector-ms or desktop.ini files: Windows acts on them just by showing the folder they are in.\n";

/// SNA3: names Windows Explorer acts on just by showing their folder: it reads them for an icon,
/// a location or the folder's look, and can reach out to another computer while doing it (and
/// send it the user's Windows sign-in hash). `.website` and `.pif` are shortcut types too, whose
/// icon location Explorer reads like a `.url`'s (rev-wave2 RW2). Upper-cased as Windows compares
/// names, so `ſ` counts as `s`. Pure.
pub fn explorer_acts_on(name: &str) -> bool {
    let n = name.to_uppercase();
    n == "DESKTOP.INI" || [".LNK", ".URL", ".WEBSITE", ".PIF", ".SCF", ".LIBRARY-MS", ".SEARCHCONNECTOR-MS"].iter().any(|e| n.ends_with(e))
}

/// The Mark of the Web: the Internet zone, as a browser marks a download.
const ZONE_MARK: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// SNA3: mark a new upload (its temp file, before the rename, which keeps the stream) as coming
/// from another computer: a `Zone.Identifier` stream with ZoneId=3, so SmartScreen, Office's
/// Protected View and Windows' "open file" warning treat it as they treat a download. A volume
/// without named streams (FAT, exFAT) cannot hold the mark: there the file is taken unmarked, as a
/// browser's download is. Anywhere else a mark that cannot be written refuses the upload.
fn mark_from_elsewhere(temp_name: &str, parent: &File) -> Result<(), WriteError> {
    use std::io::Write;
    // The stream, made new inside the held folder by its handle.
    let written = nt_rel(parent, &format!("{temp_name}:Zone.Identifier"), 0x4000_0000 /* GENERIC_WRITE */, 0, FILE_CREATE_DISPOSITION, FILE_NON_DIRECTORY)
        .map_err(|m| std::io::Error::other(m.words()))
        .and_then(|mut f| f.write_all(ZONE_MARK));
    match written {
        Ok(()) => Ok(()),
        Err(_) if !named_streams(parent) => Ok(()),
        Err(e) => Err(WriteError::Miss(Miss::Io(format!("the file could not be marked as coming from another computer ({e})")))),
    }
}

/// Whether the volume of this folder keeps named streams. A volume that cannot be asked counts as
/// one that does: then a mark that failed refuses the upload.
fn named_streams(dir: &File) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
    const FILE_NAMED_STREAMS: u32 = 0x0004_0000;
    let mut flags = 0u32;
    // SAFETY: our handle and one out value; no names asked for.
    let ok = unsafe { GetVolumeInformationByHandleW(dir.as_raw_handle() as _, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut flags, std::ptr::null_mut(), 0) } != 0;
    !ok || flags & FILE_NAMED_STREAMS != 0
}

/// What a read found.
pub enum Found {
    File(Opened),
    Dir(Folder),
}

pub struct Opened {
    pub file: File,
    pub size: u64,
    /// FILETIME (100 ns since 1601, UTC).
    pub modified: u64,
}

pub struct Folder {
    /// Its final path.
    pub path: Vec<u16>,
    pub at_root: bool,
    /// The folder as the walk opened it: `list` reads it through this handle, never by path.
    dir: File,
}

/// One entry of a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub dir: bool,
    pub size: u64,
    pub modified: u64,
}

/// A folder's entries: no hidden or system ones, none the validator would refuse (they could not
/// be fetched), at most `MAX_LISTING` (the second value counts the rest). Folders first, then by
/// name (ordinal, ignoring case, then exact: a total order). Read through the folder's own handle
/// (`FileFullDirectoryInfo`, from the start), never by its path again.
pub fn list(folder: &Folder) -> Result<(Vec<Entry>, usize), Miss> {
    use windows_sys::Win32::Storage::FileSystem::{FileFullDirectoryInfo, FileFullDirectoryRestartInfo, GetFileInformationByHandleEx};
    let mut buf = vec![0u64; 8 * 1024]; // 64 KiB, 8-aligned as the entries are
    let mut out = Vec::new();
    let mut more = 0usize;
    let mut class = FileFullDirectoryRestartInfo;
    loop {
        // SAFETY: our open handle and a buffer of the size given.
        let ok = unsafe { GetFileInformationByHandleEx(folder.dir.as_raw_handle() as _, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32) } != 0;
        if !ok {
            let e = std::io::Error::last_os_error();
            match e.raw_os_error() {
                // No more entries; none at all.
                Some(18) => break,
                Some(2) if class == FileFullDirectoryRestartInfo => break,
                _ => return Err(miss_of(&e)),
            }
        }
        class = FileFullDirectoryInfo;
        // SAFETY: the buffer's own bytes, as long as it is.
        let bytes: &[u8] = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len() * 8) };
        // FILE_FULL_DIR_INFO: next entry's offset, index, four times, end of file, allocation,
        // attributes, the name's length in bytes, EA size, the name.
        let u32_at = |o: usize| bytes.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]));
        let u64_at = |o: usize| bytes.get(o..o + 8).map(|x| u64::from_le_bytes([x[0], x[1], x[2], x[3], x[4], x[5], x[6], x[7]]));
        let mut at = 0usize;
        while let (Some(next), Some(attrs), Some(nlen), Some(written), Some(size)) = (u32_at(at), u32_at(at + 56), u32_at(at + 60), u64_at(at + 24), u64_at(at + 40)) {
            let Some(raw) = bytes.get(at + 68..at + 68 + nlen as usize) else { break };
            let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            // A name that is not Unicode (a lone surrogate) cannot be asked for in a URL or TFTP
            // request: it is left out like the refused ones.
            if let Ok(name) = String::from_utf16(&units)
                && name != "."
                && name != ".."
                && attrs & HIDDEN_OR_SYSTEM == 0
                && validate(&name).is_ok_and(|r| r.parts.len() == 1)
            {
                if out.len() < MAX_LISTING {
                    out.push(Entry { name, dir: attrs & DIRECTORY != 0, size, modified: written });
                } else {
                    more += 1;
                }
            }
            if next == 0 {
                break;
            }
            at += next as usize;
        }
    }
    sort_entries(&mut out);
    Ok((out, more))
}

/// Folders first, then names ordinal ignoring case, then exact (a total order: the sort can
/// never panic on odd names).
pub fn sort_entries(v: &mut [Entry]) {
    v.sort_by(|a, b| {
        b.dir.cmp(&a.dir).then_with(|| {
            let (x, y): (Vec<u16>, Vec<u16>) = (a.name.to_lowercase().encode_utf16().collect(), b.name.to_lowercase().encode_utf16().collect());
            x.cmp(&y).then_with(|| a.name.cmp(&b.name))
        })
    });
}

struct Info {
    attributes: u32,
    size: u64,
    modified: u64,
}

fn file_info(f: &File) -> std::io::Result<Info> {
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    // SAFETY: zeroed is valid for the struct the call fills.
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut i) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Info {
        attributes: i.dwFileAttributes,
        size: ((i.nFileSizeHigh as u64) << 32) | i.nFileSizeLow as u64,
        modified: ((i.ftLastWriteTime.dwHighDateTime as u64) << 32) | i.ftLastWriteTime.dwLowDateTime as u64,
    })
}

/// Free bytes available to this user on the volume holding `path` (a final path).
pub fn free_space(path: &[u16]) -> Option<u64> {
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let mut dir = path.to_vec();
    if dir.last() != Some(&(b'\\' as u16)) {
        dir.push(b'\\' as u16);
    }
    let w = wide_of(&dir);
    let mut free = 0u64;
    // SAFETY: a NUL-terminated folder path and one out value.
    (unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) } != 0).then_some(free)
}

/// FILE_FS_FULL_SIZE_INFORMATION (the WDK's layout).
#[repr(C)]
struct FsFullSize {
    total_units: i64,
    caller_available_units: i64,
    actual_available_units: i64,
    sectors_per_unit: u32,
    bytes_per_sector: u32,
}

/// Free bytes available to this user on the volume of the folder `dir` holds, asked through that
/// handle (`NtQueryVolumeInformationFile`, FileFsFullSizeInformation: the caller's share, quotas
/// counted, as `GetDiskFreeSpaceExW` gives it), never by a path (review round 3).
pub fn free_space_of(dir: &File) -> Option<u64> {
    use windows_sys::Wdk::Storage::FileSystem::{FileFsFullSizeInformation, NtQueryVolumeInformationFile};
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
    // SAFETY: plain data, filled by the call.
    let mut io: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut s = FsFullSize { total_units: 0, caller_available_units: 0, actual_available_units: 0, sectors_per_unit: 0, bytes_per_sector: 0 };
    // SAFETY: our open handle and a struct of the size given.
    let status = unsafe { NtQueryVolumeInformationFile(dir.as_raw_handle() as _, &mut io, (&mut s as *mut FsFullSize).cast(), size_of::<FsFullSize>() as u32, FileFsFullSizeInformation) };
    (status >= 0 && s.caller_available_units >= 0).then(|| (s.caller_available_units as u64).saturating_mul(u64::from(s.sectors_per_unit)).saturating_mul(u64::from(s.bytes_per_sector)))
}

const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;

/// Clear the delete-on-close a temp file was opened with (FileDispositionInfoEx): it then
/// survives its handle. False when the file system does not offer it.
fn keep_on_close(f: &File) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_FLAG_ON_CLOSE, FILE_DISPOSITION_INFO_EX, FileDispositionInfoEx, SetFileInformationByHandle};
    let info = FILE_DISPOSITION_INFO_EX { Flags: FILE_DISPOSITION_FLAG_ON_CLOSE };
    // SAFETY: our handle and a struct of the size given.
    unsafe { SetFileInformationByHandle(f.as_raw_handle() as _, FileDispositionInfoEx, (&info as *const FILE_DISPOSITION_INFO_EX).cast(), std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32) != 0 }
}

/// A folder on a local NTFS or ReFS volume (not a share): there a temp file can be opened
/// delete-on-close and kept later (measured on Windows 11: clearing works, setting it afterwards
/// does not, error 50).
fn local_ntfs(dir: &File, fin: &[u16]) -> bool {
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
    let unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
    if fin.len() >= unc.len() && same_name(&fin[..unc.len()], &unc) {
        return false;
    }
    let mut fs = [0u16; 64];
    // SAFETY: our handle and a buffer for the file system's name.
    let ok = unsafe { GetVolumeInformationByHandleW(dir.as_raw_handle() as _, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs.as_mut_ptr(), fs.len() as u32) } != 0;
    let len = fs.iter().position(|&c| c == 0).unwrap_or(0);
    let name = String::from_utf16_lossy(&fs[..len]);
    ok && (name == "NTFS" || name == "ReFS")
}

/// Delete the file this handle has open (it must have DELETE access): never another file of the
/// same name.
fn delete_by_handle(f: &File) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle};
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: our handle and a struct of the size given.
    unsafe { SetFileInformationByHandle(f.as_raw_handle() as _, FileDispositionInfo, (&info as *const FILE_DISPOSITION_INFO).cast(), std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32) != 0 }
}

/// Rename the open file to `target` (a full final path), never over an existing file. (A name
/// relative to a RootDirectory handle is refused by SetFileInformationByHandle: error 87,
/// measured.)
fn rename_to(f: &File, target: &[u16]) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_RENAME_INFO, FileRenameInfo, SetFileInformationByHandle};
    // FILE_RENAME_INFO ends in a variable-length name: a buffer of u64s holds it aligned.
    let size = std::mem::size_of::<FILE_RENAME_INFO>() + target.len() * 2;
    let mut buf = vec![0u64; size.div_ceil(8)];
    let p = buf.as_mut_ptr() as *mut FILE_RENAME_INFO;
    // SAFETY: the buffer is large enough for the struct and the name after it.
    unsafe {
        (*p).Anonymous.ReplaceIfExists = false;
        (*p).RootDirectory = std::ptr::null_mut();
        (*p).FileNameLength = (target.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(target.as_ptr(), (*p).FileName.as_mut_ptr(), target.len());
        if SetFileInformationByHandle(f.as_raw_handle() as _, FileRenameInfo, p as *const _, size as u32) == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// What a server serves, changed while it runs (no restart): the root folder in use (None:
/// not open), whether writes are on, and the write caps.
pub struct Share {
    pub root: std::sync::Mutex<Option<std::sync::Arc<Root>>>,
    pub writes: std::sync::atomic::AtomicBool,
    pub caps: std::sync::Mutex<Limits>,
}

impl Share {
    pub fn new(root: Option<std::sync::Arc<Root>>, writes: bool) -> std::sync::Arc<Share> {
        std::sync::Arc::new(Share { root: std::sync::Mutex::new(root), writes: std::sync::atomic::AtomicBool::new(writes), caps: std::sync::Mutex::new(Limits::default()) })
    }

    pub fn root(&self) -> Option<std::sync::Arc<Root>> {
        self.root.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_root(&self, r: Option<std::sync::Arc<Root>>) {
        *self.root.lock().unwrap_or_else(|e| e.into_inner()) = r;
    }

    pub fn limits(&self) -> Limits {
        *self.caps.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The write caps (tests lower them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_file: u64,
    pub min_free: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { max_file: MAX_FILE, min_free: MIN_FREE }
    }
}

/// Why a write was refused or stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// The name is taken (create-new only).
    Exists,
    /// The request names a folder.
    NotAFile,
    /// Over the per-file cap.
    TooBig,
    /// It would leave less than the minimum free.
    DiskFull,
    /// The name has a character that does not show (a bidi override, a zero-width space): it
    /// could fake its extension in Explorer and the listing (IN-VibeServe-1).
    Invisible,
    /// A kind of file Explorer acts on just by showing its folder (SNA3).
    ExplorerActs,
    Miss(Miss),
}

impl WriteError {
    pub fn words(&self) -> String {
        match self {
            WriteError::Exists => "the name exists (no overwriting)".into(),
            WriteError::NotAFile => "not a file name".into(),
            WriteError::TooBig => format!("over the {} cap", crate::text::bytes(MAX_FILE)),
            WriteError::DiskFull => "the disk would have less than 1 GiB free".into(),
            WriteError::Invisible => "a name with a character that does not show".into(),
            WriteError::ExplorerActs => "a kind of file Windows acts on just by showing its folder".into(),
            WriteError::Miss(m) => m.words(),
        }
    }
}

/// A file being written. Dropped without `finish`, its temp file is deleted.
pub struct Upload {
    /// The temp file, for its bytes.
    file: Option<File>,
    /// The temp file again, for its rename and its delete (see `create_upload`).
    del: Option<File>,
    parent: Option<File>,
    parent_path: Vec<u16>,
    name: String,
    pub temp_name: String,
    /// The system deletes the temp if the app dies (delete on close is set).
    on_close: bool,
    written: u64,
    checked_at: u64,
    limits: Limits,
}

impl Upload {
    pub fn written(&self) -> u64 {
        self.written
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// On a share (review round 4): the temp is where it was asked for and both handles are the
    /// one file (`temp_proved`); on this PC's volumes nothing went by name, nothing to prove.
    fn proved(&self) -> Result<(), WriteError> {
        match (self.file.as_ref(), self.del.as_ref()) {
            (Some(f), Some(d)) if on_share(&self.parent_path) => temp_proved(f, d, &self.parent_path, &self.temp_name),
            (Some(_), Some(_)) => Ok(()),
            _ => Err(WriteError::Miss(Miss::Io("already closed".into()))),
        }
    }

    /// Append bytes: refused past the cap or when the disk gets too full (checked every 16 MiB).
    pub fn write(&mut self, b: &[u8]) -> Result<(), WriteError> {
        use std::io::Write;
        if self.written + b.len() as u64 > self.limits.max_file {
            return Err(WriteError::TooBig);
        }
        if self.written + b.len() as u64 >= self.checked_at + FREE_CHECK_EVERY {
            self.checked_at = self.written;
            match self.parent.as_ref().and_then(free_space_of) {
                Some(f) if f >= self.limits.min_free => {}
                Some(_) => return Err(WriteError::DiskFull),
                None => return Err(WriteError::Miss(Miss::Io("the free space could not be read".into()))),
            }
        }
        let f = self.file.as_mut().ok_or(WriteError::Miss(Miss::Io("already closed".into())))?;
        f.write_all(b).map_err(|e| if e.raw_os_error() == Some(112) { WriteError::DiskFull } else { WriteError::Miss(miss_of(&e)) })?;
        self.written += b.len() as u64;
        Ok(())
    }

    /// Done: flush, rename to the name (never over an existing file), keep it. The folder must
    /// still be where it was checked (its final path is read again now).
    pub fn finish(mut self) -> Result<u64, WriteError> {
        let (Some(f), Some(parent)) = (self.file.as_ref(), self.parent.as_ref()) else { return Err(WriteError::Miss(Miss::Io("already closed".into()))) };
        if let Err(e) = f.sync_all() {
            return Err(WriteError::Miss(miss_of(&e)));
        }
        match final_path(parent) {
            Ok(now) if now == self.parent_path => {}
            Ok(_) => return Err(WriteError::Miss(Miss::Io("the folder moved while the file was written".into()))),
            Err(e) => return Err(WriteError::Miss(miss_of(&e))),
        }
        // On a share: the file about to be renamed is still the one written, where it was asked
        // for (review round 4).
        self.proved()?;
        let Some(del) = self.del.as_ref() else { return Err(WriteError::Miss(Miss::Io("already closed".into()))) };
        // Renamed by handle into the held folder (the shared guard's `rename_into`, never over
        // anything). A share keeps the full path: Windows' SMB protocol wants no root handle for
        // a rename (MS-FSCC), and the folder's final path was proved just above.
        if on_share(&self.parent_path) {
            let mut target = self.parent_path.clone();
            if target.last() != Some(&(b'\\' as u16)) {
                target.push(b'\\' as u16);
            }
            target.extend(self.name.encode_utf16());
            if let Err(e) = rename_to(del, &target) {
                return Err(match e.raw_os_error() {
                    Some(183 | 80) => WriteError::Exists, // ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS
                    _ => WriteError::Miss(miss_of(&e)),
                });
            }
        } else if let Err(e) = crate::cli_guard::rename_into(del, parent, std::ffi::OsStr::new(&self.name), false) {
            use crate::cli_guard::AtError;
            return Err(match e {
                AtError::Exists => WriteError::Exists,
                AtError::Busy => WriteError::Miss(Miss::Busy),
                AtError::Missing | AtError::Name => WriteError::Miss(Miss::NotFound),
                AtError::Io(e) => WriteError::Miss(miss_of(&e)),
                other => WriteError::Miss(Miss::Io(other.word().into())),
            });
        }
        // Renamed: now the file must survive its handle.
        if self.on_close && !keep_on_close(del) {
            // Cannot be kept: it goes (as a failed transfer) rather than half-kept.
            return Err(WriteError::Miss(Miss::Io("the finished file could not be kept".into())));
        }
        self.on_close = false;
        let written = self.written;
        self.file = None;
        self.del = None;
        self.parent = None;
        Ok(written)
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        let file = self.file.take();
        if let Some(d) = self.del.take() {
            // Our own temp, by handle: never another file of its name.
            if !self.on_close {
                let _ = delete_by_handle(&d);
            }
            drop(d);
        }
        drop(file); // with delete on close set, the last of the two handles removes it
    }
}
