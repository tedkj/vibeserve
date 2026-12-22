//! Portable mode, for a USB stick (VibeRepos', copied). Decided at start, before any prefs are
//! read: VibeServe is portable when a file named `portable` (exactly, any case, no extension; a
//! folder does not count) sits next to the exe, or the exe's volume is removable (`GetDriveTypeW`
//! DRIVE_REMOVABLE, or its disk reports a USB, SD or MMC bus through `IOCTL_STORAGE_QUERY_PROPERTY`
//! on the volume opened with no access rights). The PC's own drive is never a stick: the volume
//! that holds the Windows folder, or this user's Local AppData folder, is not removable whatever
//! its drive type or bus says (a laptop's built-in eMMC storage, Windows started from a USB
//! disk), so a copy there is portable only with the `portable` file. The window and the command
//! line ask the same function (`portable_dir`). Then its settings live in
//! `<exe folder>\VibeServe-data\config\` and its syslog files in `VibeServe-data\local\syslog`,
//! created on the first write, the folder it serves until one is picked is
//! `<exe folder>\VibeServe-shared` (outside the data folder, so the settings are never served),
//! and nothing goes to the PC's profile or registry but the firewall rules a running server asks
//! for. A folder it cannot write to keeps the settings in memory, and so does a `VibeServe-data`
//! that is a link or has a link as its `config` or `local`.
//!
//! A root or log folder on the exe's own drive is kept as `?:\rest`, so it follows the stick
//! when it gets another letter; any other drive is kept as typed.
//!
//! The exe's path is its final path (a junction or a subst drive resolved), so the marker and the
//! data folder are where the exe really is.

use std::path::{Path, PathBuf};

/// The data folder's name beside the exe.
pub const DATA: &str = "VibeServe-data";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Installed (or run from a fixed disk): the profile's folders.
    Installed,
    /// Portable, settings beside the exe.
    Portable { dir: PathBuf },
    /// Portable, but the exe's folder cannot be written: settings in memory only.
    ReadOnly { dir: PathBuf },
}

impl Mode {
    pub fn portable(&self) -> bool {
        !matches!(self, Mode::Installed)
    }

    /// The exe's folder of a portable copy.
    pub fn dir(&self) -> Option<&Path> {
        match self {
            Mode::Installed => None,
            Mode::Portable { dir } | Mode::ReadOnly { dir } => Some(dir),
        }
    }
}

/// The marker's name: `portable`, any case, nothing more.
pub fn is_marker(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| n.eq_ignore_ascii_case("portable"))
}

/// A file (not a folder) named `portable` in `dir`.
pub fn has_marker(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else { return false };
    rd.flatten().take(10_000).any(|e| is_marker(&e.file_name()) && e.file_type().is_ok_and(|t| t.is_file()))
}

/// The bus types that make a disk a stick or a card.
pub fn removable_bus(bus: i32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{BusTypeMmc, BusTypeSd, BusTypeUsb};
    bus == BusTypeUsb || bus == BusTypeSd || bus == BusTypeMmc
}

/// The volume root (`C:\`, or a folder a volume is mounted in) a path is on, NUL-terminated.
fn volume_root(path: &Path) -> Option<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut p: Vec<u16> = path.as_os_str().encode_wide().collect();
    p.push(0);
    let mut root = vec![0u16; 1024];
    // SAFETY: NUL-terminated in, a buffer and its length out.
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW(p.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return None;
    }
    Some(root)
}

/// The volume's own name (`\\?\Volume{...}\`, without the NUL) for a root from `volume_root`:
/// the same volume has the same name by whatever letter or folder it is reached.
fn volume_name(root: &[u16]) -> Option<Vec<u16>> {
    let mut name = vec![0u16; 64];
    // SAFETY: the root (NUL-terminated), a buffer of 50+ units.
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
        return None;
    }
    let n = name.iter().position(|&c| c == 0)?;
    name.truncate(n);
    (n > 0).then_some(name)
}

/// The names of the PC's own volumes: the one with the Windows folder and the one with this
/// user's Local AppData folder, read once. A name that cannot be read is None. A Local AppData
/// kept on a server (a share, or a mapped network drive) is not asked about: nothing here
/// contacts a server.
fn pc_volumes() -> &'static [Option<Vec<u16>>] {
    static OWN: std::sync::OnceLock<Vec<Option<Vec<u16>>>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| {
        let local = crate::host::known_folder_unverified(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData).filter(|p| on_a_local_letter(p));
        [crate::host::windows_dir(false), local].iter().map(|p| p.as_deref().and_then(volume_root).and_then(|r| volume_name(&r))).collect()
    })
}

/// A path that starts with a drive letter Windows does not call a network drive.
pub fn on_a_local_letter(p: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let u: Vec<u16> = p.as_os_str().encode_wide().take(3).collect();
    if u.len() < 3 || !(u[0] < 128 && (u[0] as u8).is_ascii_alphabetic()) || u[1] != b':' as u16 || u[2] != b'\\' as u16 {
        return false;
    }
    let root = [u[0], u[1], u[2], 0];
    // SAFETY: a NUL-terminated drive root. DRIVE_REMOTE is told from this PC's own table.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) != 4 }
}

/// Whether a volume is one of the PC's own, by name. The PC's own drive is never a stick, whatever
/// its drive type or bus says: a laptop's built-in eMMC storage reports the bus of a card, and
/// Windows started from a USB disk reports USB. A name that could not be read matches nothing.
pub fn is_pc_volume(volume: Option<&[u16]>, pc: &[Option<Vec<u16>>]) -> bool {
    let same = |a: &[u16], b: &[u16]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y || (*x < 128 && *y < 128 && (*x as u8).eq_ignore_ascii_case(&(*y as u8))));
    volume.is_some_and(|v| !v.is_empty() && pc.iter().flatten().any(|own| same(v, own)))
}

/// The exe's volume is removable: by drive type, or by its disk's bus (a USB SSD says it is a
/// fixed disk). Never the PC's own volume (`is_pc_volume`), which is asked first.
pub fn on_removable(exe: &Path) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty};
    let Some(root) = volume_root(exe) else { return false };
    let name = volume_name(&root);
    if is_pc_volume(name.as_deref(), pc_volumes()) {
        return false;
    }
    // SAFETY: the root just read.
    if unsafe { GetDriveTypeW(root.as_ptr()) } == 2 {
        return true; // DRIVE_REMOVABLE
    }
    let Some(name) = name else { return false };
    // `\\?\Volume{…}\` without its last backslash opens the volume itself.
    let mut dev = name[..name.len() - 1].to_vec();
    dev.push(0);
    // SAFETY: no access rights asked: a query of the device only; closed below.
    let h = unsafe { CreateFileW(dev.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return false;
    }
    let q = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
    let mut out = [0u64; 128];
    let mut got = 0u32;
    // SAFETY: the query in, a 1 KiB aligned buffer out; the handle closed below.
    let ok = unsafe { DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, (&q as *const STORAGE_PROPERTY_QUERY).cast(), size_of::<STORAGE_PROPERTY_QUERY>() as u32, out.as_mut_ptr().cast(), 1024, &mut got, std::ptr::null_mut()) } != 0;
    // SAFETY: the handle opened above, closed once.
    unsafe { CloseHandle(h) };
    if !ok || (got as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return false;
    }
    // SAFETY: the buffer holds a descriptor of at least its own size, 8-aligned.
    let d = unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    removable_bus(d.BusType)
}

/// The folder can be written: a probe file of this process's own, made create-new and removed.
/// The window's only: the command line never writes a probe file.
pub fn writable(dir: &Path) -> bool {
    let probe = dir.join(format!("VibeServe-write-test.{}.tmp", std::process::id()));
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// The exe's final path: a junction, symbolic link or subst drive on the way resolved (the
/// `\\?\` prefix dropped again). The path as given when it cannot be resolved.
pub fn final_path(exe: &Path) -> PathBuf {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OPEN_EXISTING, VOLUME_NAME_DOS};
    let w = crate::host::wide_path(exe);
    // SAFETY: a NUL-terminated path; no access rights asked; closed below.
    let h = unsafe { CreateFileW(w.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return exe.to_path_buf();
    }
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: a buffer of the length given; the handle is open.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(h) };
    if n == 0 || n >= buf.len() {
        return exe.to_path_buf();
    }
    strip_verbatim(&buf[..n])
}

/// `\\?\C:\x` as `C:\x`, `\\?\UNC\s\x` as `\\s\x`; other forms as they are.
pub fn strip_verbatim(units: &[u16]) -> PathBuf {
    let pre = |p: &str| p.encode_utf16().collect::<Vec<u16>>();
    if units.starts_with(&pre("\\\\?\\UNC\\")) {
        let mut v = pre("\\\\");
        v.extend_from_slice(&units[8..]);
        crate::host::path_from_wide(&v)
    } else if units.starts_with(&pre("\\\\?\\")) && units.get(5) == Some(&(b':' as u16)) {
        crate::host::path_from_wide(&units[4..])
    } else {
        crate::host::path_from_wide(units)
    }
}

/// Whether the exe at `exe` (its final path) is a portable copy: the marker beside it or a
/// removable disk. Writes nothing (the command line's test, and the window's first step).
pub fn portable_dir(exe: &Path) -> Option<PathBuf> {
    let dir = exe.parent()?;
    (has_marker(dir) || on_removable(exe)).then(|| dir.to_path_buf())
}

/// The mode for an exe at `exe` (its final path). The window's only: it writes a probe file.
/// A link at `VibeServe-data`, or at its `config` or `local`, makes the copy read-only: nothing
/// is written through it.
pub fn detect(exe: &Path) -> Mode {
    let Some(dir) = portable_dir(exe) else { return Mode::Installed };
    if writable(&dir) && !data_root_is_link(&dir) { Mode::Portable { dir } } else { Mode::ReadOnly { dir } }
}

/// The shared folder's name beside the exe, the root until one is picked.
pub const SHARED: &str = "VibeServe-shared";

/// Whether `<dir>\VibeServe-shared`, the default root of a portable copy, is a link (a junction,
/// a symbolic link or a mount point). Nobody picked it, and the root field shows it beside the
/// exe, so the window never serves a folder it leads to elsewhere (a stick prepared by someone
/// else could point it at any folder of the PC it is plugged into).
pub fn shared_is_link(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(SHARED)).is_ok_and(|m| m.file_type().is_symlink())
}

/// Whether `root` names `<dir>\VibeServe-shared` (any case).
pub fn is_shared(dir: &Path, root: &Path) -> bool {
    let own = dir.join(SHARED);
    root.components().count() == own.components().count() && root.components().zip(own.components()).all(|(a, b)| a.as_os_str().eq_ignore_ascii_case(b.as_os_str()))
}

/// The window's words when `shared_is_link` refuses the default root.
pub const SHARED_LINK: &str = "VibeServe-shared beside the exe leads elsewhere through a link, so it is not served: pick the folder you want as the root.";

/// The app's folders of a portable copy: its data folders and its default root beside the exe;
/// the profiles it never serves are this PC's (`on_pc`'s), as always.
pub fn paths(dir: &Path, on_pc: crate::host::Paths) -> crate::host::Paths {
    let data = dir.join(DATA);
    crate::host::Paths { config: data.join("config"), local_data: data.join("local"), default_root: dir.join(SHARED), ..on_pc }
}

/// The drive letter a path is on (`C` for `C:\x`), None for a share or anything else.
pub fn drive_of(p: &Path) -> Option<char> {
    let s = p.as_os_str().to_str()?;
    let b = s.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then(|| (b[0] as char).to_ascii_uppercase())
}

/// The prefix a folder on the stick's own drive is kept with: `?` is never a drive letter, so a
/// kept `?:\Firmware` cannot be mistaken for a real path.
pub const SAME_DRIVE: &str = "?:\\";

/// A folder as it is kept in prefs. A portable copy (`exe_drive` Some) keeps a folder on its own
/// drive relative to that drive (`?:\Firmware`), so it still works when the stick gets another
/// letter; every other folder as typed.
pub fn keep_root(root: &str, exe_drive: Option<char>) -> String {
    match (exe_drive, drive_of(Path::new(root))) {
        (Some(e), Some(d)) if e == d => format!("{SAME_DRIVE}{}", &root[3..]),
        _ => root.to_string(),
    }
}

/// A kept folder as a path: `?:\x` on the exe's drive now. None for `?:\x` when there is no such
/// drive (an installed copy passes None: such a folder is not its own, so the default is used).
pub fn resolve_root(kept: &str, exe_drive: Option<char>) -> Option<PathBuf> {
    match kept.strip_prefix(SAME_DRIVE) {
        Some(rest) => exe_drive.map(|d| PathBuf::from(format!("{d}:\\{rest}"))),
        None => Some(PathBuf::from(kept)),
    }
}

/// Makes `<dir>\VibeServe-data`, the one folder above the data folders, right before the command
/// line's first write into a portable copy that has never saved anything: the shared folder
/// checks make the data folder and what is below it, but refuse a missing folder above it. Only
/// that one folder (never the folders above it); one already there is fine (`data_root_is_link`
/// then says whether it may be used).
pub fn make_data_root(dir: &Path) -> std::io::Result<()> {
    match std::fs::create_dir(dir.join(DATA)) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}

/// Whether `<dir>\VibeServe-data`, or `config` or `local` right under it, is a link (a junction
/// or a symbolic link; a folder OneDrive keeps has a reparse point too, but is none). The shared folder checks take no link from the data folder down, but the
/// top one sits above it, where they go through a junction to a local disk (a profile moved by
/// one works), and the window writes its settings and syslog files by plain paths, which follow
/// any of the three: so the window and the command line refuse such a link themselves, or anyone
/// holding the stick could send their writes into another folder.
pub fn data_root_is_link(dir: &Path) -> bool {
    data_link(dir).is_some()
}

/// The link `data_root_is_link` found: `<dir>\VibeServe-data` itself, or `config` or `local`
/// right under it. None when all three are folders or missing.
pub fn data_link(dir: &Path) -> Option<PathBuf> {
    let data = dir.join(DATA);
    [data.clone(), data.join("config"), data.join("local")].into_iter().find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
}
