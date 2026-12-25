//! A small JSON file the app remembers things in (theme, window choices, recent entries).
//! Missing or garbled means defaults, but a garbled file is never written over: the first save
//! keeps it aside as `prefs.json.broken` (replacing an older copy, as in VibeBackup), and the
//! window says so (a file that turns garbled while the window is open too: `take_garbled`). A
//! file that is there but cannot be read right now is never overwritten. The window's changes
//! are kept as changes, not as a merged value: every write reads the file afresh and puts the
//! unwritten changes onto what it read, so another instance's prefs stay, even when this window
//! started on defaults because the file could not be read then. Writes
//! happen off the UI thread, whole or not at all.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// One change of this window's to the prefs (set a field, remember an entry), applied onto the
/// newest prefs right before each write.
pub type Change<T> = Arc<dyn Fn(&mut T) + Send + Sync>;

pub struct Store<T> {
    path: PathBuf,
    /// This window's changes that are not in the file yet, oldest first.
    changes: Arc<Mutex<Vec<Change<T>>>>,
    /// This window's prefs as last loaded or written: what the changes go onto when the file is
    /// missing or garbled.
    own: Arc<Mutex<T>>,
    write: Arc<Mutex<()>>,
    /// `load` found the file garbled.
    broken: Arc<AtomicBool>,
    /// The garbled file `load` found (told at start); cleared once a good file is written.
    noted: Arc<AtomicBool>,
    /// A garbled file was kept aside and the good one not written yet.
    aside: Arc<AtomicBool>,
    /// A garbled file was kept aside and replaced that nobody has told the user about yet.
    garbled_new: Arc<AtomicBool>,
    /// Every write runs under the file's lock (`store_lock`): prefs.json, which the command
    /// line also writes (`settings set`).
    locked: bool,
    /// A write was refused by a read-only file planted at the lock's name (`Blocked::NotOurs`, one
    /// the window cannot clear; a writable one it clears itself): the changes wait in memory.
    not_ours: Arc<AtomicBool>,
    /// `not_ours` was told (once, until a write goes through again).
    not_ours_told: Arc<AtomicBool>,
    /// Stopped (`stop`): nothing more is written but a write already inside `write_atomic`; set
    /// at exit when the window stops waiting for its writer.
    stopped: Arc<AtomicBool>,
    /// How many writes landed (the prefs writer writes once per burst of changes).
    written: Arc<AtomicUsize>,
    /// Never written (a portable copy whose folder cannot be written): the saved file is read,
    /// the changes live in memory and are lost at exit; no lock is taken, nothing moved aside.
    memory_only: bool,
}

/// The window's words for a read-only file planted at the settings' lock name (the family's
/// sentence, as VibeRename's).
pub const NOT_OURS: &str = "prefs.json.lock is not VibeServe's; remove it, or the settings are not saved.";

impl<T> Clone for Store<T> {
    fn clone(&self) -> Self {
        Store {
            path: self.path.clone(),
            changes: self.changes.clone(),
            own: self.own.clone(),
            write: self.write.clone(),
            broken: self.broken.clone(),
            noted: self.noted.clone(),
            aside: self.aside.clone(),
            garbled_new: self.garbled_new.clone(),
            locked: self.locked,
            not_ours: self.not_ours.clone(),
            not_ours_told: self.not_ours_told.clone(),
            stopped: self.stopped.clone(),
            written: self.written.clone(),
            memory_only: self.memory_only,
        }
    }
}

/// A lock that a panic elsewhere does not turn into a second one (the test rigs flush in Drop).
fn lock<X>(m: &Mutex<X>) -> MutexGuard<'_, X> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The bytes without a UTF-8 byte order mark (Notepad and PowerShell 5 write one): a file saved
/// that way is not garbled.
fn unbom(b: &[u8]) -> &[u8] {
    b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b)
}

/// Where a garbled file is kept: `prefs.json.broken`.
pub fn broken_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".broken");
    path.with_file_name(name)
}

/// Defaults when the file is missing or garbled; an error when it is there but unreadable now.
pub fn read<T: DeserializeOwned + Default>(path: &Path) -> std::io::Result<T> {
    match std::fs::read(path) {
        Ok(t) => Ok(serde_json::from_slice(unbom(&t)).unwrap_or_default()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::InvalidData => Ok(T::default()),
        Err(e) => Err(e),
    }
}

/// Whole or not at all: a crash or a power cut mid-write leaves the old file. The temp file sits
/// beside the target and is this process's own (named by its id, and made create-new), so
/// neither a second instance writing at the same moment nor a file of the user's that happens to
/// have its name is ever written into or removed: a name already taken moves on to the next.
/// It is on the disk (`sync_all`, FlushFileBuffers) before it takes the name, so a power cut
/// right after cannot leave the name on zeros, and it is removed on every error. std's
/// rename replaces with POSIX semantics on NTFS: a reader holding the file open (another
/// instance, a scanner) does not block it, where MoveFileExW is refused. The new file takes the
/// folder's attributes and ACL, as before.
pub fn write_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    write_atomic_with(path, |file| file.write_all(body))
}

/// Save view writes one line at a time to the same kind of temporary file.
pub(crate) fn write_atomic_with(path: &Path, write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let pid = std::process::id();
    let mut n = 0;
    let (tmp, mut file) = loop {
        let tmp = path.with_extension(if n == 0 { format!("{pid}.tmp") } else { format!("{pid}-{n}.tmp") });
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 20 => n += 1,
            Err(e) => return Err(e),
        }
    };
    let r = write(&mut file).and_then(|_| file.sync_all());
    drop(file);
    let r = r.and_then(|_| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

impl<T: Serialize + DeserializeOwned + Default + Clone + PartialEq + Send + 'static> Store<T> {
    pub fn new(path: PathBuf) -> Store<T> {
        Store {
            path,
            changes: Default::default(),
            own: Default::default(),
            write: Default::default(),
            broken: Default::default(),
            noted: Default::default(),
            aside: Default::default(),
            garbled_new: Default::default(),
            locked: false,
            not_ours: Default::default(),
            not_ours_told: Default::default(),
            stopped: Default::default(),
            written: Default::default(),
            memory_only: false,
        }
    }

    /// A store that reads `path` but never writes anything (a portable copy on a write-protected
    /// stick): the window's changes live in memory and are lost at exit.
    pub fn memory_only(path: PathBuf) -> Store<T> {
        Store { memory_only: true, ..Store::new(path) }
    }

    pub fn is_memory_only(&self) -> bool {
        self.memory_only
    }

    /// This store's writes take the file's lock (`store_lock::for_window`): a file the command
    /// line writes too. Held by it for the whole wait: nothing is written and the changes wait for
    /// the next write (as for a file that cannot be read right now); where no lock can be made
    /// (a folder the guard refuses), the file is written as before.
    pub fn locked(mut self) -> Store<T> {
        self.locked = true;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The prefs, defaults when missing, garbled or unreadable now. Reads only; a garbled file
    /// is noted (`broken`) and kept aside by the first write.
    pub fn load(&self) -> T {
        // A sharing violation (32) is tried again for about 100 ms: the command line's write
        // (`settings set`, under the lock) keeps the file it renamed into place open a moment.
        let mut tries = 0;
        let read = loop {
            match std::fs::read(&self.path) {
                Err(e) if e.raw_os_error() == Some(32) && tries < 10 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                r => break r,
            }
        };
        let v = match read {
            Ok(b) => serde_json::from_slice(unbom(&b)).unwrap_or_else(|_| {
                self.broken.store(true, Ordering::Relaxed);
                self.noted.store(true, Ordering::SeqCst);
                T::default()
            }),
            Err(_) => T::default(),
        };
        *lock(&self.own) = v.clone();
        v
    }

    /// `load` found the file garbled (the window tells the user).
    pub fn broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    /// Whether a garbled file was kept aside and replaced since this was last asked (not the one
    /// `load` found at start, which the window tells by `broken`): the window says so once.
    pub fn take_garbled(&self) -> bool {
        self.garbled_new.swap(false, Ordering::SeqCst)
    }

    /// Whether a write was refused by a read-only file planted at the lock's name (`NOT_OURS`)
    /// and the window has not said so yet: true once, until a write goes through again.
    pub fn take_not_ours(&self) -> bool {
        self.not_ours.load(Ordering::Relaxed) && !self.not_ours_told.swap(true, Ordering::Relaxed)
    }

    /// One change of this window's: kept until it is in the file, and written now (`flush`). Call
    /// it off the UI thread (it reads the file).
    pub fn change(&self, f: Change<T>) {
        lock(&self.changes).push(f);
        self.flush();
    }

    /// One change of this window's, kept until it is in the file but not written now: the next
    /// `flush` writes it with every other change waiting, in order (one write for a burst, the
    /// last value of each setting winning). Never touches the disk, so the window's thread may
    /// call it.
    pub fn queue(&self, f: Change<T>) {
        lock(&self.changes).push(f);
    }

    /// From now on nothing is written: `flush` checks it after taking the store's write (before
    /// the file's lock is taken) and again right before writing, so only a write already inside
    /// `write_atomic` can still land (whole or not at all; `settle` waits for it). Changes still
    /// waiting are lost, as they are when the process ends.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Whether `stop` was called.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// How many writes have landed (`write_file`).
    pub fn writes(&self) -> usize {
        self.written.load(Ordering::SeqCst)
    }

    /// The one way this store writes its file (`write_atomic`), a landed write counted here,
    /// where it happens, so every route that writes counts.
    fn write_file(&self, body: &[u8]) -> std::io::Result<()> {
        write_atomic(&self.path, body)?;
        self.written.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Waits until no write of this store is under way (takes the store's write and lets it go
    /// at once), at most `limit`: the test rigs call it after `finish_prefs` before they remove
    /// their folder, so a write that was already inside `write_atomic` at a give-up has landed
    /// first. True when no write was under way by then.
    pub fn settle(&self, limit: std::time::Duration) -> bool {
        let until = std::time::Instant::now() + limit;
        loop {
            match self.write.try_lock() {
                Ok(_) | Err(std::sync::TryLockError::Poisoned(_)) => return true,
                Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < until => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(std::sync::TryLockError::WouldBlock) => return false,
            }
        }
    }

    /// Write the unwritten changes: read the file afresh, put every change onto it in order,
    /// write the result, and only then forget the changes. While the file cannot be read nothing
    /// is written and the changes wait for the next write (one still waiting at exit is lost:
    /// never this window's defaults over a file it could not read). A garbled file is kept aside
    /// first (never written over), and a garbled or missing one is replaced by this window's
    /// own prefs with the changes.
    pub fn flush(&self) {
        let _w = lock(&self.write);
        // Stopped while this waited for the write: nothing more lands (checked before the file's
        // lock is taken).
        if self.stopped() {
            return;
        }
        let n = lock(&self.changes).len();
        if n == 0 {
            return;
        }
        if self.memory_only {
            let todo: Vec<Change<T>> = lock(&self.changes).drain(..n).collect();
            let mut own = lock(&self.own);
            for f in &todo {
                f(&mut own);
            }
            return;
        }
        // A portable copy's first write: the one folder above the data folder may not be there
        // yet, and the lock's folder check makes only the data folder itself. Made here alone
        // (never the folders above it); the profile's is always there.
        if self.locked
            && let Some(up) = self.path.parent().and_then(Path::parent)
        {
            let _ = std::fs::create_dir(up);
        }
        let _held = if self.locked {
            match crate::store_lock::for_window(&self.path) {
                Ok(h) => h,
                // Busy: nothing written, the changes wait (the next change or the exit tries
                // again).
                Err(crate::store_lock::Blocked::Busy) => return,
                // A read-only file planted there: never written until it is gone; the changes
                // wait in memory and the window says so once (`take_not_ours`).
                Err(crate::store_lock::Blocked::NotOurs) => {
                    self.not_ours.store(true, Ordering::Relaxed);
                    return;
                }
            }
        } else {
            None
        };
        let base = match std::fs::read(&self.path) {
            Ok(b) => match serde_json::from_slice::<T>(unbom(&b)) {
                Ok(v) => Some(v),
                // Garbled: kept aside (replacing an older copy), never written over.
                Err(_) if std::fs::rename(&self.path, broken_path(&self.path)).is_ok() => {
                    self.aside.store(true, Ordering::SeqCst);
                    Some(lock(&self.own).clone())
                }
                Err(_) => None,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(lock(&self.own).clone()),
            Err(_) => None,
        };
        let Some(mut v) = base else { return };
        let todo: Vec<Change<T>> = lock(&self.changes)[..n].to_vec();
        for f in &todo {
            f(&mut v);
        }
        // Stopped while the changes were read and applied: nothing lands. Only a write already
        // inside `write_atomic` can still land after a stop (whole or not at all).
        if self.stopped() {
            return;
        }
        let ok = serde_json::to_vec_pretty(&v).map(|b| self.write_file(&b).is_ok()).unwrap_or(false);
        if ok {
            lock(&self.changes).drain(..n);
            *lock(&self.own) = v;
            self.not_ours.store(false, Ordering::Relaxed);
            self.not_ours_told.store(false, Ordering::Relaxed);
            // Kept aside and replaced: now it is true to say so (unless it is the one told at start).
            if self.aside.swap(false, Ordering::SeqCst) && !self.noted.load(Ordering::SeqCst) {
                self.garbled_new.store(true, Ordering::SeqCst);
            }
            self.noted.store(false, Ordering::SeqCst);
        }
    }
}
