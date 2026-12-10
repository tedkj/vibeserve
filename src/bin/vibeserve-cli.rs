// VibeServe-cli.exe: VibeServe's command line for scripts and AI agents (src/cli.rs). A console
// program beside the window's exe, so every shell waits for it and reads its stdout; it never
// makes a window and never serves (no socket, no listening, nothing sent). It changes the
// window's settings only through `settings set`, and adds firewall rules only through `firewall
// allow` in an elevated shell; it never removes any, and never touches the window's other files.

fn main() {
    // DLL hardening, first of all, as in the window's exe: every DLL loaded from
    // here on comes from System32, never from the exe's own folder. The static imports are covered
    // by the link flag /DEPENDENTLOADFLAG:0x800 (build.rs). tests/pe.rs checks this block comes
    // first.
    // SAFETY: a process-wide setting with a valid flag; nothing has been loaded by name yet.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    // No Windows "No Disk" box, and no crash dialog either
    // (SEM_NOGPFAULTERRORBOX): a script or an agent must never be left waiting on a box nobody
    // sees. The command line only; the window's exe keeps its own block. tests/pe.rs checks this
    // block comes next.
    // SAFETY: a process-wide setting with valid flags, the bits already set kept.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode};
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    // The command, its document on stdout, its exit code (tests/pe.rs checks this is all); the
    // services are built inside the command line's run, after its panic hook is in place, from the
    // window's own folders (`cli::folders`: a portable copy's beside the exe, the dev home in a
    // dev-hooks build).
    std::process::exit(vibeserve::cli::run(std::env::args_os().skip(1).collect(), || vibeserve::cli::Services::system(vibeserve::cli::folders())));
}
