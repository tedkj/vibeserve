# i-slint-core: no longer vendored

Until Slint 1.19 a patched `i-slint-core` 1.18.1 lived here: a Text that was not drawn for two
frames could lose its repaints for good after a text layout cache sweep (seen live in VibeTrace,
2026-10-19). Slint 1.19.1 passes `tests/repaint.rs` as published, so the copy and its patch
entry were removed with the bump (2026-12-06). The test stays as the guard.
