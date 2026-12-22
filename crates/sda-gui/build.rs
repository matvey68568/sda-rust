//! Embeds the application icon and version metadata into the Windows executable.
//!
//! The `.ico` is authored in `assets/icon.ico` (generated from `assets/icon-*.png`);
//! `winres` compiles it into a `.res` file that the MSVC linker picks up, which is
//! what Explorer, the taskbar and Alt-Tab read. The window itself also sets the
//! icon at runtime from `assets/icon-64.png` (see `main.rs`).

fn main() {
    #[cfg(windows)]
    {
        if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
            let mut res = winres::WindowsResource::new();
            res.set_icon("assets/icon.ico");
            res.set("FileDescription", "Steam Desktop Authenticator");
            res.set("ProductName", "Steam Desktop Authenticator");
            res.set("OriginalFilename", "sda-gui.exe");
            res.set("LegalCopyright", "MIT");
            res.compile().expect("failed to compile Windows resources");
        }
    }

    // Re-run if the icon assets change.
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/icon-64.png");
}
