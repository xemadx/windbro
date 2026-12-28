//! Embeds the Badban icon into the Windows executable via rc.exe.
//! Best effort: if the Windows SDK resource compiler is not found the
//! build still succeeds (window/tray/installer icons are unaffected).

use std::path::PathBuf;
use std::process::Command;

fn find_rc() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("WindowsSdkDir") {
        let bin = PathBuf::from(dir).join("bin");
        if let Some(p) = newest_rc(&bin) {
            return Some(p);
        }
    }
    for root in [
        r"C:\Program Files (x86)\Windows Kits\10\bin",
        r"C:\Program Files\Windows Kits\10\bin",
    ] {
        if let Some(p) = newest_rc(&PathBuf::from(root)) {
            return Some(p);
        }
    }
    None
}

fn newest_rc(bin: &PathBuf) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(bin)
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path().join("x64").join("rc.exe")))
        .filter(|p| p.exists())
        .collect();
    candidates.sort();
    candidates.pop()
}

fn main() {
    println!("cargo:rerun-if-changed=installer/badban.ico");
    println!("cargo:rerun-if-changed=installer/icon.rc");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let Some(rc) = find_rc() else {
        println!("cargo:warning=rc.exe not found; exe icon not embedded");
        return;
    };
    let out_dir = std::env::var("OUT_DIR").unwrap_or_default();
    let res = PathBuf::from(&out_dir).join("icon.res");
    let status = Command::new(&rc)
        .arg("/nologo")
        .arg(format!("/fo{}", res.display()))
        .arg("installer/icon.rc")
        .status();
    match status {
        Ok(s) if s.success() => {
            println!("cargo:rustc-link-arg-bins={}", res.display());
        }
        _ => println!("cargo:warning=rc.exe failed; exe icon not embedded"),
    }
}
