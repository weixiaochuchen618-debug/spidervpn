use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_windres() -> Option<PathBuf> {
    let candidates = ["x86_64-w64-mingw32-windres.exe", "windres.exe"];
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            for name in candidates {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    for fallback in [
        r"C:\tc-rs-tools\winlibs\mingw64\bin\windres.exe",
        r"C:\msys64\ucrt64\bin\windres.exe",
    ] {
        let p = Path::new(fallback);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-changed=assets/spidervpn.rc");
    println!("cargo:rerun-if-changed=assets/spidervpn-uninstall.rc");
    println!("cargo:rerun-if-changed=assets/spidervpn-uninstall.manifest");
    println!("cargo:rerun-if-changed=assets/icons/spidervpn.ico");
    for name in [
        "tray-master-32.rgba",
        "tray-connected-32.rgba",
        "tray-busy-32.rgba",
        "tray-idle-32.rgba",
        "tray-fault-32.rgba",
        "app-window-64.rgba",
    ] {
        println!("cargo:rerun-if-changed=assets/icons/{name}");
    }

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let ico_src = manifest_dir.join("assets").join("icons").join("spidervpn.ico");
    let rc_src = manifest_dir.join("assets").join("spidervpn.rc");
    let uninstall_rc_src = manifest_dir.join("assets").join("spidervpn-uninstall.rc");
    let uninstall_manifest_src = manifest_dir
        .join("assets")
        .join("spidervpn-uninstall.manifest");

    if !ico_src.is_file()
        || !rc_src.is_file()
        || !uninstall_rc_src.is_file()
        || !uninstall_manifest_src.is_file()
    {
        panic!("Missing icon/rc/manifest asset for Windows build");
    }

    // Copy .rc, .manifest and .ico into OUT_DIR to avoid relative path or encoding issues in windres.
    fs::copy(&ico_src, out_dir.join("spidervpn.ico")).expect("copy spidervpn.ico");
    fs::copy(&rc_src, out_dir.join("spidervpn.rc")).expect("copy spidervpn.rc");
    fs::copy(&uninstall_rc_src, out_dir.join("spidervpn-uninstall.rc"))
        .expect("copy spidervpn-uninstall.rc");
    fs::copy(
        &uninstall_manifest_src,
        out_dir.join("spidervpn-uninstall.manifest"),
    )
    .expect("copy spidervpn-uninstall.manifest");

    let windres = find_windres().unwrap_or_else(|| {
        panic!("windres.exe not found in PATH or standard MinGW locations; run build.ps1 or add MinGW bin to PATH")
    });
    let res_obj = out_dir.join("spidervpn_res.o");
    let status = Command::new(&windres)
        .current_dir(&out_dir)
        .args(["--target=pe-x86-64", "-i", "spidervpn.rc", "-o", "spidervpn_res.o"])
        .status()
        .expect("invoke windres.exe");
    if !status.success() {
        panic!("windres.exe failed with status {status}");
    }

    let uninstall_res_obj = out_dir.join("spidervpn_uninstall_res.o");
    let status = Command::new(&windres)
        .current_dir(&out_dir)
        .args([
            "--target=pe-x86-64",
            "-i",
            "spidervpn-uninstall.rc",
            "-o",
            "spidervpn_uninstall_res.o",
        ])
        .status()
        .expect("invoke windres.exe for uninstaller");
    if !status.success() {
        panic!("windres.exe failed on uninstaller resource with status {status}");
    }

    let specs_path = out_dir.join("uninstall-no-default-manifest.specs");
    // MinGW GCC links `default-manifest.o` in `*endfile:`, which forces an
    // `asInvoker` manifest alongside `spidervpn-uninstall.rc` and triggers a
    // `.rsrc merge failure` where `asInvoker` ends up first in PE resources.
    // Override `*endfile:` only for `spidervpn-uninstall` to omit `default-manifest.o`.
    fs::write(
        &specs_path,
        "*endfile:\n\
         %{mdaz-ftz:crtfastmath.o%s;Ofast|ffast-math|funsafe-math-optimizations:%{!shared:%{!mno-daz-ftz:crtfastmath.o%s}}} \
         %{fvtable-verify=none:%s; fvtable-verify=preinit:vtv_end.o%s; fvtable-verify=std:vtv_end.o%s} crtend.o%s\n\n",
    )
    .expect("write uninstall specs override");

    let obj_str = res_obj.to_string_lossy().into_owned();
    let uninstall_obj_str = uninstall_res_obj.to_string_lossy().into_owned();
    let specs_str = specs_path.to_string_lossy().into_owned();
    println!("cargo:rustc-link-arg-bin=spidervpn={obj_str}");
    println!("cargo:rustc-link-arg-bin=spidervpn-ui={obj_str}");
    println!("cargo:rustc-link-arg-bin=spidervpn-uninstall={uninstall_obj_str}");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
        println!("cargo:rustc-link-arg-bin=spidervpn-uninstall=-specs={specs_str}");
    }
}
