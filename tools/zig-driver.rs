//! Local Windows-to-Linux fallback for a WSL guest without a C compiler.
//! Compile twice under cc.exe and ar.exe in the isolated tool directory.
use std::{
    env,
    process::{self, Command},
};

fn main() {
    let me = env::current_exe().unwrap();
    let mut zig = Command::new(me.parent().unwrap().join("ziglang/zig.exe"));
    if me.file_stem().unwrap() == "ar" {
        zig.arg("ar");
    } else {
        zig.args(["cc", "-target", "x86_64-linux-gnu"]);
    }
    // cc-rs detects Clang and adds a Rust triple that Zig does not accept.
    let args = env::args_os()
        .skip(1)
        .filter(|s| !s.to_string_lossy().starts_with("--target="));
    process::exit(zig.args(args).status().unwrap().code().unwrap_or(1));
}
