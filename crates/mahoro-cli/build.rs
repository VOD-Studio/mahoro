use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn main() {
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    if let Ok(target) = std::env::var("TARGET") {
        println!("cargo:rustc-env=MAHORO_TARGET={target}");
    }
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    if let Ok(output) = Command::new(rustc).arg("--version").output()
        && output.status.success()
    {
        println!(
            "cargo:rustc-env=MAHORO_RUSTC={}",
            String::from_utf8_lossy(&output.stdout).trim()
        );
    }
    let timestamp = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        });
    println!("cargo:rustc-env=MAHORO_BUILD_EPOCH={timestamp}");
}
