fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(native_tailscale)");
    // Match the target-specific Tailscale dependencies in Cargo.toml. All
    // entry points and build tags must advertise the same capability.
    if std::env::var_os("CARGO_FEATURE_PROTO_TAILSCALE").is_some()
        && matches!(
            std::env::var("CARGO_CFG_TARGET_OS").as_deref(),
            Ok("linux" | "macos" | "windows" | "android")
        )
    {
        println!("cargo::rustc-cfg=native_tailscale");
    }
}
