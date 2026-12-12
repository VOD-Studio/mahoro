use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    let source = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join("../../../crates/mahoro-transport/src");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::create_dir_all(output.join("smux"))?;
    for relative in ["smux.rs", "smux/client.rs"] {
        let file = source.join(relative);
        println!("cargo:rerun-if-changed={}", file.display());
        fs::copy(file, output.join(relative))?;
    }
    // Preserve the production module layout while compiling only its test dependencies.
    fs::write(
        output.join("smux_fixture.rs"),
        "#[allow(dead_code)]\nmod smux;\n",
    )
}
