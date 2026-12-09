//! Embeds the daemon with a package resolver for the Go parity probe.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use mahoro_core::process::set_package_name_resolver;
use serde_json::json;

fn endpoint(address: Option<SocketAddr>) -> String {
    address
        .map(|address| address.to_string())
        .unwrap_or_default()
}

fn main() -> ExitCode {
    let behavior = std::env::var("MAHORO_TEST_PACKAGE_BEHAVIOR").unwrap_or_default();
    if behavior != "none" {
        let trace = OpenOptions::new()
            .create(true)
            .append(true)
            .open(std::env::var_os("MAHORO_TEST_PACKAGE_TRACE").unwrap())
            .unwrap();
        let trace = Mutex::new(trace);
        set_package_name_resolver(Some(Arc::new(move |metadata| {
            let record = json!({
                "network": metadata.network.as_str(),
                "source": metadata.source_address(),
                "raw_source": endpoint(metadata.raw_src_addr),
                "raw_destination": endpoint(metadata.raw_dst_addr),
                "process": metadata.process,
                "process_path": metadata.process_path,
                "uid": metadata.uid,
            });
            writeln!(trace.lock().unwrap(), "{record}")?;
            metadata.uid = 42420;
            match behavior.as_str() {
                "error" => Err(io::Error::other("package unavailable")),
                "empty" => Ok(String::new()),
                _ => Ok("com.example.fixture".to_owned()),
            }
        })));
    }
    mahoro_cli::run(&std::env::args().skip(1).collect::<Vec<_>>())
}
