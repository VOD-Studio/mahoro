//! Applies the TUN rule plan directly to Linux nf_tables.

use std::time::Duration;

use crabtables::{Family, Ruleset, Socket, lang::compile::Compiler, lang::json};

use super::TABLE;

pub(super) fn supports() -> bool {
    socket()
        .and_then(|mut socket| socket.list_tables(Family::Ipv4))
        .is_ok()
}

pub(super) fn table_exists(name: &str) -> bool {
    socket()
        .and_then(|mut socket| socket.get_table(Family::Inet, name))
        .is_ok()
}

pub(super) fn apply(input: &str, updating_sets: bool) -> Result<(), String> {
    let commands = json::parse(input).map_err(|error| format!("nftables netlink plan: {error}"))?;
    let mut compiler = Compiler::new();
    let mut socket = socket().map_err(netlink_error)?;
    if updating_sets {
        // Provider updates refer to existing named sets by name. Their definitions
        // supply the key type to the compiler. Existing elements will be replaced.
        let table = socket
            .get_table(Family::Inet, TABLE)
            .map_err(netlink_error)?;
        let sets = socket
            .list_sets(Family::Inet, Some(TABLE))
            .map_err(netlink_error)?;
        compiler.learn(&Ruleset {
            tables: vec![table],
            sets: sets.into_iter().map(|set| (set, Vec::new())).collect(),
            ..Ruleset::default()
        });
    }
    compiler
        .compile(&commands)
        .map_err(|error| format!("nftables netlink plan: {error}"))?;
    let (batch, _) = compiler.into_batch();
    socket.commit(&batch).map_err(netlink_error)?;
    Ok(())
}

fn socket() -> crabtables::Result<Socket> {
    let socket = Socket::new()?;
    socket.set_recv_timeout(Some(Duration::from_secs(5)))?;
    Ok(socket)
}

fn netlink_error(error: crabtables::Error) -> String {
    format!("nftables netlink: {error}")
}
