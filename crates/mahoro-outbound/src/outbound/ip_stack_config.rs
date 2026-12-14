#[cfg(any(feature = "proto-wireguard", feature = "proto-masque"))]
use ipnet::IpNet;
use mahoro_common::diagnostic::quote;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tun::ip_stack::TcpCongestion;

fn string(config: &StructureDecoder<'_>, name: &str) -> Result<String, String> {
    config
        .get_string_opt(name)
        .map(Option::unwrap_or_default)
        .map_err(|error| error.to_string())
}

pub(super) fn tcp_congestion(
    config: &StructureDecoder<'_>,
) -> Result<Option<TcpCongestion>, String> {
    let config = match config.get("ip-stack") {
        Some(DynValue::Map(stack)) => StructureDecoder::new_proxy_or_inbound(stack),
        None | Some(DynValue::Null) => return Ok(Some(TcpCongestion::Cubic)),
        _ => return Err("invalid IP stack configuration".to_owned()),
    };
    let mode = string(&config, "mode")?.to_lowercase();
    if !matches!(mode.as_str(), "" | "auto" | "mips" | "gvisor") {
        return Err(format!(
            "invalid IP stack mode {}; expected auto, gvisor, or mips",
            quote(&mode)
        ));
    }
    if mode == "gvisor" && !mahoro_tun::feature_tags().contains(&"with_gvisor") {
        return Err("gVisor IP stack requires the with_gvisor build tag".to_owned());
    }
    let controller = string(&config, "congestion-controller")?.to_lowercase();
    let congestion = match controller.as_str() {
        "" | "cubic" => TcpCongestion::Cubic,
        "reno" => TcpCongestion::Reno,
        "bbr" => TcpCongestion::Bbr,
        "bbr3" => TcpCongestion::Bbr3,
        _ => {
            return Err(format!(
                "invalid IP stack congestion controller {}; expected cubic, reno, bbr, or bbr3",
                quote(&controller)
            ));
        }
    };
    // The reference gVisor stack uses its own TCP defaults regardless of this setting.
    Ok((mode != "gvisor").then_some(congestion))
}

#[cfg(any(feature = "proto-wireguard", feature = "proto-masque"))]
pub(super) fn local_addresses(config: &StructureDecoder<'_>) -> Result<Vec<IpNet>, String> {
    let mut locals = Vec::new();
    for (field, width) in [("ip", 32), ("ipv6", 128)] {
        let mut addr = string(config, field)?;
        if addr.is_empty() {
            continue;
        }
        if !addr.contains('/') {
            addr.push_str(&format!("/{width}"));
        }
        let addr = addr
            .parse()
            .map_err(|error| format!("{field} address parse error: {error}"))?;
        locals.push(addr);
    }
    if locals.is_empty() {
        return Err("missing local address".to_owned());
    }
    Ok(locals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_stack_options_accept_proxy_aliases_and_quote_invalid_values() {
        let parse = |text: &str| {
            let config = mahoro_common::yaml::from_str(text).unwrap();
            tcp_congestion(&StructureDecoder::new_proxy_or_inbound(&config))
        };
        assert!(matches!(
            parse("{IP_STACK: {mode: MiPs, congestion_controller: bBr3}}"),
            Ok(Some(TcpCongestion::Bbr3))
        ));
        assert_eq!(
            parse("{ip_stack: {congestion_controller: fake}}").unwrap_err(),
            "invalid IP stack congestion controller \"fake\"; expected cubic, reno, bbr, or bbr3"
        );
        assert_eq!(
            parse(r#"{ip-stack: {mode: "BAD\x01"}}"#).unwrap_err(),
            r#"invalid IP stack mode "bad\x01"; expected auto, gvisor, or mips"#
        );
    }
}
