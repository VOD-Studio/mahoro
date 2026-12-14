//! The TCP listener and firewall backends for Linux and Android TUN automatic redirection.

#[cfg(target_os = "linux")]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::ops::RangeInclusive;
use std::sync::Arc;

#[cfg(target_os = "linux")]
use ipnet::IpNet;
use mahoro_common::constant::LogLevel;
use mahoro_core::config::RawTun;
use mahoro_inbound::tun::{INBOUND_NAME, TunListener, TunOptions};
use mahoro_inbound::tunnel::{ForwardTarget, serve_tcp};
use mahoro_net::interfaces::auto_route::TunRedirectMarks;
#[cfg(target_os = "linux")]
use mahoro_net::interfaces::auto_route::next_address_on_link;
use mahoro_net::listener::{TcpListenOptions, bind_tcp_listener};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::executor::Live;
#[cfg(target_os = "linux")]
use crate::firewall::Invocation;

use super::RouteFilters;
#[cfg(target_os = "linux")]
use super::{log, nft, route_prefixes};
#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
use android::Invocation;

#[cfg(target_os = "linux")]
pub(super) fn use_iptables() -> bool {
    std::env::var("DISABLE_NFTABLES")
        .is_ok_and(|value| matches!(value.as_str(), "1" | "t" | "T" | "true" | "TRUE" | "True"))
}

pub(super) struct Redirect {
    rules: Rules,
    listener: JoinSet<()>,
}

enum Rules {
    Iptables(InstalledRules),
    #[cfg(target_os = "linux")]
    Nftables(nft::Table),
}

impl Redirect {
    pub(super) async fn start(
        tun: &RawTun,
        listener: &TunListener,
        options: &TunOptions,
        filters: &RouteFilters,
        marks: Option<TunRedirectMarks>,
        live: watch::Receiver<Arc<Live>>,
    ) -> Result<Self, String> {
        #[cfg(target_os = "linux")]
        let (iptables, ipv4, ipv6, listen_address) = {
            let iptables = use_iptables();
            let ipv4 = !options.inet4_address.is_empty();
            if iptables && ipv4 && Invocation::new("iptables", &["-V"]).run().is_err() {
                return Err("initialize auto redirect: iptables is required".to_owned());
            }
            let mut ipv6 = !options.inet6_address.is_empty();
            if iptables && ipv6 && Invocation::new("ip6tables", &["-V"]).run().is_err() {
                if !ipv4 {
                    return Err("initialize auto redirect: ip6tables is required".to_owned());
                }
                log(
                    &live.borrow().running.raw,
                    LogLevel::Error,
                    "device has no ip6tables nat support",
                );
                ipv6 = false;
            }
            let listen_address = if ipv6 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            };
            (iptables, ipv4, ipv6, listen_address)
        };
        #[cfg(target_os = "android")]
        let (ipv6, listen_address) = (false, IpAddr::V4(Ipv4Addr::LOCALHOST));
        let socket = bind_tcp_listener(
            SocketAddr::new(listen_address, 0),
            ipv6,
            0,
            TcpListenOptions::default(),
        )
        .map_err(|error| format!("auto redirect: start redirect server: {error}"))?;
        let port = socket
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        #[cfg(target_os = "android")]
        let rules = {
            // Android uses only the IPv4 NAT OUTPUT chain. The TUN route
            // policy already selects the UIDs that reach this interface.
            let _ = (tun, filters, marks);
            let device = listener.name().to_owned();
            let rules = tokio::task::spawn_blocking(move || {
                let mut rules = InstalledRules::default();
                rules.output("/system/bin/iptables", &device, &port.to_string())?;
                Ok::<_, String>(rules)
            })
            .await
            .map_err(|error| error.to_string())?
            .map_err(|error| format!("auto redirect: {error}"))?;
            Rules::Iptables(rules)
        };
        #[cfg(target_os = "linux")]
        let rules = if iptables {
            let plan = Plan::new(tun, listener.name(), options, filters, port, ipv4, ipv6)?;
            let rules = tokio::task::spawn_blocking(move || plan.install())
                .await
                .map_err(|error| error.to_string())?
                .map_err(|error| format!("auto redirect: {error}"))?;
            Rules::Iptables(rules)
        } else {
            let table = nft::Table::install(
                tun,
                listener.name(),
                options,
                port,
                filters,
                marks,
                live.clone(),
            )
            .await
            .map_err(|error| format!("auto redirect: {error}"))?;
            Rules::Nftables(table)
        };
        let mut route = options.route.clone();
        route.name.get_or_insert_with(|| INBOUND_NAME.to_owned());
        let mut listener = JoinSet::new();
        listener.spawn(async move {
            let current = || {
                let active = live.borrow();
                (active.running.tunnel.clone(), active.running.raw.clone())
            };
            let _ = serve_tcp(socket, ForwardTarget::redirected(route), current).await;
        });
        Ok(Self { rules, listener })
    }

    pub(super) async fn close(self) {
        let Self {
            rules,
            mut listener,
        } = self;
        match rules {
            Rules::Iptables(rules) => {
                let _ = tokio::task::spawn_blocking(move || drop(rules)).await;
            }
            #[cfg(target_os = "linux")]
            Rules::Nftables(table) => table.close().await,
        }
        listener.shutdown().await;
    }
}

#[cfg(target_os = "linux")]
struct Plan {
    device: String,
    port: String,
    families: Vec<Family>,
    include_interface: Vec<String>,
    exclude_interface: Vec<String>,
    include_uid: Vec<RangeInclusive<u32>>,
    exclude_uid: Vec<RangeInclusive<u32>>,
}

#[cfg(target_os = "linux")]
struct Family {
    program: &'static str,
    includes: Vec<IpNet>,
    excludes: Vec<IpNet>,
    dns: Option<IpAddr>,
}

#[cfg(target_os = "linux")]
impl Plan {
    fn new(
        tun: &RawTun,
        device: &str,
        options: &TunOptions,
        filters: &RouteFilters,
        port: u16,
        ipv4: bool,
        ipv6: bool,
    ) -> Result<Self, String> {
        let mut families = Vec::new();
        let include = route_prefixes([
            &tun.route_address,
            &tun.inet4_route_address,
            &tun.inet6_route_address,
        ])
        .map_err(|error| error.to_string())?;
        let exclude = route_prefixes([
            &tun.route_exclude_address,
            &tun.inet4_route_exclude_address,
            &tun.inet6_route_exclude_address,
        ])
        .map_err(|error| error.to_string())?;
        let dns = matches!(tun.dns_mode.as_str(), "" | "hijack");
        let inet4_dns = options
            .inet4_address
            .first()
            .and_then(|ip| next_address_on_link(*ip));
        let inet6_dns = options
            .inet6_address
            .first()
            .and_then(|ip| next_address_on_link(*ip));
        for (program, enabled, v4, addresses, dns_address) in [
            ("iptables", ipv4, true, &options.inet4_address, inet4_dns),
            ("ip6tables", ipv6, false, &options.inet6_address, inet6_dns),
        ] {
            if !enabled {
                continue;
            }
            if dns
                && inet4_dns.is_none()
                && inet6_dns.is_none()
                && let Some(prefix) = addresses.first()
            {
                let name = if v4 { "IPv4" } else { "IPv6" };
                return Err(format!(
                    "auto redirect: no {name} server configured and no usable next address in {prefix} for DNS"
                ));
            }
            let of_family = |prefix: &&IpNet| prefix.addr().is_ipv4() == v4;
            families.push(Family {
                program,
                includes: include.iter().filter(of_family).copied().collect(),
                excludes: exclude.iter().filter(of_family).copied().collect(),
                dns: if dns { dns_address } else { None },
            });
        }
        Ok(Self {
            device: device.to_owned(),
            port: port.to_string(),
            families,
            include_interface: tun.include_interface.clone(),
            exclude_interface: tun.exclude_interface.clone(),
            include_uid: filters.include_uids.clone(),
            exclude_uid: filters.exclude_uids.clone(),
        })
    }

    fn install(&self) -> Result<InstalledRules, String> {
        let mut installed = InstalledRules::default();
        for family in &self.families {
            self.install_family(&mut installed, family)?;
        }
        Ok(installed)
    }

    fn install_family(
        &self,
        installed: &mut InstalledRules,
        family: &Family,
    ) -> Result<(), String> {
        let program = family.program;
        let redirect = [
            "-p",
            "tcp",
            "-j",
            "REDIRECT",
            "--to-ports",
            self.port.as_str(),
        ];
        let output = ["-o", self.device.as_str()];
        installed.output(program, &self.device, &self.port)?;
        for (parent, child) in [("INPUT", "mihomo-input"), ("FORWARD", "mihomo-forward")] {
            installed.chain(program, "filter", child)?;
            append(
                program,
                "filter",
                child,
                &["-i", &self.device],
                &["-j", "ACCEPT"],
            )?;
            append(program, "filter", child, &output, &["-j", "ACCEPT"])?;
            installed.jump(program, "filter", parent, child)?;
        }

        let chain = "mihomo-prerouting";
        installed.chain(program, "nat", chain)?;
        if !family.includes.is_empty()
            && (!self.include_interface.is_empty() || !self.include_uid.is_empty())
        {
            return Err(
                "`*_route_address` is conflict with `include_interface` or `include_uid`"
                    .to_owned(),
            );
        }
        let skip = ["-j", "RETURN"];
        append(program, "nat", chain, &["-i", &self.device], &skip)?;
        for address in &family.excludes {
            append(program, "nat", chain, &["-d", &address.to_string()], &skip)?;
        }
        for name in &self.exclude_interface {
            append(program, "nat", chain, &["-i", name], &skip)?;
        }
        for uid in &self.exclude_uid {
            append(
                program,
                "nat",
                chain,
                &["-m", "owner", "--uid-owner", &uid_arg(uid)],
                &skip,
            )?;
        }
        if let Some(address) = family.dns {
            self.prerouting(
                family,
                &[
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "-j",
                    "DNAT",
                    "--to",
                    &address.to_string(),
                ],
            )?;
        }
        append(
            program,
            "nat",
            chain,
            &["-m", "addrtype", "--dst-type", "LOCAL"],
            &skip,
        )?;
        self.prerouting(family, &redirect)?;
        installed.jump(program, "nat", "PREROUTING", chain)
    }

    fn prerouting(&self, family: &Family, action: &[&str]) -> Result<(), String> {
        let append_rule =
            |fields: &[&str]| append(family.program, "nat", "mihomo-prerouting", fields, action);
        if !family.includes.is_empty() {
            for address in &family.includes {
                append_rule(&["-d", &address.to_string()])?;
            }
        } else if self.include_interface.is_empty() && self.include_uid.is_empty() {
            append_rule(&[])?;
        } else {
            for name in &self.include_interface {
                append_rule(&["-i", name])?;
            }
            for uid in &self.include_uid {
                append_rule(&["-m", "owner", "--uid-owner", &uid_arg(uid)])?;
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn uid_arg(uid: &RangeInclusive<u32>) -> String {
    if uid.start() == uid.end() {
        uid.start().to_string()
    } else {
        format!("{}-{}", uid.start(), uid.end())
    }
}

fn append(
    program: &'static str,
    table: &str,
    chain: &str,
    matches: &[&str],
    action: &[&str],
) -> Result<(), String> {
    let mut args = vec!["-t", table, "-A", chain];
    args.extend_from_slice(matches);
    args.extend_from_slice(action);
    Invocation::new(program, &args).run().map(|_| ())
}

#[derive(Default)]
struct InstalledRules {
    cleanup: Vec<Invocation>,
}

impl InstalledRules {
    fn output(&mut self, program: &'static str, device: &str, port: &str) -> Result<(), String> {
        self.chain(program, "nat", "mihomo-output")?;
        append(
            program,
            "nat",
            "mihomo-output",
            &["-o", device],
            &["-p", "tcp", "-j", "REDIRECT", "--to-ports", port],
        )?;
        self.jump(program, "nat", "OUTPUT", "mihomo-output")
    }

    fn chain(&mut self, program: &'static str, table: &str, chain: &str) -> Result<(), String> {
        Invocation::new(program, &["-t", table, "-N", chain]).run()?;
        self.cleanup
            .push(Invocation::new(program, &["-t", table, "-X", chain]));
        self.cleanup
            .push(Invocation::new(program, &["-t", table, "-F", chain]));
        Ok(())
    }

    fn jump(
        &mut self,
        program: &'static str,
        table: &str,
        parent: &str,
        child: &str,
    ) -> Result<(), String> {
        Invocation::new(program, &["-t", table, "-I", parent, "-j", child]).run()?;
        self.cleanup.push(Invocation::new(
            program,
            &["-t", table, "-D", parent, "-j", child],
        ));
        Ok(())
    }
}

impl Drop for InstalledRules {
    fn drop(&mut self) {
        for command in self.cleanup.drain(..).rev() {
            if let Err(error) = command.run() {
                crate::log_line(
                    LogLevel::Warning.as_str(),
                    &format!("clean up TUN redirect: {error}"),
                );
            }
        }
    }
}
