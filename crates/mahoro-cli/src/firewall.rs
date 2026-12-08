//! Linux policy routing and iptables rules installed by the daemon's TPROXY configuration.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};

use mahoro_core::config::RawConfig;
use mahoro_rules::cidr::IpPrefix;

const MARK: &str = "0x2d0";
const MARK_MASK: &str = "0x2d0/0x2d0";
const DIVERT: &str = "mihomo_divert";
const PREROUTING: &str = "mihomo_prerouting";
const OUTPUT: &str = "mihomo_output";
const DNS_OUTPUT: &str = "mihomo_dns_output";

const LOCAL_NETWORKS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
];

#[derive(PartialEq, Eq)]
struct Plan {
    interface: String,
    bypass: Vec<String>,
    proxy_port: u16,
    dns_port: Option<u16>,
    dialer_mark: i32,
}

impl Plan {
    fn from_config(raw: &RawConfig) -> Result<Option<Self>, String> {
        if !raw.iptables.enable {
            return Ok(None);
        }
        if raw.tun.enable {
            return Err("when tun is enabled, iptables cannot be set automatically".to_owned());
        }
        if raw.tproxy_port == 0 {
            return Err("tproxy-port must be greater than zero".to_owned());
        }
        let dns_port = if raw.iptables.dns_redirect {
            if !raw.dns.enable {
                return Err("DNS server must be enable".to_owned());
            }
            Some(
                raw.dns
                    .listen
                    .parse::<SocketAddr>()
                    .map_err(|_| "DNS server must be correct".to_owned())?
                    .port(),
            )
        } else {
            None
        };
        let interface = if raw.iptables.inbound_interface.is_empty() {
            "lo".to_owned()
        } else {
            raw.iptables.inbound_interface.clone()
        };
        let bypass = raw
            .iptables
            .bypass
            .iter()
            .filter_map(|cidr| match cidr.parse::<IpPrefix>() {
                Ok(prefix) if prefix.addr().is_ipv4() => Some(prefix.to_string()),
                _ => {
                    eprintln!("[IPTABLES] invalid IPv4 bypass: {cidr}");
                    None
                }
            })
            .collect();
        Ok(Some(Self {
            interface,
            bypass,
            proxy_port: raw.tproxy_port,
            dns_port,
            dialer_mark: raw.effective_routing_mark(),
        }))
    }
}

#[derive(Clone, Default)]
pub(crate) struct Firewall(Arc<Mutex<Installed>>);

impl Firewall {
    /// Validates automatic firewall options before binding sockets or applying routing rules.
    pub(crate) fn validate(raw: &RawConfig) -> Result<(), String> {
        Plan::from_config(raw).map(|_| ())
    }

    /// Uses the port that was actually bound. A stopped listener has no active rules.
    pub(crate) async fn configure(&self, raw: &RawConfig) -> Result<(), String> {
        let plan = if raw.tproxy_port == 0 {
            None
        } else {
            Plan::from_config(raw)?
        };
        self.replace(plan).await
    }

    pub(crate) async fn stop(&self) -> Result<(), String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stopped = true;
        self.replace(None).await
    }

    async fn replace(&self, plan: Option<Plan>) -> Result<(), String> {
        // Most configurations never use iptables.
        if plan.is_none()
            && self
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .undo
                .is_empty()
        {
            return Ok(());
        }
        let state = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let mut state = state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.stopped && plan.is_some() {
                return Err("firewall is shutting down".to_owned());
            }
            state.replace(plan)
        })
        .await
        .map_err(|error| error.to_string())?
    }
}

struct Invocation {
    program: &'static str,
    args: Vec<String>,
}

impl Invocation {
    fn new(program: &'static str, args: &[&str]) -> Self {
        Self {
            program,
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        }
    }

    fn run(&self) -> Result<Vec<u8>, String> {
        let command = || format!("{} {}", self.program, self.args.join(" "));
        let output = Command::new(self.program)
            .args(&self.args)
            .output()
            .map_err(|error| format!("{}: {error}", command()))?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        Err(format!(
            "{}: {}",
            command(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

#[derive(Default)]
struct Installed {
    plan: Option<Plan>,
    undo: Vec<Invocation>,
    stopped: bool,
}

impl Installed {
    fn replace(&mut self, plan: Option<Plan>) -> Result<(), String> {
        if self.plan == plan && (plan.is_some() || self.undo.is_empty()) {
            return Ok(());
        }
        let previous = self.plan.take();
        self.clear()?;
        let Some(plan) = plan else {
            return Ok(());
        };
        match self.install(&plan) {
            Ok(()) => {
                self.plan = Some(plan);
                Ok(())
            }
            Err(error) => {
                if let Err(cleanup) = self.clear() {
                    return Err(format!("{error}; removing partial firewall: {cleanup}"));
                }
                if let Some(previous) = previous {
                    if let Err(restore) = self.install(&previous) {
                        let cleanup = self.clear();
                        let suffix = cleanup
                            .err()
                            .map_or_else(String::new, |error| format!("; cleanup: {error}"));
                        return Err(format!(
                            "{error}; restoring previous firewall: {restore}{suffix}"
                        ));
                    }
                    self.plan = Some(previous);
                }
                Err(error)
            }
        }
    }

    fn clear(&mut self) -> Result<(), String> {
        let mut remaining = Vec::new();
        let mut errors = Vec::new();
        for command in self.undo.drain(..).rev() {
            if let Err(error) = command.run() {
                errors.push(error);
                remaining.push(command);
            }
        }
        remaining.reverse();
        self.undo = remaining;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n"))
        }
    }

    fn install(&mut self, plan: &Plan) -> Result<(), String> {
        Invocation::new("iptables", &["-V"]).run().map_err(|_| {
            "current operations system [linux] are not support iptables or command iptables does not exist".to_owned()
        })?;
        if !Invocation::new(
            "ip",
            &["-f", "inet", "rule", "show", "fwmark", MARK, "lookup", MARK],
        )
        .run()?
        .is_empty()
        {
            return Err(format!(
                "policy routing rule for mark {MARK} already exists"
            ));
        }
        self.ip("rule", &["fwmark", MARK, "lookup", MARK])?;
        self.ip(
            "route",
            &["local", "default", "dev", &plan.interface, "table", MARK],
        )?;

        let owner = format!("mahoro-tproxy-{}", std::process::id());
        let external = plan.interface != "lo";
        let proxy_port = plan.proxy_port.to_string();
        let dns_port = plan.dns_port.map(|port| port.to_string());
        let dialer_mark = format!("{:#x}", plan.dialer_mark);

        if external {
            for args in [
                vec![
                    "-o",
                    &plan.interface,
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "RELATED,ESTABLISHED",
                ],
                vec!["-o", &plan.interface],
                vec!["-i", &plan.interface, "!", "-o", &plan.interface],
                vec!["-i", &plan.interface, "-o", &plan.interface],
            ] {
                self.hook("filter", "-A", "FORWARD", &args, &owner, &["-j", "ACCEPT"])?;
            }
        }
        self.chain("mangle", DIVERT)?;
        self.rule("mangle", DIVERT, &["-j", "MARK", "--set-mark", MARK])?;
        self.rule("mangle", DIVERT, &["-j", "ACCEPT"])?;

        self.chain("mangle", PREROUTING)?;
        self.rule(
            "mangle",
            PREROUTING,
            &["-s", "172.17.0.0/16", "-j", "RETURN"],
        )?;
        if dns_port.is_some() {
            for protocol in ["udp", "tcp"] {
                self.rule(
                    "mangle",
                    PREROUTING,
                    &["-p", protocol, "--dport", "53", "-j", "ACCEPT"],
                )?;
            }
        }
        self.rule(
            "mangle",
            PREROUTING,
            &["-m", "addrtype", "--dst-type", "LOCAL", "-j", "RETURN"],
        )?;
        self.bypass(PREROUTING, plan)?;
        for protocol in ["tcp", "udp"] {
            self.rule(
                "mangle",
                PREROUTING,
                &["-p", protocol, "-m", "socket", "-j", DIVERT],
            )?;
        }
        for protocol in ["tcp", "udp"] {
            self.rule(
                "mangle",
                PREROUTING,
                &[
                    "-p",
                    protocol,
                    "-j",
                    "TPROXY",
                    "--on-port",
                    &proxy_port,
                    "--tproxy-mark",
                    MARK_MASK,
                ],
            )?;
        }
        self.hook(
            "mangle",
            "-A",
            "PREROUTING",
            &[],
            &owner,
            &["-j", PREROUTING],
        )?;

        if let Some(port) = &dns_port {
            for protocol in ["tcp", "udp"] {
                self.hook(
                    "nat",
                    "-I",
                    "PREROUTING",
                    &[
                        "!",
                        "-s",
                        "172.17.0.0/16",
                        "!",
                        "-d",
                        "127.0.0.0/8",
                        "-p",
                        protocol,
                        "--dport",
                        "53",
                    ],
                    &owner,
                    &["-j", "REDIRECT", "--to-ports", port],
                )?;
            }
        }
        if external {
            self.hook(
                "nat",
                "-A",
                "POSTROUTING",
                &[
                    "-o",
                    &plan.interface,
                    "-m",
                    "addrtype",
                    "!",
                    "--src-type",
                    "LOCAL",
                ],
                &owner,
                &["-j", "MASQUERADE"],
            )?;
        }

        self.chain("mangle", OUTPUT)?;
        self.rule(
            "mangle",
            OUTPUT,
            &["-m", "mark", "--mark", &dialer_mark, "-j", "RETURN"],
        )?;
        if dns_port.is_some() {
            self.rule(
                "mangle",
                OUTPUT,
                &[
                    "-p",
                    "udp",
                    "-m",
                    "multiport",
                    "--dports",
                    "53,123,137",
                    "-j",
                    "ACCEPT",
                ],
            )?;
            self.rule(
                "mangle",
                OUTPUT,
                &["-p", "tcp", "--dport", "53", "-j", "ACCEPT"],
            )?;
        }
        for address_type in ["LOCAL", "BROADCAST"] {
            self.rule(
                "mangle",
                OUTPUT,
                &["-m", "addrtype", "--dst-type", address_type, "-j", "RETURN"],
            )?;
        }
        self.bypass(OUTPUT, plan)?;
        for protocol in ["tcp", "udp"] {
            self.rule(
                "mangle",
                OUTPUT,
                &["-p", protocol, "-j", "MARK", "--set-mark", MARK],
            )?;
        }
        self.hook(
            "mangle",
            "-I",
            "OUTPUT",
            &["-o", &plan.interface],
            &owner,
            &["-j", OUTPUT],
        )?;

        if let Some(port) = &dns_port {
            self.chain("nat", DNS_OUTPUT)?;
            self.rule(
                "nat",
                DNS_OUTPUT,
                &["-m", "mark", "--mark", &dialer_mark, "-j", "RETURN"],
            )?;
            self.rule("nat", DNS_OUTPUT, &["-s", "172.17.0.0/16", "-j", "RETURN"])?;
            for protocol in ["udp", "tcp"] {
                self.rule(
                    "nat",
                    DNS_OUTPUT,
                    &["-p", protocol, "-j", "REDIRECT", "--to-ports", port],
                )?;
            }
            for protocol in ["tcp", "udp"] {
                self.hook(
                    "nat",
                    "-I",
                    "OUTPUT",
                    &["-p", protocol, "--dport", "53"],
                    &owner,
                    &["-j", DNS_OUTPUT],
                )?;
            }
        }
        if external {
            Invocation::new("sysctl", &["-w", "net.ipv4.ip_forward=1"]).run()?;
        }
        Ok(())
    }

    fn ip(&mut self, object: &str, args: &[&str]) -> Result<(), String> {
        self.change("ip", &["-f", "inet", object], "add", "del", args)
    }

    fn chain(&mut self, table: &str, name: &str) -> Result<(), String> {
        self.change("iptables", &["-w", "2", "-t", table], "-N", "-X", &[name])
    }

    fn rule(&mut self, table: &str, chain: &str, args: &[&str]) -> Result<(), String> {
        let arguments: Vec<_> = std::iter::once(chain).chain(args.iter().copied()).collect();
        self.change(
            "iptables",
            &["-w", "2", "-t", table],
            "-A",
            "-D",
            &arguments,
        )
    }

    fn hook(
        &mut self,
        table: &str,
        operation: &str,
        builtin_chain: &str,
        args: &[&str],
        owner: &str,
        jump: &[&str],
    ) -> Result<(), String> {
        let arguments: Vec<_> = std::iter::once(builtin_chain)
            .chain(args.iter().copied())
            .chain(["-m", "comment", "--comment", owner])
            .chain(jump.iter().copied())
            .collect();
        self.change(
            "iptables",
            &["-w", "2", "-t", table],
            operation,
            "-D",
            &arguments,
        )
    }

    fn bypass(&mut self, chain: &str, plan: &Plan) -> Result<(), String> {
        for subnet in plan
            .bypass
            .iter()
            .map(String::as_str)
            .chain(LOCAL_NETWORKS.iter().copied())
        {
            self.rule("mangle", chain, &["-d", subnet, "-j", "RETURN"])?;
        }
        Ok(())
    }

    fn change(
        &mut self,
        program: &'static str,
        prefix: &[&str],
        operation: &str,
        inverse: &str,
        args: &[&str],
    ) -> Result<(), String> {
        let command = |action| {
            let arguments: Vec<_> = prefix
                .iter()
                .copied()
                .chain([action])
                .chain(args.iter().copied())
                .collect();
            Invocation::new(program, &arguments)
        };
        command(operation).run()?;
        self.undo.push(command(inverse));
        Ok(())
    }
}

impl Drop for Installed {
    fn drop(&mut self) {
        if let Err(error) = self.clear() {
            eprintln!("[IPTABLES] cleanup: {error}");
        }
    }
}
