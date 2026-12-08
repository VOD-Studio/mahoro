use std::collections::HashMap;
use std::sync::LazyLock;

use super::ListenerTransport;

// The reference resolver uses these names even if the system services file is absent.
const DEFAULT_SERVICES: &str = "
domain       53/udp
ftp          21/tcp
ftps        990/tcp
gopher       70/tcp
http         80/tcp
https       443/tcp
imap2       143/tcp
imap3       220/tcp
imaps       993/tcp
pop3        110/tcp
pop3s       995/tcp
smtp         25/tcp
submissions 465/tcp
ssh          22/tcp
telnet       23/tcp
";

type ServicePorts = HashMap<ListenerTransport, HashMap<String, u16>>;

static PORTS: LazyLock<ServicePorts> = LazyLock::new(|| {
    let mut ports = HashMap::new();
    add_services(&mut ports, DEFAULT_SERVICES);
    #[cfg(unix)]
    let path = Some(std::path::PathBuf::from("/etc/services"));
    #[cfg(windows)]
    let path = std::env::var_os("SystemRoot")
        .map(|root| std::path::PathBuf::from(root).join("System32/drivers/etc/services"));
    #[cfg(not(any(unix, windows)))]
    let path = None::<std::path::PathBuf>;
    if let Some(path) = path
        && let Ok(contents) = std::fs::read(path)
    {
        add_services(&mut ports, &String::from_utf8_lossy(&contents));
    }
    ports
});

pub(super) fn lookup(transport: ListenerTransport, name: &str) -> Option<u16> {
    PORTS
        .get(&transport)?
        .get(&name.to_ascii_lowercase())
        .copied()
}

fn add_services(ports: &mut ServicePorts, contents: &str) {
    for line in contents.lines() {
        let entry = line.split_once('#').map_or(line, |(entry, _)| entry);
        let mut fields = entry.split_ascii_whitespace();
        let (Some(name), Some((port, network))) = (
            fields.next(),
            fields.next().and_then(|value| value.split_once('/')),
        ) else {
            continue;
        };
        let transport = match network {
            "tcp" => ListenerTransport::Tcp,
            "udp" => ListenerTransport::Udp,
            _ => continue,
        };
        let Ok(port) = port.parse::<std::num::NonZeroU16>() else {
            continue;
        };
        let names = ports.entry(transport).or_default();
        for name in std::iter::once(name).chain(fields) {
            names.insert(name.to_owned(), port.get());
        }
    }
}
