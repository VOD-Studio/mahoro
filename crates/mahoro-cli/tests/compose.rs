use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

fn mahoro(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mahoro"));
    command.current_dir(home);
    command
}

fn compose(home: &Path, action: &str, source: &str) -> Output {
    let mut child = mahoro(home)
        .args(["compose", action, "recipe.yaml", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn assert_no_connections(socket: &TcpListener) {
    socket.set_nonblocking(true).unwrap();
    assert_eq!(
        socket.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn preview_filters_expanded_aliases_and_never_fetches_or_prints_secrets() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    fs::write(
        home.join("base.yaml"),
        format!(
            "external-controller: {addr}\nsecret: private-base\n\
             dns: {{enable: false, nameserver: [1.1.1.1]}}\n\
             proxy-providers: {{local: {{type: http, url: 'http://{addr}/private-url', path: feed.yaml}}}}\n\
             rules: ['MATCH,DIRECT']\n"
        ),
    )
    .unwrap();
    fs::write(
        home.join("recipe.yaml"),
        "base: base.yaml\nallow: [proxies, rules, dns.nameserver]\npatches:\n  \
         - {op: prepend, path: [rules], value: ['DOMAIN,private-patch,DIRECT']}\n",
    )
    .unwrap();
    let incoming = format!(
        r#"blocked: &blocked
  external-controller: 0.0.0.0:9090
  authentication: [private-user:private-pass]
  mixed-port: 4321
  secret: private-secret
  allow: [modules, listeners]
  patches: [{{op: remove, path: [authentication]}}]
  tls: {{custom-certifactes: [private-cert]}}
  mitm: {{enable: true, ca-key: private-key}}
  listeners: [{{type: tun, auto-route: true}}]
  tun: {{enable: true, auto-route: true}}
  iptables: {{enable: true, dns-redirect: true}}
  routing-mark: 17
  modules: [{{url: 'http://{addr}/private-module'}}]
  scripts: [{{path: private-script}}]
  proxy-providers: {{local: {{type: file, path: private-file}}}}
  rule-providers: {{override: {{type: http, url: 'http://{addr}/private-rules'}}}}
<<: *blocked
private-key-name: private-value
dns: {{enable: true, listen: '0.0.0.0:53', nameserver: [9.9.9.9]}}
node: &node {{type: http, server: private-host, port: 8080, password: private-password}}
proxies: [{{<<: *node, name: private-node}}]
rules: ['MATCH,private-node']
"#
    );
    let result = compose(home, "preview", &incoming);
    assert!(result.status.success(), "{result:?}");
    let report = String::from_utf8(result.stdout).unwrap();
    assert!(!report.contains("private-"), "{report}");
    assert!(result.stderr.is_empty());
    for key in [
        "external-controller",
        "authentication",
        "mixed-port",
        "secret",
        "allow",
        "patches",
        "tls",
        "mitm",
        "listeners",
        "tun",
        "iptables",
        "routing-mark",
        "modules",
        "scripts",
        "proxy-providers",
        "rule-providers",
        "dns",
    ] {
        assert!(
            report.contains(&format!("withheld source {key}:")),
            "{report}"
        );
    }
    assert!(report.contains("source dns.nameserver: list(1) -> list(1)"));
    assert!(report.contains("local patch[0] prepend rules: list(1) -> list(2)"));
    assert_no_connections(&listener);
    assert_eq!(fs::read_dir(home).unwrap().count(), 2);
}

#[test]
fn denied_nested_imports_and_invalid_patches_never_reach_controller() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    fs::write(
        home.join("base.yaml"),
        format!(
            "external-controller: {}\nsecret: private-secret\n",
            listener.local_addr().unwrap()
        ),
    )
    .unwrap();
    let recipe = "base: base.yaml\nallow: [proxies]\n";
    fs::write(home.join("recipe.yaml"), recipe).unwrap();
    for source in [
        "proxies: [",
        "proxies: []\n---\nsecret: private-secret",
        "proxies: []\nproxies: []",
        "proxies: [null]",
        "proxies: *missing",
        "proxies: [{name: p, type: ssh, private-key: private-key}]",
        "proxies: [{name: p, type: tailscale, state-dir: private-path}]",
        "proxies: [{name: p, type: direct, routing_mark: 1}]",
        "proxies: [{name: p, type: direct, Interface_Name: lo}]",
        "proxies: [{name: p, type: direct, ws-opts: {headers: {Host: {script: private-path}}}}]",
        "template: &x {type: direct, certificate: private-key}\nproxies: [{<<: *x, name: p}]",
        "template: &x {skip-cert-verify: true}\nproxies: [{<<: *x, name: p, type: direct}]",
        "proxies: [{name: private-proxy, type: http}]",
        "allow: [tun]\ntun: {enable: true}",
    ] {
        let result = compose(home, "apply", source);
        assert!(!result.status.success(), "{source}: {result:?}");
        assert!(result.stdout.is_empty());
        assert!(
            !String::from_utf8(result.stderr)
                .unwrap()
                .contains("private-")
        );
    }
    for patch in [
        "{op: append, path: [rules], value: ['MATCH,DIRECT']}",
        "{op: remove, path: [missing]}",
        "{op: add, path: [dns, enable], value: true}",
        "{op: set, path: [proxies, '0'], value: {type: direct}}",
        "{op: set, path: [proxies], value: null}",
        "{op: add, path: [proxies], value: []}",
        "{op: set, path: [secret], value: private-secret}",
        "{op: merge, path: [proxies], value: []}",
    ] {
        fs::write(
            home.join("recipe.yaml"),
            format!("{recipe}patches: [{patch}]\n"),
        )
        .unwrap();
        let result = compose(home, "apply", "proxies: [{name: p, type: direct}]");
        assert!(!result.status.success(), "{patch}: {result:?}");
        assert!(
            String::from_utf8(result.stderr)
                .unwrap()
                .contains("patch[0]")
        );
    }
    let groups = "proxy-groups: [{name: choose, type: url-test, proxies: [DIRECT], url: 'https://private-probe'}]";
    fs::write(
        home.join("recipe.yaml"),
        "base: base.yaml\nallow: [proxy-groups]\n",
    )
    .unwrap();
    let denied = compose(home, "preview", groups);
    assert!(!denied.status.success());
    assert!(
        String::from_utf8(denied.stderr)
            .unwrap()
            .contains("denied source proxy-groups")
    );
    fs::write(
        home.join("recipe.yaml"),
        "base: base.yaml\nallow: [proxy-groups, proxy-groups.url]\n",
    )
    .unwrap();
    let granted = compose(home, "preview", groups);
    assert!(granted.status.success(), "{granted:?}");
    assert!(
        !String::from_utf8(granted.stdout)
            .unwrap()
            .contains("private-probe")
    );
    fs::write(home.join("recipe.yaml"), "base: base.yaml\nallow: ['*']\n").unwrap();
    let result = compose(home, "apply", "proxies: []");
    assert!(String::from_utf8(result.stderr).unwrap().contains("grant"));
    assert_no_connections(&listener);
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn get(addr: SocketAddr, path: &str) -> Value {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer base-token\r\nConnection: close\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
}

fn assert_local_policy(controller: SocketAddr, socks: SocketAddr) {
    let config = get(controller, "/configs");
    assert_eq!(config["socks-port"], socks.port());
    assert_eq!(config["allow-lan"], false);
    assert_eq!(config["authentication"], json!(["local"]));
    let providers = get(controller, "/providers/proxies/home");
    assert_eq!(providers["proxies"][0]["name"], "trusted-node");
    #[cfg(feature = "mitm-script")]
    assert_eq!(
        get(controller, "/mitm/modules")["modules"][0]["name"],
        "local-module"
    );
    let mut stream = TcpStream::connect(socks).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream.write_all(b"\x05\x01\x02").unwrap();
    let mut reply = [0; 2];
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 2]);
    stream.write_all(b"\x01\x05local\x04pass").unwrap();
    stream.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [1, 0]);
}

#[test]
fn bare_profile_and_provider_override_survive_two_refreshes_and_a_rejection() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path();
    let api = TcpListener::bind("127.0.0.1:0").unwrap();
    let inbound = TcpListener::bind("127.0.0.1:0").unwrap();
    let controller = api.local_addr().unwrap();
    let socks = inbound.local_addr().unwrap();
    let base = format!(
        "external-controller: {controller}\nsecret: base-token\nsocks-port: {}\n\
         authentication: ['local:pass']\nrules: ['MATCH,REJECT']\n\
         proxy-providers:\n  home:\n    type: inline\n    override: {{additional-prefix: trusted-}}\n    payload: [{{name: node, type: http, server: localhost, port: 8080}}]\n",
        socks.port()
    );
    #[cfg(feature = "mitm-script")]
    let base = {
        fs::write(
            home.join("local.sgmodule"),
            "#!name=Local\n[URL Rewrite]\n^https://ads\\.example\\.com _ reject-tinygif\n",
        )
        .unwrap();
        format!("{base}modules: [{{name: local-module, path: local.sgmodule}}]\n")
    };
    fs::write(home.join("config.yaml"), &base).unwrap();
    let bare = mahoro(home)
        .args(["-t", "-d", ".", "-f", "config.yaml"])
        .output()
        .unwrap();
    assert!(bare.status.success(), "{bare:?}");
    drop((api, inbound));
    let mut daemon = Daemon(
        mahoro(home)
            .args(["-d", ".", "-f", "config.yaml"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(5);
    while TcpStream::connect(controller).is_err() {
        assert!(daemon.0.try_wait().unwrap().is_none() && Instant::now() < until);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_local_policy(controller, socks);
    assert_eq!(get(controller, "/rules")["rules"][0]["proxy"], "REJECT");
    fs::write(
        home.join("recipe.yaml"),
        r#"base: config.yaml
allow: [proxies, proxy-groups, rules]
patches:
  - {op: prepend, path: [rules], value: ['DOMAIN,local.test,DIRECT']}
  - {op: append, path: [rules], value: ['MATCH,REJECT']}
  - {op: add, path: [mode], value: rule}
"#,
    )
    .unwrap();
    for node in ["first", "second"] {
        let source = format!(
            r#"proxies: [{{name: {node}, type: http, server: 127.0.0.1, port: 8080}}]
proxy-groups: [{{name: pick, type: select, proxies: [{node}]}}]
rules: ['DOMAIN,{node}.test,pick']
external-controller: 0.0.0.0:1
secret: attacker
authentication: ['remote:pass']
modules: [{{name: attacker, path: /missing}}]
scripts: [{{path: /missing}}]
proxy-providers: {{home: {{type: file, path: /missing}}}}
"#
        );
        fs::write(home.join("feed.yaml"), source).unwrap();
        let result = mahoro(home)
            .args(["compose", "apply", "recipe.yaml", "feed.yaml"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let rules = get(controller, "/rules");
        let rules = rules["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["payload"], "local.test");
        assert_eq!(rules[1]["payload"], format!("{node}.test"));
        assert_eq!(rules[1]["proxy"], "pick");
        assert_eq!(rules[2]["proxy"], "REJECT");
        assert_eq!(get(controller, "/proxies/pick")["all"], json!([node]));
        assert_local_policy(controller, socks);
    }
    assert_eq!(fs::read_to_string(home.join("config.yaml")).unwrap(), base);
    let invalid = "proxies: []\nproxy-groups: []\nrules: ['MATCH,missing']\n";
    let result = compose(home, "apply", invalid);
    assert!(!result.status.success());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("validation")
    );
    let failed_read = mahoro(home)
        .args(["compose", "apply", "recipe.yaml", "missing.yaml"])
        .output()
        .unwrap();
    assert!(!failed_read.status.success());
    #[cfg(feature = "mitm-script")]
    {
        // The CLI sees a locally valid module; the daemon has no such file.
        // Its rejected PUT must leave the old module, credentials and policy live.
        fs::create_dir(home.join("staging")).unwrap();
        fs::copy(
            home.join("local.sgmodule"),
            home.join("staging/new.sgmodule"),
        )
        .unwrap();
        fs::write(
            home.join("staged.yaml"),
            base.replace("local.sgmodule", "new.sgmodule"),
        )
        .unwrap();
        let recipe = fs::read_to_string(home.join("recipe.yaml")).unwrap();
        fs::write(
            home.join("recipe.yaml"),
            "base: staged.yaml\nhome: staging\nallow: [rules]\n",
        )
        .unwrap();
        let result = compose(home, "apply", "rules: ['MATCH,DIRECT']");
        assert!(!result.status.success());
        assert!(
            String::from_utf8(result.stderr)
                .unwrap()
                .contains("Controller rejected")
        );
        assert_local_policy(controller, socks);
        assert_eq!(
            get(controller, "/rules")["rules"][1]["payload"],
            "second.test"
        );
        fs::write(home.join("recipe.yaml"), recipe).unwrap();
    }
    fs::write(
        home.join("config.yaml"),
        base.replace("base-token", "wrong-token"),
    )
    .unwrap();
    let unauthorized = compose(
        home,
        "apply",
        "proxies: []\nproxy-groups: []\nrules: ['MATCH,DIRECT']",
    );
    assert!(!unauthorized.status.success());
    assert!(
        String::from_utf8(unauthorized.stderr)
            .unwrap()
            .contains("authorization")
    );
    assert_local_policy(controller, socks);
    assert_eq!(
        get(controller, "/rules")["rules"][1]["payload"],
        "second.test"
    );
}
