#![cfg(feature = "embed")]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use mahoro_common::metadata::{InboundType, Metadata};
use mahoro_core::Geodata;
use mahoro_core::config::parse_and_validate_at;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;

fn tunnel(home: &Path, dat: bool, rules: &str) -> Arc<Tunnel> {
    let yaml = format!(
        "find-process-mode: 'off'\ngeodata-mode: {dat}\nrules:\n{rules}\n - MATCH,DIRECT\n"
    );
    let config = parse_and_validate_at(yaml.as_bytes(), home).unwrap();
    Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home).unwrap()
}

async fn rule(tunnel: &Tunnel, host: &str, address: &str) -> usize {
    let metadata = Metadata {
        host: host.into(),
        dst_ip: Some(address.parse().unwrap()),
        dst_port: 443,
        inbound_type: InboundType::Tun,
        ..Default::default()
    };
    tunnel.dry_run_match(metadata).await.unwrap().rule_index
}

async fn install(tunnel: &Tunnel, kind: Geodata, bytes: Vec<u8>) {
    let geo = tunnel.geo_runtime().unwrap();
    let candidate = geo.prepare_update(kind, bytes).await.unwrap();
    geo.install(candidate).unwrap();
}

// 单个 CN 列表，规则分别为完整域名和 IPv4 /32。
fn site(domain: &str) -> Vec<u8> {
    let len = u8::try_from(domain.len()).unwrap();
    let mut bytes = vec![10, len + 10, 10, 2, b'C', b'N', 18, len + 4, 8, 3, 18, len];
    bytes.extend_from_slice(domain.as_bytes());
    bytes
}

fn ip(last: u8) -> Vec<u8> {
    vec![
        10, 14, 10, 2, b'C', b'N', 18, 8, 10, 4, 192, 0, 2, last, 16, 32,
    ]
}

// 单节点 MMDB：低半区无记录，高半区指向数据段第一条记录。
fn string(value: &str) -> Vec<u8> {
    let len = u8::try_from(value.len()).unwrap();
    let mut bytes = if len < 29 {
        vec![0x40 + len]
    } else {
        vec![0x5d, len - 29]
    };
    bytes.extend_from_slice(value.as_bytes());
    bytes
}

fn map(fields: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = vec![0xe0 + fields.len() as u8];
    for (name, value) in fields {
        bytes.extend(string(name));
        bytes.extend(value);
    }
    bytes
}

fn mmdb(kind: &str, description: bool, data: Vec<u8>) -> Vec<u8> {
    let mut bytes = vec![0, 0, 1, 0, 0, 17];
    bytes.extend([0; 16]);
    bytes.extend(data);
    bytes.extend(b"\xab\xcd\xefMaxMind.com");
    bytes.extend(map(&[
        ("binary_format_major_version", vec![0xa1, 2]),
        ("binary_format_minor_version", vec![0xa1, 0]),
        ("build_epoch", vec![1, 2, 1]),
        ("database_type", string(kind)),
        (
            "description",
            if description {
                map(&[("en", string("fixture"))])
            } else {
                map(&[])
            },
        ),
        ("ip_version", vec![0xa1, 4]),
        ("languages", vec![0, 4]),
        ("node_count", vec![0xc1, 1]),
        ("record_size", vec![0xa1, 24]),
    ]));
    bytes
}

fn country(code: &str) -> Vec<u8> {
    mmdb("Meta-geoip0", false, string(code))
}

fn asn(number: u16) -> Vec<u8> {
    let [high, low] = number.to_be_bytes();
    mmdb(
        "GeoLite2-ASN",
        true,
        map(&[("autonomous_system_number", vec![0xc2, high, low])]),
    )
}

#[tokio::test]
async fn detail_lookup_uses_local_readers_without_geo_rules_and_follows_updates() {
    for dat in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        fs::write(home.join("geoip.metadb"), country("cn")).unwrap();
        let tunnel = tunnel(home, dat, "");
        let geo = tunnel.geo_runtime().unwrap();
        let target = "192.0.2.1".parse().unwrap();
        assert_eq!(geo.lookup_ip(target), (vec!["cn".into()], String::new()));
        install(&tunnel, Geodata::Asn, asn(64512)).await;
        install(&tunnel, Geodata::Mmdb, country("us")).await;
        assert_eq!(geo.lookup_ip(target), (vec!["us".into()], "64512".into()));
        assert_eq!(geo.lookup_ip([1, 2, 3, 4].into()), Default::default());
        assert_eq!(rule(&tunnel, "", "192.0.2.1").await, 1);
    }
}

#[tokio::test]
async fn dat_commit_replaces_only_its_own_generation() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let sites = home.join("geosite.DAT");
    let ips = home.join("geoip.dat");
    fs::write(&sites, site("old.test")).unwrap();
    fs::write(&ips, ip(1)).unwrap();
    let tunnel = tunnel(
        home,
        true,
        " - GEOSITE,cn,REJECT\n - GEOIP,cn,REJECT,no-resolve",
    );
    let geo = tunnel.geo_runtime().unwrap();
    let old = "192.0.2.1";
    let new = "192.0.2.2";
    assert_eq!(rule(&tunnel, "old.test", old).await, 1);
    assert_eq!(rule(&tunnel, "new.test", old).await, 2);
    let candidate = geo
        .prepare_update(Geodata::GeoSite, site("new.test"))
        .await
        .unwrap();
    assert_eq!(fs::read(&sites).unwrap(), site("old.test"));
    assert_eq!(rule(&tunnel, "new.test", new).await, 3);
    // 移走另一类文件，验证更新不会误清其已加载的匹配器。
    fs::remove_file(&ips).unwrap();
    geo.install(candidate).unwrap();
    assert_eq!(fs::read(&sites).unwrap(), site("new.test"));
    assert_eq!(rule(&tunnel, "old.test", old).await, 2);
    assert_eq!(rule(&tunnel, "new.test", new).await, 1);
    install(&tunnel, Geodata::Mmdb, country("us")).await;
    assert_eq!(rule(&tunnel, "old.test", old).await, 2);
    install(&tunnel, Geodata::GeoIp, ip(2)).await;
    assert_eq!(fs::read(&ips).unwrap(), ip(2));
    assert_eq!(rule(&tunnel, "old.test", old).await, 3);
    assert_eq!(rule(&tunnel, "old.test", new).await, 2);
}

#[tokio::test]
async fn readers_are_installed_without_reopening_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let ip_file = home.join("Country.mmdb");
    let asn_file = home.join("ASN.mmdb");
    fs::write(&ip_file, country("cn")).unwrap();
    fs::write(&asn_file, asn(64512)).unwrap();
    let tunnel = tunnel(
        home,
        false,
        " - GEOIP,cn,REJECT,no-resolve\n - IP-ASN,64512,REJECT,no-resolve",
    );
    let address = "192.0.2.1";
    assert_eq!(rule(&tunnel, "", address).await, 1);
    install(&tunnel, Geodata::Mmdb, country("us")).await;
    assert_eq!(fs::read(&ip_file).unwrap(), country("us"));
    fs::remove_file(&ip_file).unwrap();
    assert_eq!(rule(&tunnel, "", address).await, 2);
    install(&tunnel, Geodata::Asn, asn(64513)).await;
    assert_eq!(rule(&tunnel, "", address).await, 3);
    install(&tunnel, Geodata::Asn, asn(64512)).await;
    fs::remove_file(&asn_file).unwrap();
    assert_eq!(rule(&tunnel, "", address).await, 2);
    install(
        &tunnel,
        Geodata::Mmdb,
        mmdb("sing-geoip", true, string("cn")),
    )
    .await;
    fs::remove_file(&ip_file).unwrap();
    install(&tunnel, Geodata::GeoIp, ip(2)).await;
    assert_eq!(rule(&tunnel, "", address).await, 1);
}

#[tokio::test]
async fn invalid_data_and_abandoned_candidates_never_replace_live_content() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("GeoSite.dat");
    fs::write(&path, site("old.test")).unwrap();
    let tunnel = tunnel(home, true, " - GEOSITE,cn,REJECT");
    let geo = tunnel.geo_runtime().unwrap();
    let mut invalid_pointer = country("cn");
    invalid_pointer[5] = 100;
    for (kind, bytes) in [
        (Geodata::GeoIp, site("other.test")),
        (Geodata::GeoSite, ip(7)),
        (Geodata::GeoSite, [site("new.test"), vec![10, 10]].concat()),
        (Geodata::Mmdb, invalid_pointer),
        (Geodata::Mmdb, mmdb("", false, string("cn"))),
        (Geodata::Mmdb, mmdb("sing-geoip", true, vec![0x4b, 0x61])),
        (Geodata::Asn, country("cn")),
        (Geodata::Asn, vec![]),
    ] {
        assert!(geo.prepare_update(kind, bytes).await.is_err(), "{kind:?}");
    }
    assert!(
        geo.prepare_update(Geodata::GeoSite, vec![0; 64 * 1024 * 1024 + 1])
            .await
            .is_err()
    );
    drop(
        geo.prepare_update(Geodata::GeoSite, site("new.test"))
            .await
            .unwrap(),
    );
    assert_eq!(home.read_dir().unwrap().count(), 1);
    assert_eq!(fs::read(path).unwrap(), site("old.test"));
    assert_eq!(rule(&tunnel, "old.test", "192.0.2.2").await, 1);
}

#[tokio::test]
async fn reload_and_rename_failure_leave_the_previous_generation_intact() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join("GeoSite.dat");
    fs::write(&path, site("old.test")).unwrap();
    let config =
        parse_and_validate_at(b"rules: ['GEOSITE,cn,REJECT', 'MATCH,DIRECT']", home).unwrap();
    let old =
        Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home).unwrap();
    let pending = old
        .geo_runtime()
        .unwrap()
        .prepare_update(Geodata::GeoSite, site("new.test"))
        .await
        .unwrap();
    let next = Tunnel::reload_validated_config_at(&config, None, &old, &config.raw, home).unwrap();
    let geo = next.geo_runtime().unwrap();
    assert!(geo.install(pending).is_err());
    assert_eq!(fs::read(&path).unwrap(), site("old.test"));
    let pending = geo
        .prepare_update(Geodata::GeoSite, site("new.test"))
        .await
        .unwrap();
    fs::rename(&path, home.join("backup")).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(geo.install(pending).is_err());
    assert!(path.is_dir());
    assert_eq!(rule(&next, "old.test", "192.0.2.2").await, 1);
    assert_eq!(rule(&next, "new.test", "192.0.2.2").await, 2);
    assert_eq!(home.read_dir().unwrap().count(), 2);
}

#[tokio::test]
async fn non_cn_candidate_survives_geodata_preparation() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let running = tunnel(home, true, "");
    let mut bytes = site("special.test");
    bytes[4..6].copy_from_slice(b"US");
    install(&running, Geodata::GeoSite, bytes).await;
    let config = parse_and_validate_at(
        b"geox-url: {geosite: 'invalid'}\nrules: ['GEOSITE,us,REJECT', 'MATCH,DIRECT']",
        home,
    )
    .unwrap();
    Tunnel::prepare_geodata(&config, home).await.unwrap();
    let next =
        Tunnel::from_validated_config_at(&config, None, ConnectionManager::new(), home).unwrap();
    assert_eq!(rule(&next, "special.test", "192.0.2.2").await, 1);
}

#[cfg(unix)]
#[tokio::test]
async fn geodata_cannot_overwrite_another_file_through_an_alias() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let protected = home.join("keep");
    fs::write(&protected, "unchanged").unwrap();
    std::os::unix::fs::symlink(&protected, home.join("GeoIP.dat")).unwrap();
    let tunnel = tunnel(home, true, "");
    assert!(
        tunnel
            .geo_runtime()
            .unwrap()
            .prepare_update(Geodata::GeoIp, ip(1))
            .await
            .is_err()
    );
    assert_eq!(fs::read(protected).unwrap(), b"unchanged");
}
