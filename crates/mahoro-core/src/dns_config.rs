//! Compiles daemon DNS fallback filters using its configured geodata files.

use std::path::{Path, PathBuf};

use mahoro_dns::fallback::{DnsFallback, GeoIpFilter};
use mahoro_dns::resolver::NameServer;
use mahoro_rules::geodata::loader::{
    LoaderKind, SiteMatcherKind, build_geoip_matcher_from_bytes, build_geosite_matcher_from_bytes,
};
use mahoro_rules::mmdb::IpReader;

use crate::config::RawConfig;

pub(crate) fn fallback(raw: &RawConfig, home: &Path) -> Result<DnsFallback, String> {
    if raw.dns.fallback.is_empty() {
        return Ok(DnsFallback::default());
    }
    let nameservers = raw
        .dns
        .fallback
        .iter()
        .enumerate()
        .map(|(index, server)| {
            NameServer::parse(server)
                .map_err(|error| format!("DNS NameServer[{index}] format error: {error}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut fallback = DnsFallback {
        nameservers,
        lazy: raw.dns.fallback_lazy_query,
        ..Default::default()
    };
    let filters = &raw.dns.fallback_filter;
    for (index, prefix) in filters.ipcidr.iter().enumerate() {
        fallback
            .cidrs
            .add_ip_cidr_str(prefix)
            .map_err(|error| format!("DNS FallbackIP[{index}] format error: {error}"))?;
    }
    fallback.cidrs.merge();
    for (index, domain) in filters.domain.iter().enumerate() {
        fallback
            .domains
            .insert(domain, ())
            .map_err(|error| format!("DNS FallbackDomain[{index}] format error: {error}"))?;
    }
    let loader = LoaderKind::parse(&raw.geodata_loader);
    if filters.geoip {
        fallback.geoip = Some(
            load_geoip(raw, home, loader)
                .map_err(|error| format!("load GeoIP dns fallback filter error: {error}"))?,
        );
    }
    if !filters.geosite.is_empty() {
        let path = data_path(home, &["GeoSite.dat"]);
        let bytes = read_data(&path)?;
        let matcher = SiteMatcherKind::parse(&raw.geosite_matcher);
        for (index, site) in filters.geosite.iter().enumerate() {
            fallback.geosites.push(
                build_geosite_matcher_from_bytes(&bytes, site, loader, matcher).map_err(
                    |error| format!("DNS FallbackGeosite[{index}] format error: {error}"),
                )?,
            );
        }
    }
    Ok(fallback)
}

fn load_geoip(raw: &RawConfig, home: &Path, loader: LoaderKind) -> Result<GeoIpFilter, String> {
    let country = raw.dns.fallback_filter.geoip_code.to_ascii_lowercase();
    if country == "lan" {
        return Ok(GeoIpFilter::Lan);
    }
    if raw.geodata_mode {
        let bytes = read_data(&data_path(home, &["GeoIP.dat"]))?;
        return build_geoip_matcher_from_bytes(&bytes, &country, loader)
            .map(GeoIpFilter::Dat)
            .map_err(|error| error.to_string());
    }
    let path = data_path(home, &["geoip.metadb", "Country.mmdb", "geoip.db"]);
    let reader = IpReader::open(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    Ok(GeoIpFilter::Mmdb {
        reader: Box::new(reader),
        country,
    })
}

fn data_path(home: &Path, names: &[&str]) -> PathBuf {
    std::fs::read_dir(home)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_type().is_ok_and(|kind| !kind.is_dir())
                && names
                    .iter()
                    .any(|name| entry.file_name().eq_ignore_ascii_case(name))
        })
        .map(|entry| entry.path())
        .min()
        .unwrap_or_else(|| home.join(names[0]))
}

fn read_data(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}
