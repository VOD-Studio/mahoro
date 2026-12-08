//! Compiles daemon DNS fallback filters using its configured geodata files.

use std::path::{Path, PathBuf};

use mahoro_dns::fallback::{DnsFallback, GeoIpFilter};
use mahoro_dns::resolver::NameServer;
use mahoro_rules::geodata::loader::{
    LoaderKind, SiteMatcherKind, build_geoip_matcher_from_bytes, build_geosite_matcher_from_bytes,
    load_ip_from_path, load_site_from_path,
};
use mahoro_rules::mmdb::{self, IpReader};

use crate::config::RawConfig;
use crate::resource::ResourceFile;
use crate::resource::http::{HttpResource, HttpSettings};

#[derive(Clone, Copy)]
enum Geodata {
    GeoIp,
    GeoSite,
    Mmdb,
}

impl Geodata {
    fn path(self, home: &Path) -> PathBuf {
        let names: &[&str] = match self {
            Self::GeoIp => &["GeoIP.dat"],
            Self::GeoSite => &["GeoSite.dat"],
            Self::Mmdb => &["geoip.metadb", "Country.mmdb", "geoip.db"],
        };
        data_path(home, names)
    }

    fn url(self, raw: &RawConfig) -> &str {
        match self {
            Self::GeoIp => &raw.geox_url.geoip,
            Self::GeoSite => &raw.geox_url.geosite,
            Self::Mmdb => &raw.geox_url.mmdb,
        }
    }

    fn available(self, path: &Path, loader: LoaderKind) -> bool {
        match self {
            Self::GeoIp => load_ip_from_path(path, "cn", loader).is_ok(),
            Self::GeoSite => load_site_from_path(path, "cn", loader).is_ok(),
            Self::Mmdb => mmdb::verify(path),
        }
    }

    fn validate(
        self,
        bytes: &[u8],
        loader: LoaderKind,
        matcher: SiteMatcherKind,
    ) -> Result<(), String> {
        match self {
            Self::GeoIp => build_geoip_matcher_from_bytes(bytes, "cn", loader)
                .map(|_| ())
                .map_err(|error| error.to_string()),
            Self::GeoSite => build_geosite_matcher_from_bytes(bytes, "cn", loader, matcher)
                .map(|_| ())
                .map_err(|error| error.to_string()),
            Self::Mmdb => IpReader::from_bytes(bytes.to_vec())
                .map(|_| ())
                .map_err(|error| error.to_string()),
        }
    }
}

fn fallback_geodata(raw: &RawConfig) -> impl Iterator<Item = Geodata> {
    let filters = &raw.dns.fallback_filter;
    let has_fallback = !raw.dns.fallback.is_empty();
    [
        (has_fallback && filters.geoip && !filters.geoip_code.eq_ignore_ascii_case("lan"))
            .then_some(if raw.geodata_mode {
                Geodata::GeoIp
            } else {
                Geodata::Mmdb
            }),
        (has_fallback && !filters.geosite.is_empty()).then_some(Geodata::GeoSite),
    ]
    .into_iter()
    .flatten()
}

pub(crate) fn needs_geodata(raw: &RawConfig) -> bool {
    fallback_geodata(raw).next().is_some()
}

pub(crate) async fn prepare_geodata(raw: &RawConfig, home: &Path) -> Result<(), String> {
    let loader = LoaderKind::parse(&raw.geodata_loader);
    let matcher = SiteMatcherKind::parse(&raw.geosite_matcher);
    let settings = HttpSettings::from(raw);
    for kind in fallback_geodata(raw) {
        let path = kind.path(home);
        let existing = path.clone();
        let available = tokio::task::spawn_blocking(move || kind.available(&existing, loader))
            .await
            .map_err(|error| error.to_string())?;
        if available {
            continue;
        }
        let filename = path.file_name().expect("geodata filename");
        let file = ResourceFile::new(home, Path::new(filename))?;
        let resource = HttpResource::for_geodata(kind.url(raw), file)?;
        resource
            .refresh(
                None,
                &settings,
                None,
                move |bytes| kind.validate(bytes, loader, matcher),
                |_| {},
            )
            .await
            .map_err(|error| format!("can't download {}: {error}", path.display()))?;
    }
    Ok(())
}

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
        let path = Geodata::GeoSite.path(home);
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
        let bytes = read_data(&Geodata::GeoIp.path(home))?;
        return build_geoip_matcher_from_bytes(&bytes, &country, loader)
            .map(GeoIpFilter::Dat)
            .map_err(|error| error.to_string());
    }
    let path = Geodata::Mmdb.path(home);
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
