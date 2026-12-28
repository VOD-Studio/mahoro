//! DNS over HTTP for Tailscale's known HTTPS providers and peer API.
//! Both use numeric bootstrap addresses without invoking the system resolver.

use std::io::{self, Read};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use hickory_proto::op::Message;
use http::{Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use lru::LruCache;
use mahoro_tls::ca::default_crypto_provider;
use mahoro_transport::http_connection::HttpConnection;
use tower_service::Service;
use url::Url;

use super::{RunningDevice, unsupported};
use crate::adapter::{BoxFuture, BoxedStream};

const MAX_DNS_MESSAGE: usize = u16::MAX as usize;
const MEDIA_TYPE: &str = "application/dns-message";
// version.Long() from the pinned Mihomo build.
const USER_AGENT: &str = "tailscaled/1.102.3-dev20261224-td3dadabf3";
const NEXT_DNS: &str = "https://dns.nextdns.io/";
const CONTROL_D: &str = "https://dns.controld.com/";

struct Provider {
    url: &'static str,
    ips: Vec<IpAddr>,
}

// Generated from KnownDoHPrefixes and DoHIPsOfBase in the pinned
// github.com/metacubex/tailscale/net/dns/publicdns at ff0ecd818181.
static KNOWN: LazyLock<Vec<Provider>> = LazyLock::new(|| {
    include_str!("known_doh.txt")
        .lines()
        .map(|line| {
            let mut fields = line.split_ascii_whitespace();
            Provider {
                url: fields.next().expect("known resolver endpoint"),
                ips: fields
                    .map(|ip| ip.parse().expect("known resolver IP"))
                    .collect(),
            }
        })
        .collect()
});

fn addresses(url: &str) -> Option<Vec<IpAddr>> {
    if let Some(provider) = KNOWN.iter().find(|entry| entry.url == url) {
        return Some(provider.ips.clone());
    }
    if let Some(rest) = url.strip_prefix(NEXT_DNS) {
        let profile = rest.split(['/', '?']).next()?;
        if profile.is_empty()
            || profile.len() > 24
            || !profile.len().is_multiple_of(2)
            || !profile.bytes().all(|digit| digit.is_ascii_hexdigit())
        {
            return None;
        }
        let id = u128::from_str_radix(profile, 16).ok()?;
        return Some(vec![
            IpAddr::from([45, 90, 28, 0]),
            IpAddr::from([45, 90, 30, 0]),
            Ipv6Addr::from_bits((0x2a07_a8c0u128 << 96) | id).into(),
            Ipv6Addr::from_bits((0x2a07_a8c1u128 << 96) | id).into(),
        ]);
    }
    url.starts_with(CONTROL_D).then(|| {
        vec![
            IpAddr::from([76, 76, 2, 22]),
            IpAddr::from([76, 76, 10, 22]),
            Ipv6Addr::new(0x2606, 0x1a40, 0, 0, 0, 0, 0, 0x22).into(),
            Ipv6Addr::new(0x2606, 0x1a40, 1, 0, 0, 0, 0, 0x22).into(),
        ]
    })
}

/// Return the encrypted endpoint and whether plaintext fallback is disabled.
pub(super) fn upgrade(ip: IpAddr) -> Option<(String, bool)> {
    if let Some(provider) = KNOWN.iter().find(|entry| entry.ips.contains(&ip)) {
        return Some((provider.url.to_owned(), false));
    }
    let IpAddr::V6(ip) = ip else { return None };
    let [first, second, third, ..] = ip.segments();
    if first != 0x2a07 || !matches!(second, 0xa8c0 | 0xa8c1) || third >= 0x8000 {
        return None;
    }
    let id = ip.to_bits() & ((1u128 << 96) - 1);
    let width = ((128 - id.leading_zeros()) as usize).div_ceil(8) * 2;
    let url = if id == 0 {
        NEXT_DNS.to_owned()
    } else {
        format!("{NEXT_DNS}{id:0width$x}")
    };
    Some((url, true))
}

#[derive(Clone)]
struct ProviderConnector {
    device: Weak<RunningDevice>,
    addrs: Vec<SocketAddr>,
}

impl Service<Uri> for ProviderConnector {
    type Response = TokioIo<HttpConnection<BoxedStream>>;
    type Error = io::Error;
    type Future = BoxFuture<'static, io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let device = self.device.clone();
        let addrs = self.addrs.clone();
        Box::pin(async move {
            let device = device
                .upgrade()
                .ok_or_else(|| io::Error::other("Tailscale device stopped"))?;
            let stream = device.underlay.dial_tcp_addrs(&addrs).await?;
            Ok(TokioIo::new(HttpConnection::new(stream, false)))
        })
    }
}

type Https = Client<HttpsConnector<ProviderConnector>, Full<Bytes>>;

fn client(device: &Arc<RunningDevice>, url: &str) -> io::Result<Https> {
    let addresses =
        addresses(url).ok_or_else(|| super::unsupported("unknown Tailscale DoH endpoint"))?;
    let tcp = ProviderConnector {
        device: Arc::downgrade(device),
        addrs: addresses
            .into_iter()
            .map(|ip| SocketAddr::new(ip, 443))
            .collect(),
    };
    let config = rustls::ClientConfig::builder_with_provider(default_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_root_certificates(device.underlay.root_cert_store())
        .with_no_client_auth();
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(config)
        .https_only()
        .enable_http1()
        .enable_http2()
        .wrap_connector(tcp);
    Ok(Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(1)
        .build(connector))
}

// Idle peer connections belong to the running device. Neither the connector
// nor a pooled stream should keep that device (and its state lock) alive.
#[derive(Clone)]
struct PeerConnector(Weak<RunningDevice>);

fn peer_address(uri: &Uri) -> io::Result<SocketAddr> {
    let invalid = || unsupported("Tailscale peer DNS requires a numeric HTTP endpoint");
    let authority = uri.authority().ok_or_else(invalid)?;
    if uri.scheme_str() != Some("http") || authority.as_str().contains('@') {
        return Err(invalid());
    }
    let host = authority.host();
    let ip = host
        .trim_matches(['[', ']'])
        .parse::<IpAddr>()
        .map_err(|_| invalid())?;
    let port = if authority.as_str() == host {
        80
    } else {
        authority.port_u16().ok_or_else(invalid)?
    };
    if port == 0 || ip.is_unspecified() {
        return Err(invalid());
    }
    Ok(SocketAddr::new(ip.to_canonical(), port))
}

impl Service<Uri> for PeerConnector {
    type Response = TokioIo<HttpConnection<BoxedStream>>;
    type Error = io::Error;
    type Future = BoxFuture<'static, io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let device = self.0.clone();
        Box::pin(async move {
            let address = peer_address(&uri)?;
            let device = device
                .upgrade()
                .ok_or_else(|| io::Error::other("Tailscale device stopped"))?;
            let stream: BoxedStream = if device.resolver_uses_overlay(address).await? {
                Box::new(
                    device
                        .device()
                        .tcp_connect(address)
                        .await
                        .map_err(io::Error::other)?,
                )
            } else {
                device.underlay.dial_tcp_addr(address).await?
            };
            Ok(TokioIo::new(HttpConnection::new(stream, false)))
        })
    }
}

type PeerHttp = Client<PeerConnector, Full<Bytes>>;

enum Transport<'a> {
    Peer(&'a PeerHttp),
    Provider(Arc<Https>),
}

pub(super) struct Clients {
    providers: Mutex<LruCache<String, Arc<Https>>>,
    peer: OnceLock<PeerHttp>,
}

fn redirect_target(previous: &str, location: &str) -> io::Result<Uri> {
    let base = Url::parse(previous).map_err(io::Error::other)?;
    let mut next = base.join(location).map_err(io::Error::other)?;
    // Each provider has a single-host bootstrap table. Never resolve a
    // different host through that table or through the system resolver.
    if location.is_empty()
        || next.scheme() != base.scheme()
        || (base.scheme() == "https" && next.host_str() != base.host_str())
        || !next.username().is_empty()
        || next.password().is_some()
    {
        return Err(super::unsupported("invalid Tailscale DoH redirect"));
    }
    next.set_fragment(None);
    let uri = next.as_str().parse().map_err(io::Error::other)?;
    if base.scheme() == "http" {
        peer_address(&uri)?;
    }
    Ok(uri)
}

impl Default for Clients {
    fn default() -> Self {
        Self {
            providers: Mutex::new(LruCache::new(NonZeroUsize::new(32).unwrap())),
            peer: OnceLock::new(),
        }
    }
}

fn decode_gzip(body: &[u8]) -> io::Result<Vec<u8>> {
    // A valid compressed DNS response can span multiple gzip members.
    let mut decoded = Vec::new();
    MultiGzDecoder::new(body)
        .take((MAX_DNS_MESSAGE + 1) as u64)
        .read_to_end(&mut decoded)?;
    if decoded.len() > MAX_DNS_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversize Tailscale DoH message",
        ));
    }
    Ok(decoded)
}

impl Clients {
    pub(super) async fn exchange(
        &self,
        device: &Arc<RunningDevice>,
        url: &str,
        wire: &[u8],
    ) -> io::Result<Message> {
        let mut uri = url.parse::<Uri>().map_err(io::Error::other)?;
        let http = if uri.scheme_str() == Some("http") {
            peer_address(&uri)?;
            Transport::Peer(self.peer.get_or_init(|| {
                Client::builder(TokioExecutor::new())
                    .pool_timer(TokioTimer::new())
                    .pool_idle_timeout(Duration::from_secs(90))
                    .pool_max_idle_per_host(2)
                    .build(PeerConnector(Arc::downgrade(device)))
            }))
        } else {
            let mut clients = self
                .providers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            Transport::Provider(if let Some(cached) = clients.get(url) {
                cached.clone()
            } else {
                let fresh = Arc::new(client(device, url)?);
                clients.put(url.to_owned(), fresh.clone());
                fresh
            })
        };
        let mut referer = None::<String>;
        let mut post = Some(Bytes::copy_from_slice(wire));
        let mut remaining = 9;
        let response = loop {
            let (mut request, body) = match &post {
                Some(body) => (
                    Request::post(uri.clone()).header(header::CONTENT_TYPE, MEDIA_TYPE),
                    body.clone(),
                ),
                None => (Request::get(uri.clone()), Bytes::new()),
            };
            if let Some(previous) = referer.take() {
                request = request.header(header::REFERER, previous);
            }
            let request = request
                .header(header::ACCEPT, MEDIA_TYPE)
                .header(header::ACCEPT_ENCODING, "gzip")
                .header(header::USER_AGENT, USER_AGENT)
                .body(Full::new(body))
                .map_err(io::Error::other)?;
            let response = match &http {
                Transport::Provider(client) => client.request(request).await,
                Transport::Peer(client) => client.request(request).await,
            }
            .map_err(io::Error::other)?;
            match response.status().as_u16() {
                301..=303 => post = None,
                307 | 308 => {}
                _ => break response,
            }
            if remaining == 0 {
                return Err(io::Error::other("stopped after 10 Tailscale DoH requests"));
            }
            remaining -= 1;
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| io::Error::other("missing Tailscale DoH redirect location"))?;
            let previous = uri.to_string();
            uri = redirect_target(&previous, location)?;
            referer = Some(previous);
            // Drain small redirect bodies so HTTP/1.1 can reuse the connection.
            let _ = Limited::new(response.into_body(), 2048).collect().await;
        };
        if response.status() != StatusCode::OK
            || response
                .headers()
                .get(header::CONTENT_TYPE)
                .is_none_or(|value| value != MEDIA_TYPE)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Tailscale DoH response",
            ));
        }
        let compressed = response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|encoding| encoding.as_bytes().eq_ignore_ascii_case(b"gzip"));
        // Bound both the compressed representation and the decoded DNS packet.
        let limit = if compressed {
            MAX_DNS_MESSAGE + 4096
        } else {
            MAX_DNS_MESSAGE
        };
        let body = Limited::new(response.into_body(), limit)
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes();
        let decoded;
        let wire = if compressed {
            decoded = decode_gzip(&body)?;
            decoded.as_slice()
        } else {
            body.as_ref()
        };
        Message::from_vec(wire).map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gzip_checks_the_decoded_packet_limit_and_trailer() {
        use flate2::{Compression, write::GzEncoder};
        use std::io::Write;

        let encode = |size| {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&vec![42; size]).unwrap();
            encoder.finish().unwrap()
        };
        let mut wire = encode(MAX_DNS_MESSAGE);
        assert_eq!(decode_gzip(&wire).unwrap().len(), MAX_DNS_MESSAGE);
        assert!(decode_gzip(&encode(MAX_DNS_MESSAGE + 1)).is_err());
        wire.pop();
        assert!(decode_gzip(&wire).is_err());
    }

    #[test]
    fn peer_api_never_bootstraps_hostnames_or_accepts_invalid_ports() {
        let v4 = "http://100.66.77.1/dns-query";
        let v6 = "http://[fd7a:115c:a1e0:84::1]:15354/follow";
        assert_eq!(
            peer_address(&v4.parse().unwrap()).unwrap(),
            "100.66.77.1:80".parse().unwrap()
        );
        assert_eq!(
            peer_address(&redirect_target(v4, v6).unwrap()).unwrap(),
            "[fd7a:115c:a1e0:84::1]:15354".parse().unwrap()
        );
        for endpoint in [
            "http://hostname.example/query",
            "http://[::1]:0/query",
            "http://127.0.0.1:65536/query",
            "http://0.0.0.0/query",
            "http://[::]/query",
            "http://user@127.0.0.1/query",
            "https://100.66.77.1/query",
        ] {
            assert!(
                peer_address(&endpoint.parse().unwrap()).is_err(),
                "{endpoint}"
            );
            assert!(redirect_target(v4, endpoint).is_err(), "{endpoint}");
        }
    }

    #[test]
    fn redirects_keep_the_providers_https_bootstrap_host() {
        let base = "https://dns.google/dns-query";
        assert_eq!(
            redirect_target(base, "/private/dns?from=first#fragment").unwrap(),
            "https://dns.google/private/dns?from=first"
        );
        for location in [
            "",
            "http://dns.google/follow",
            "https://user@dns.google/follow",
            "https://cloudflare-dns.com/follow",
            "//100.66.77.1/dns-query",
        ] {
            assert!(redirect_target(base, location).is_err(), "{location}");
        }
    }

    fn frames(messages: &[&[u8]]) -> Vec<u8> {
        let mut wire = Vec::new();
        for message in messages {
            wire.extend_from_slice(&(message.len() as u32).to_le_bytes());
            wire.extend_from_slice(message);
        }
        wire
    }

    #[tokio::test]
    async fn control_urls_keep_headscale_parameters_without_double_decoding() {
        use futures_util::StreamExt;
        let frame = br#"{
            "DNSConfig": {
                "Resolvers":[{"Addr":"https://dns.google/dns-query"},{"Addr":"http://100.66.77.1/global"}],
                "Routes":{
                    "Profile.TEST.":[{"Addr":"https://dns.nextdns.io/abc123?a=1\u0026b=2\u0026c=3"}],
                    "PEER.test":[{"Addr":"http://[fd7a:115c:a1e0:84::1]/dns-query"}],
                    "blocked.test":null,
                    "literal.test":[{"Addr":"https://dns.nextdns.io/abc123?q=\\u0026"}]
                }
            }
        }"#;
        let wire = frames(&[frame]);
        let mut stream = std::pin::pin!(ts_control::client::map_stream(wire.as_slice()));
        let config = stream.next().await.unwrap().dns_config.unwrap();
        assert_eq!(
            config.doh_routes["literal.test"],
            [r"https://dns.nextdns.io/abc123?q=\u0026"]
        );
        assert_eq!(
            config.doh_resolvers,
            ["https://dns.google/dns-query", "http://100.66.77.1/global"]
        );
        assert_eq!(
            config.doh_routes["peer.test"],
            ["http://[fd7a:115c:a1e0:84::1]/dns-query"]
        );
        assert_eq!(
            config.doh_routes["profile.test"],
            ["https://dns.nextdns.io/abc123?a=1&b=2&c=3"]
        );
        assert!(config.routes["blocked.test"].is_empty());
        assert!(!config.doh_routes.contains_key("blocked.test"));
    }

    #[tokio::test]
    async fn map_updates_distinguish_dns_changes_from_keepalives_and_peer_deltas() {
        use futures_util::StreamExt;

        let wire = frames(&[
            br#"{
                "Node":{"MachineAuthorized":true,"CapMap":{"magicdns-aaaa":null}},
                "Peers":[{
                    "ID":7,"Name":"Exit.Test.","Addresses":["100.66.77.1/32"],
                    "Hostinfo":{"Env":"k8s","Services":[{"Proto":"peerapi4","Port":8080},{"Proto":"peerapi-dns-proxy","Port":1}]},
                    "CapMap":{"dns-subdomain-resolve":null}
                },{
                    "ID":8,"Addresses":["100.66.77.2/32"],
                    "Hostinfo":{"Services":[{"Proto":"peerapi4","Port":8080}]}
                }],
                "DNSConfig":{
                    "Proxied":true,"Resolvers":null,
                    "Routes":{"Private.Test.":[{"Addr":"100.66.77.2","UseWithExitNode":true}],
                        "Empty.Test.":null,"DoT.Test.":[{"Addr":"tls://private.test"}],
                        "Proxy.Test.":[{"Addr":"https://dns.google/dns-query","UseWithExitNode":true}]},
                    "ExtraRecords":[{"Name":"App.Test.","Value":"100.66.77.3"}]
                }
            }"#,
            br#"{"KeepAlive":true,"DNSConfig":{}}"#,
            br#"{"PeersRemoved":[7],"DNSConfig":null}"#,
            br#"{"DNSConfig":{}}"#,
        ]);
        let mut stream = std::pin::pin!(ts_control::client::map_stream(wire.as_slice()));
        let update = stream.next().await.unwrap();
        let me = update.node.unwrap();
        assert!(me.machine_authorized && me.node_capabilities.contains_key("magicdns-aaaa"));
        let ts_control::PeerUpdate::Full(peers) = update.peer_update.unwrap() else {
            panic!("首帧应包含完整节点列表");
        };
        let peer = &peers[0];
        assert!(peer.matches_name("EXIT.TEST.") && peer.resolves_subdomains());
        assert_eq!(
            peer.peerapi_doh_url().as_deref(),
            Some("http://100.66.77.1:8080/dns-query")
        );
        assert_eq!(peer.accepted_routes, peer.addresses);
        assert_eq!(peer.addresses.len(), 1);
        assert!(peers[1].peerapi_doh_url().is_none());
        let config = update.dns_config.unwrap();
        assert!(config.magic_dns);
        assert_eq!(config.extra_records[0].name, "app.test");
        assert!(config.local_domains.contains("empty.test"));
        assert!(config.routes["dot.test"].is_empty() && !config.local_domains.contains("dot.test"));
        let resolver = config.routes["private.test"][0];
        assert!(resolver.use_with_exit_node);
        assert_eq!(resolver.udp_addr(), "100.66.77.2:53".parse().unwrap());
        assert_eq!(
            config.doh_exit_node_routes["proxy.test"],
            ["https://dns.google/dns-query"]
        );
        assert!(stream.next().await.unwrap().dns_config.is_none());
        assert!(stream.next().await.unwrap().dns_config.is_none());
        assert_eq!(
            stream.next().await.unwrap().dns_config,
            Some(tailscale::DnsConfig::default())
        );
    }

    #[test]
    fn all_pinned_dns_addresses_upgrade_to_their_own_provider() {
        assert_eq!(KNOWN.len(), 22);
        assert_eq!(KNOWN.iter().map(|entry| entry.ips.len()).sum::<usize>(), 74);
        for provider in KNOWN.iter() {
            for ip in &provider.ips {
                let (url, only) = upgrade(*ip).unwrap();
                assert!(!only);
                assert_eq!(url, provider.url);
                assert!(addresses(&url).unwrap().contains(ip));
            }
        }
        assert!(addresses("https://dns.google/unlisted").is_none());
        assert!(addresses("https://100.66.77.1/dns-query").is_none());
    }

    #[test]
    fn profile_endpoints_keep_path_but_bootstrap_only_from_the_profile_id() {
        let ips = addresses("https://dns.nextdns.io/0abc01/device?q=x").unwrap();
        assert_eq!(ips[2], "2a07:a8c0::a:bc01".parse::<IpAddr>().unwrap());
        assert_eq!(
            upgrade(ips[3]),
            Some(("https://dns.nextdns.io/0abc01".into(), true))
        );
        assert!(addresses("https://dns.nextdns.io/abc").is_none());
        assert!(addresses("https://dns.nextdns.io/xyz123").is_none());
        assert!(addresses("https://dns.nextdns.io/").is_none());
        assert_eq!(
            addresses("https://dns.controld.com/profile").unwrap().len(),
            4
        );
    }
}
