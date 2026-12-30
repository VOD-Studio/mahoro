#![cfg(feature = "mitm")]

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use mahoro_common::constant::TunnelMode;
use mahoro_common::metadata::{InboundType, Metadata, Network};
use mahoro_core::config::{RawConfig, RawMitm, parse_and_validate};
use mahoro_core::mitm::MitmRuntime;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_core::udp::{UDP_QUEUE_CAPACITY, UdpPacket, UdpSessionLifetime};
use mahoro_dns::fakeip::{DEFAULT_FAKEIP_RANGE_V4, FakeIpPool};
use mahoro_dns::resolver::{DnsResolver, ResolverConfig};
use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::interceptor::NoopInterceptor;
use mahoro_mitm::matcher::HostPortMatcher;
use mahoro_net::dialer::{DialOptions, Dialer};
use mahoro_net::sniffer::sniff_quic;
use mahoro_outbound::adapter::{
    BoxFuture, BoxedStream, DatagramSocket, DelayHistory, DialContext, ProxyAdapter, ProxyType,
    TrackedDatagram,
};
use mahoro_rules::rule::RuleWrapper;
use mahoro_rules::rule::parser::parse_rule_line;
use mahoro_tls::ca::default_crypto_provider;
use mahoro_transport::socks5::SocksAddr;
use rustls::quic::{Keys, Version};
use rustls::{CipherSuite, Side, SupportedCipherSuite};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const NO_PACKET_WAIT: Duration = Duration::from_millis(80);
const QUIC_VERSION_1: u32 = 0x0000_0001;

struct LoopbackForwardSocket {
    socket: UdpSocket,
    sink: SocketAddr,
}

impl DatagramSocket for LoopbackForwardSocket {
    fn send_to<'a>(
        &'a self,
        payload: &'a [u8],
        _target: SocketAddr,
    ) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move { self.socket.send_to(payload, self.sink).await })
    }

    fn recv_from<'a>(
        &'a self,
        _buffer: &'a mut [u8],
    ) -> BoxFuture<'a, io::Result<(usize, SocketAddr)>> {
        Box::pin(std::future::pending())
    }
}

struct CountingUdpAdapter {
    name: String,
    sink: SocketAddr,
    dials: AtomicUsize,
}

impl CountingUdpAdapter {
    fn new(sink: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            name: "COUNTING".to_owned(),
            sink,
            dials: AtomicUsize::new(0),
        })
    }

    fn count(&self) -> usize {
        self.dials.load(Ordering::SeqCst)
    }
}

impl ProxyAdapter for CountingUdpAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn proxy_type(&self) -> ProxyType {
        ProxyType::Direct
    }

    fn support_udp(&self) -> bool {
        true
    }

    fn record_delay(&self, _: u16) {}

    fn delay_history(&self) -> Vec<DelayHistory> {
        Vec::new()
    }

    fn dial_tcp<'a>(
        &'a self,
        _metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<BoxedStream>> {
        Box::pin(async { Err(io::Error::from(io::ErrorKind::Unsupported)) })
    }

    fn dial_datagram<'a>(
        &'a self,
        metadata: &'a Metadata,
        _ctx: &'a DialContext,
    ) -> BoxFuture<'a, io::Result<TrackedDatagram>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        let sink = self.sink;
        let port = metadata.dst_port;
        let name = self.name.clone();
        Box::pin(async move {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            Ok(TrackedDatagram {
                socket: Box::new(LoopbackForwardSocket { socket, sink }),
                destination: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                destination_is_resolved: true,
                resolution: Default::default(),
                chain: vec![name],
                provider_chain: vec![String::new()],
                remote_destination: String::new(),
            })
        })
    }
}

fn build_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = (3 + sni_bytes.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni_ext);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x42; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut hs = Vec::new();
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn build_quic_initial_with_frames(mut frames: Vec<u8>) -> Vec<u8> {
    while frames.len() < 32 {
        frames.push(0x00);
    }
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let provider = default_crypto_provider();
    let (suite, quic) = provider
        .cipher_suites
        .iter()
        .find_map(|cs| match cs {
            SupportedCipherSuite::Tls13(s)
                if s.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
            {
                s.quic.map(|q| (*s, q))
            }
            _ => None,
        })
        .expect("TLS13_AES_128_GCM_SHA256 QUIC algorithm");
    let keys = Keys::initial(Version::V1, suite, quic, &dcid, Side::Client);

    let pn: u64 = 1;
    let pn_bytes = [pn as u8];
    let tag_len = keys.local.packet.tag_len();
    let payload_len = pn_bytes.len() + frames.len() + tag_len;

    let mut header = Vec::new();
    header.push(0xc0);
    header.extend_from_slice(&QUIC_VERSION_1.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(0);
    header.push(0);
    let plen_varint = 0x4000_u16 | (payload_len as u16);
    header.extend_from_slice(&plen_varint.to_be_bytes());
    let pn_offset = header.len();
    header.extend_from_slice(&pn_bytes);

    let tag = keys
        .local
        .packet
        .encrypt_in_place(pn, &header, &mut frames)
        .expect("encrypt QUIC Initial payload");

    let mut pkt = header;
    pkt.extend_from_slice(&frames);
    pkt.extend_from_slice(tag.as_ref());

    let sample_offset = pn_offset + 4;
    let sample_len = keys.local.header.sample_len();
    let sample = pkt[sample_offset..sample_offset + sample_len].to_vec();
    let (head, rest) = pkt.split_at_mut(1);
    let pn_slice = &mut rest[pn_offset - 1..pn_offset];
    keys.local
        .header
        .encrypt_in_place(&sample, &mut head[0], pn_slice)
        .expect("apply QUIC header protection");
    pkt
}

fn build_quic_initial(sni: &str) -> Vec<u8> {
    let ch = build_client_hello(sni);
    let mut frames = vec![0x06, 0x00];
    let len_varint = 0x4000_u16 | (ch.len() as u16);
    frames.extend_from_slice(&len_varint.to_be_bytes());
    frames.extend_from_slice(&ch);
    let pkt = build_quic_initial_with_frames(frames);
    assert_eq!(sniff_quic(&pkt).expect("valid QUIC Initial"), sni);
    pkt
}

fn build_quic_initial_without_sni() -> Vec<u8> {
    // Valid QUIC v1 Initial containing only PING/PADDING (no CRYPTO frame).
    build_quic_initial_with_frames(vec![0x01])
}

fn attach_mitm(tunnel: &Arc<Tunnel>, hostnames: &[&str], ports: &[&str], quic_downgrade: bool) {
    let ca = Arc::new(RootCa::generate().unwrap());
    let ca_store = Arc::new(RootCaStore::new(ca));
    let matcher = Arc::new(HostPortMatcher::new(hostnames, ports).expect("valid matcher"));
    let raw = RawConfig {
        mitm: RawMitm {
            enable: true,
            quic_downgrade,
            skip_cert_verify: true,
            client_fingerprint: "none".to_owned(),
            ..RawMitm::default()
        },
        ..RawConfig::default()
    };
    let runtime =
        MitmRuntime::from_config(&raw, matcher, ca_store, tunnel, Arc::new(NoopInterceptor))
            .expect("build MitmRuntime");
    tunnel.set_mitm_runtime(Some(Arc::new(runtime)));
}

async fn setup_tunnel(
    hostnames: &[&str],
    ports: &[&str],
    quic_downgrade: bool,
) -> (Arc<Tunnel>, Arc<CountingUdpAdapter>, UdpSocket) {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let tunnel = Arc::new(Tunnel::new(
        TunnelMode::Rule,
        Arc::new(DnsResolver::new(ResolverConfig::default())),
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ));
    let adapter = CountingUdpAdapter::new(sink_addr);
    tunnel.insert_proxy(adapter.clone());
    tunnel.update_rules(vec![Arc::new(RuleWrapper::new(
        parse_rule_line("MATCH,COUNTING", None).unwrap(),
    ))]);
    attach_mitm(&tunnel, hostnames, ports, quic_downgrade);
    (tunnel, adapter, sink)
}

async fn send_udp(
    tunnel: &Arc<Tunnel>,
    host: &str,
    dst_ip: IpAddr,
    dst_port: u16,
    skip_mitm: bool,
    payload: Vec<u8>,
) -> io::Result<()> {
    let (tx, mut rx) = mpsc::channel(UDP_QUEUE_CAPACITY);
    drop(tx);
    let metadata = Metadata {
        network: Network::Udp,
        inbound_type: InboundType::Socks5,
        host: host.to_owned(),
        dst_ip: Some(dst_ip),
        dst_port,
        skip_mitm,
        ..Metadata::default()
    };
    let first = UdpPacket {
        target: match dst_ip {
            IpAddr::V4(v4) => SocksAddr::Ipv4(v4, dst_port),
            IpAddr::V6(v6) => SocksAddr::Ipv6(v6, dst_port),
        },
        payload,
        reply: (),
        resolver: Arc::clone(tunnel.resolver()),
    };
    timeout(
        TEST_TIMEOUT,
        tunnel.handle_udp(
            metadata,
            first,
            &mut rx,
            UdpSessionLifetime::Ingress,
            |()| {},
            |(), _, _| async { Ok(()) },
        ),
    )
    .await
    .expect("handle_udp completed")
}

async fn recv_packet(sink: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let (n, _) = timeout(TEST_TIMEOUT, sink.recv_from(&mut buf))
        .await
        .expect("expected forwarded UDP packet")
        .expect("recv_from");
    buf.truncate(n);
    buf
}

async fn assert_no_packet(sink: &UdpSocket) {
    let mut buf = vec![0u8; 4096];
    assert!(
        timeout(NO_PACKET_WAIT, sink.recv_from(&mut buf))
            .await
            .is_err(),
        "expected no UDP packet to reach upstream sink"
    );
}

#[tokio::test]
async fn matched_quic_initial_on_udp_443_is_dropped_even_without_sniffer() {
    let (tunnel, adapter, sink) =
        setup_tunnel(&["*.example.com", "-bypass.example.com"], &["443"], true).await;
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));

    let pkt = build_quic_initial("api.example.com");
    send_udp(&tunnel, "", dst, 443, false, pkt).await.unwrap();

    assert_eq!(adapter.count(), 0);
    assert_no_packet(&sink).await;
}

#[tokio::test]
async fn unmatched_and_excluded_quic_on_udp_443_pass_through() {
    let (tunnel, adapter, sink) =
        setup_tunnel(&["*.example.com", "-bypass.example.com"], &["443"], true).await;
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));

    let other = build_quic_initial("other.org");
    send_udp(&tunnel, "", dst, 443, false, other.clone())
        .await
        .unwrap();
    assert_eq!(adapter.count(), 1);
    assert_eq!(recv_packet(&sink).await, other);

    let excluded = build_quic_initial("bypass.example.com");
    send_udp(&tunnel, "", dst, 443, false, excluded.clone())
        .await
        .unwrap();
    assert_eq!(adapter.count(), 2);
    assert_eq!(recv_packet(&sink).await, excluded);
}

#[tokio::test]
async fn quic_downgrade_false_allows_matched_host_on_udp_443() {
    let (tunnel, adapter, sink) = setup_tunnel(&["*.example.com"], &["443"], false).await;
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12));

    let pkt = build_quic_initial("api.example.com");
    send_udp(&tunnel, "", dst, 443, false, pkt.clone())
        .await
        .unwrap();

    assert_eq!(adapter.count(), 1);
    assert_eq!(recv_packet(&sink).await, pkt);
}

#[tokio::test]
async fn non_443_non_quic_empty_and_skip_mitm_udp_are_never_dropped() {
    let (tunnel, adapter, sink) = setup_tunnel(&["*.example.com"], &["443", "8443"], true).await;
    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 13));

    // Non-443 QUIC Initial with matched hostname passes through.
    let quic_8443 = build_quic_initial("api.example.com");
    send_udp(
        &tunnel,
        "api.example.com",
        dst,
        8443,
        false,
        quic_8443.clone(),
    )
    .await
    .unwrap();
    assert_eq!(adapter.count(), 1);
    assert_eq!(recv_packet(&sink).await, quic_8443);

    // Non-QUIC UDP on port 443 with matched hostname passes through.
    let non_quic = b"wireguard-or-dns-payload".to_vec();
    send_udp(
        &tunnel,
        "api.example.com",
        dst,
        443,
        false,
        non_quic.clone(),
    )
    .await
    .unwrap();
    assert_eq!(adapter.count(), 2);
    assert_eq!(recv_packet(&sink).await, non_quic);

    // Empty UDP datagram on port 443 with matched hostname passes through.
    send_udp(&tunnel, "api.example.com", dst, 443, false, Vec::new())
        .await
        .unwrap();
    assert_eq!(adapter.count(), 3);
    assert_eq!(recv_packet(&sink).await, Vec::<u8>::new());

    // Matched QUIC Initial on port 443 with skip_mitm=true passes through.
    let skipped = build_quic_initial("api.example.com");
    send_udp(&tunnel, "", dst, 443, true, skipped.clone())
        .await
        .unwrap();
    assert_eq!(adapter.count(), 4);
    assert_eq!(recv_packet(&sink).await, skipped);
}

#[tokio::test]
async fn quic_downgrade_works_with_sniffer_enabled_and_fakeip_mapping() {
    let sink = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let yaml = "\
mode: rule
sniffer:
  enable: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    QUIC:
      ports: [443]
";
    let validated = parse_and_validate(yaml.as_bytes()).expect("valid sniffer config");
    let tunnel = Tunnel::from_validated_config(&validated, None, ConnectionManager::new())
        .expect("build tunnel");
    let adapter = CountingUdpAdapter::new(sink_addr);
    tunnel.insert_proxy(adapter.clone());
    tunnel.update_rules(vec![Arc::new(RuleWrapper::new(
        parse_rule_line("MATCH,COUNTING", None).unwrap(),
    ))]);
    attach_mitm(
        &tunnel,
        &["*.example.com", "-bypass.example.com"],
        &["443"],
        true,
    );

    let dst = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 14));
    let matched = build_quic_initial("api.example.com");
    send_udp(&tunnel, "", dst, 443, false, matched)
        .await
        .unwrap();
    assert_eq!(adapter.count(), 0);
    assert_no_packet(&sink).await;

    let excluded = build_quic_initial("bypass.example.com");
    send_udp(&tunnel, "", dst, 443, false, excluded.clone())
        .await
        .unwrap();
    assert_eq!(adapter.count(), 1);
    assert_eq!(recv_packet(&sink).await, excluded);

    // FakeIP mapping on a QUIC Initial without SNI falls back to metadata.rule_host().
    let fake_pool = Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 32).unwrap());
    let fake_ip = fake_pool.lookup("fake.example.com").unwrap();
    let resolver = Arc::new(DnsResolver::new(ResolverConfig {
        fakeip_v4: Some(fake_pool),
        ..Default::default()
    }));
    let fake_tunnel = Arc::new(Tunnel::new(
        TunnelMode::Rule,
        resolver,
        Arc::new(Dialer::new(DialOptions::default())),
        ConnectionManager::new(),
        None,
    ));
    let fake_adapter = CountingUdpAdapter::new(sink_addr);
    fake_tunnel.insert_proxy(fake_adapter.clone());
    fake_tunnel.update_rules(vec![Arc::new(RuleWrapper::new(
        parse_rule_line("MATCH,COUNTING", None).unwrap(),
    ))]);
    attach_mitm(&fake_tunnel, &["*.example.com"], &["443"], true);

    let no_sni = build_quic_initial_without_sni();
    send_udp(&fake_tunnel, "", fake_ip, 443, false, no_sni)
        .await
        .unwrap();
    assert_eq!(fake_adapter.count(), 0);
    assert_no_packet(&sink).await;
}
