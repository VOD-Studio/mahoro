use std::error::Error;
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn_jls::crypto::rustls::{QuicClientConfig, QuicServerConfig, mihomo_quic_provider};
use quinn_jls::{
    ClientConfig, Connection, Endpoint, EndpointConfig, ReadError, ReadToEndError, ServerConfig,
    TokioRuntime, TransportConfig, rustls,
};
use quinn_proto_jls::QUIC_VERSION_2;
use quinn_proto_jls::congestion::{BrutalConfig, ControllerSwitch};
use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};

const SNI: &str = "localhost";
const USER: &str = "loopback-user";
const PASSWORD: &str = "loopback-password";
const MESSAGE: &[u8] = b"shadowquic roundtrip";

mod brutal_peer;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

fn endpoint(version: u32, server: Option<ServerConfig>) -> Result<Endpoint> {
    let mut config = EndpointConfig::default();
    config.supported_versions(vec![version]);
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    Ok(Endpoint::new(
        config,
        server,
        socket,
        Arc::new(TokioRuntime),
    )?)
}

fn connect_header(target_port: u16) -> [u8; 8] {
    let [high, low] = target_port.to_be_bytes();
    [1, 1, 127, 0, 0, 1, high, low]
}

fn jls_tls(password: &str) -> rustls::ClientConfig {
    jls_tls_with_provider(password, mihomo_quic_provider())
}

fn jls_tls_with_provider(
    password: &str,
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> rustls::ClientConfig {
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("ring supplies TLS 1.3")
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.jls_config = rustls::jls::JlsClientConfig::new(password, USER);
    tls
}

async fn client(
    version: u32,
    peer: SocketAddr,
    target_port: u16,
    password: &str,
    check_stats: bool,
    fragmented: bool,
) -> Result<()> {
    let mut tls = jls_tls(password);
    if fragmented {
        fragment_client_hello(&mut tls);
    }
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.version(version);
    let endpoint = endpoint(version, None)?;
    let connection = endpoint.connect_with(config, peer, SNI)?.await?;
    assert_eq!(connection.is_jls(), Some(true));
    let before = if check_stats {
        Some(connection_stats(&connection).await?)
    } else {
        None
    };
    assert_eq!(echo(&connection, target_port, false).await?, MESSAGE);
    if let Some(before) = before {
        assert!(connection_stats(&connection).await? > before);
        for (opcode, subcommand) in [(1, Some(1)), (2, Some(0)), (3, None)] {
            assert_eq!(
                extension(&connection, opcode, subcommand.as_slice()).await?,
                [1, 0]
            );
        }
    }
    // Keep the endpoint alive while it sends the ACK for the response FIN.
    let _ = tokio::time::timeout(Duration::from_millis(200), connection.closed()).await;
    Ok(())
}

fn fragment_client_hello(tls: &mut rustls::ClientConfig) {
    // Fill three Initial datagrams while retaining an ALPN that the listener recognizes.
    tls.alpn_protocols
        .extend((0..22).map(|i| format!("other-{i:02}-{}", "x".repeat(126)).into_bytes()));
}

async fn echo(connection: &Connection, port: u16, early: bool) -> Result<Vec<u8>> {
    let (mut send, mut receive) = connection.open_bi().await?;
    assert_eq!(receive.is_0rtt(), early);
    send.write_all(&connect_header(port)).await?;
    send.write_all(MESSAGE).await?;
    send.finish()?;
    Ok(receive.read_to_end(MESSAGE.len()).await?)
}

async fn brutal_loopback(version: u32) -> Result<()> {
    const PAYLOAD_LEN: usize = 128 * 1024;
    const RATE: u64 = 500_000;

    let transport = |selection| {
        let mut transport = TransportConfig::default();
        transport
            .initial_mtu(1280)
            .mtu_discovery_config(None)
            .congestion_controller_switch(selection);
        Arc::new(transport)
    };
    let client_switch = ControllerSwitch::default();
    let server_switch = ControllerSwitch::default();
    let brutal = Arc::new(BrutalConfig::new(NonZeroU64::new(RATE).unwrap()));

    let mut server_config = jls_listener_config(false)?;
    server_config.transport_config(transport(server_switch.clone()));
    let server = endpoint(version, Some(server_config))?;
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(jls_tls(PASSWORD))?));
    config
        .version(version)
        .transport_config(transport(client_switch.clone()));
    let client = endpoint(version, None)?;
    let connecting = client.connect_with(config, server.local_addr()?, SNI)?;

    let serve = async {
        let connection = server.accept().await.ok_or("missing JLS session")?.await?;
        assert_eq!(connection.jls_chosen_user().as_deref(), Some(USER));
        let (mut send, mut receive) = connection.accept_bi().await?;
        let mut command = [0];
        receive.read_exact(&mut command).await?;
        assert_eq!(command, [1]);
        assert_eq!(connection.congestion_state().metrics().pacing_rate, None);
        server_switch.select(brutal.clone());
        send.write_all(&command).await?;
        let payload = receive.read_to_end(PAYLOAD_LEN).await?;
        send.write_all(&payload).await?;
        send.finish()?;
        send.stopped().await?;
        Result::Ok(())
    };
    let round_trip = async {
        let connection = connecting.await?;
        assert_eq!(connection.is_jls(), Some(true));
        assert_eq!(connection.congestion_state().metrics().pacing_rate, None);
        let (mut send, mut receive) = connection.open_bi().await?;
        send.write_all(&[1]).await?;
        let mut response = [0];
        receive.read_exact(&mut response).await?;
        assert_eq!(response, [1]);
        client_switch.select(brutal.clone());
        let payload = vec![0x5b; PAYLOAD_LEN];
        let start = Instant::now();
        send.write_all(&payload).await?;
        send.finish()?;
        assert_eq!(receive.read_to_end(PAYLOAD_LEN).await?, payload);
        let duration = start.elapsed();
        assert!(duration >= Duration::from_millis(400), "{duration:?}");
        println!("Brutal {PAYLOAD_LEN} bytes in each direction in {duration:?}");
        let _ = tokio::time::timeout(Duration::from_millis(50), connection.closed()).await;
        Result::Ok(())
    };
    tokio::try_join!(serve, round_trip)?;
    Ok(())
}

async fn brutal_inbound(
    version: u32,
    peer: SocketAddr,
    port: u16,
    server_receive: u64,
    server_send: u64,
    ignore_client_bandwidth: bool,
) -> Result<()> {
    const OPCODE: u64 = 0x6d69_686f_6d6f_0001;
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(jls_tls(PASSWORD))?));
    config.version(version);
    let endpoint = endpoint(version, None)?;
    let connection = tokio::time::timeout(
        Duration::from_secs(2),
        endpoint.connect_with(config.clone(), peer, SNI)?,
    )
    .await
    .map_err(|_| "Brutal listener handshake timed out")??;
    assert_eq!(connection.is_jls(), Some(true));

    let mut malformed = vec![
        vec![2, 0, 0, 8],
        vec![1, 0, 0, 7],
        vec![1, 0, 0, 65],
        vec![1, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1],
    ];
    if ignore_client_bandwidth && server_receive != 0 {
        malformed.push(vec![1, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    for request in malformed {
        let reply = tokio::time::timeout(
            Duration::from_secs(1),
            extension(&connection, OPCODE, &request),
        )
        .await
        .map_err(|_| format!("no end of stream for malformed Brutal request {request:?}"))??;
        assert!(reply.is_empty());
    }

    const PAYLOAD_LEN: usize = 96 * 1024;
    let payload = vec![0x73; PAYLOAD_LEN];
    let request = |rate: u64, length: u8| {
        let mut request = vec![1, 0x95, 0, length];
        request.extend_from_slice(&rate.to_be_bytes());
        request.resize(4 + usize::from(length), 0xcc);
        request
    };
    let response = |automatic: bool| {
        let mut response = vec![1, u8::from(automatic), 0, 8];
        response.extend_from_slice(&server_receive.to_be_bytes());
        response
    };
    if ignore_client_bandwidth && server_receive == 0 {
        for client_receive in [0, 250_000, 2_000_000] {
            let reply = extension(&connection, OPCODE, &request(client_receive, 64)).await?;
            assert_eq!(reply, response(true));
            timed_echo(&connection, port, &payload).await?;
        }
        return Ok(());
    }
    let mut slow = Duration::ZERO;
    for (receive, length) in [(250_000u64, 64), (2_000_000, 8)] {
        // Unrecognized flags and trailing payload bytes are reserved for future extensions.
        let reply = tokio::time::timeout(
            Duration::from_secs(1),
            extension(&connection, OPCODE, &request(receive, length)),
        )
        .await
        .map_err(|_| format!("no Brutal negotiation response for {receive} bytes/s"))??;
        assert_eq!(reply, response(false));
        let before = tokio::time::timeout(Duration::from_secs(1), connection_stats(&connection))
            .await
            .map_err(|_| "no stats after Brutal negotiation")??;
        let elapsed = tokio::time::timeout(
            Duration::from_secs(2),
            timed_echo(&connection, port, &payload),
        )
        .await
        .map_err(|_| format!("echo timed out after Brutal negotiation at {receive} bytes/s"))??;
        let after = tokio::time::timeout(Duration::from_secs(1), connection_stats(&connection))
            .await
            .map_err(|_| "no stats after paced echo")??;
        assert!(after > before);
        let send_rate = if server_send == 0 {
            receive
        } else {
            receive.min(server_send)
        };
        let minimum =
            Duration::from_secs_f64((PAYLOAD_LEN - 14_000) as f64 / send_rate as f64 * 0.6);
        assert!(
            elapsed >= minimum,
            "{elapsed:?} below {minimum:?} at {send_rate} bytes/s"
        );
        slow = slow.max(elapsed);
        println!(
            "Brutal listener echoed {PAYLOAD_LEN} bytes in {elapsed:?} at {send_rate} bytes/s"
        );
    }

    if !ignore_client_bandwidth {
        assert_eq!(
            extension(&connection, OPCODE, &request(250_000, 8)).await?,
            response(false)
        );
        assert_eq!(
            extension(&connection, OPCODE, &request(0, 8)).await?,
            response(true)
        );
        let automatic = timed_echo(&connection, port, &payload).await?;
        assert!(
            automatic < slow / 2,
            "automatic BBR took {automatic:?}, versus {slow:?} under Brutal"
        );
    }
    let new_connection = endpoint.connect_with(config, peer, SNI)?.await?;
    assert_eq!(new_connection.is_jls(), Some(true));
    let ordinary = timed_echo(&new_connection, port, &payload).await?;
    assert!(
        ordinary < slow / 2,
        "independent session took {ordinary:?}, versus {slow:?}"
    );
    Ok(())
}

async fn key_update_client(
    version: u32,
    peer: SocketAddr,
    port: u16,
    suite: &str,
    standard: bool,
) -> Result<()> {
    let suite = match suite {
        "aes128" => rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
        "aes256" => rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
        "chacha20" => rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        _ => return Err("unknown cipher suite".into()),
    };
    let mut provider = if standard {
        rustls::crypto::ring::default_provider()
    } else {
        mihomo_quic_provider().as_ref().clone()
    };
    provider
        .cipher_suites
        .retain(|candidate| candidate.suite() == suite);
    let tls = jls_tls_with_provider(PASSWORD, Arc::new(provider));
    let crypto = QuicClientConfig::with_initial(
        Arc::new(tls),
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|suite| suite.quic_suite())
            .unwrap(),
    )?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.version(version);
    let endpoint = endpoint(version, None)?;
    let connection = endpoint.connect_with(config, peer, SNI)?.await?;
    assert_eq!(connection.is_jls(), Some(true));
    connection.handshake_confirmed().await?;
    assert_eq!(echo(&connection, port, false).await?, MESSAGE);
    connection.force_key_update();
    timed_echo(&connection, port, &vec![0x51; 384 * 1024]).await?;
    // The first update completes after a packet in the new phase is acknowledged. Give
    // both peers time to retire the previous phase on the loopback path.
    tokio::time::sleep(Duration::from_millis(150)).await;
    connection.force_key_update();
    timed_echo(&connection, port, &vec![0x82; 384 * 1024]).await?;
    Ok(())
}

async fn timed_echo(connection: &Connection, port: u16, payload: &[u8]) -> Result<Duration> {
    let start = Instant::now();
    let (mut send, mut receive) = connection.open_bi().await?;
    send.write_all(&connect_header(port)).await?;
    send.write_all(payload).await?;
    send.finish()?;
    assert_eq!(receive.read_to_end(payload.len()).await?, payload);
    Ok(start.elapsed())
}

async fn early_client(version: u32, peer: SocketAddr, target: u16, scenario: &str) -> Result<()> {
    let cache = Arc::new(ClientSessionMemoryCache::new(8));
    let name = ServerName::try_from(SNI)?;
    let mut tls = jls_tls(PASSWORD);
    tls.enable_early_data = true;
    tls.resumption = Resumption::store(cache.clone());
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.version(version);
    let initial = endpoint(version, None)?;
    let connection = initial.connect_with(config.clone(), peer, SNI)?.await?;
    assert_eq!(connection.is_jls(), Some(true));
    assert_eq!(echo(&connection, target, false).await?, MESSAGE);
    connection.handshake_confirmed().await?;
    loop {
        if let Some(ticket) = cache.take_tls13_ticket(&name) {
            cache.insert_tls13_ticket(name.clone(), ticket);
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    connection.close(0u32.into(), b"finished first connection");
    if scenario == "reload" {
        println!("ticket ready");
        let mut input = String::new();
        std::io::stdin().read_line(&mut input)?;
    }
    let resume_version = if scenario == "cross-version" {
        if version == 1 { QUIC_VERSION_2 } else { 1 }
    } else {
        version
    };
    config.version(resume_version);
    let resume = endpoint(resume_version, None)?;
    let connecting = resume.connect_with(config, peer, SNI)?;
    if scenario == "disabled" {
        let connection = connecting
            .into_0rtt()
            .expect_err("unexpected 0-RTT keys")
            .await?;
        assert_eq!(connection.is_jls(), Some(true));
        assert_eq!(echo(&connection, target, false).await?, MESSAGE);
        return Ok(());
    }
    let connection = connecting.into_0rtt().map_err(|_| "missing early keys")?;
    let response = echo(&connection, target, true).await;
    connection.authenticated().await?;
    assert_eq!(connection.is_jls(), Some(true));
    if scenario == "resume" {
        assert_eq!(response?, MESSAGE);
    } else {
        let error = response.expect_err("server unexpectedly accepted early data");
        assert!(
            matches!(
                error.downcast_ref::<ReadToEndError>(),
                Some(ReadToEndError::Read(ReadError::ZeroRttRejected))
            ),
            "{error}"
        );
        assert_eq!(echo(&connection, target, false).await?, MESSAGE);
    }
    Ok(())
}

async fn extension(conn: &Connection, opcode: u64, body: &[u8]) -> Result<Vec<u8>> {
    let (mut send, mut receive) = conn.open_bi().await?;
    let mut request = vec![0xff];
    request.extend_from_slice(&opcode.to_be_bytes());
    request.extend_from_slice(body);
    send.write_all(&request).await?;
    send.finish()?;
    Ok(receive.read_to_end(31).await?)
}

async fn connection_stats(conn: &Connection) -> Result<u64> {
    let response = extension(conn, 1, &[0]).await?;
    assert_eq!(response.len(), 31);
    assert_eq!(&response[..5], &[0, 0, 0, 0, 26]);
    let lost = u64::from_be_bytes(response[5..13].try_into()?);
    let sent = u64::from_be_bytes(response[13..21].try_into()?);
    let rtt_ms = f64::from_be_bytes(response[21..29].try_into()?);
    let mtu = u16::from_be_bytes(response[29..31].try_into()?);
    assert!(sent > 0 && sent >= lost);
    assert!(rtt_ms.is_finite() && rtt_ms > 0.0);
    assert!((1200..=65527).contains(&mtu));
    Ok(sent)
}

fn jls_listener_config(early_data: bool) -> Result<ServerConfig> {
    let identity = rcgen::generate_simple_self_signed(vec![SNI.to_owned()])?;
    let certs = vec![identity.cert.der().clone()];
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(mihomo_quic_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key.into())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.jls_config = Arc::new(rustls::jls::JlsServerConfig::new(
        PASSWORD.into(),
        USER.into(),
        None,
        Some(SNI.into()),
    ));
    if early_data {
        tls.max_early_data_size = u32::MAX;
    }
    Ok(ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls)?,
    )))
}

async fn listener(version: u32) -> Result<()> {
    let endpoint = endpoint(version, Some(jls_listener_config(false)?))?;
    println!("{}", endpoint.local_addr()?.port());

    let first = endpoint.accept().await.ok_or("closed before Retry")?;
    assert!(!first.remote_address_validated());
    first.retry()?;
    let next = endpoint.accept().await.ok_or("closed after Retry")?;
    assert!(next.remote_address_validated());
    let connection = next.await?;
    assert_eq!(connection.jls_chosen_user().as_deref(), Some(USER));

    serve_echo(&connection, false).await
}

async fn stream_limit_listener(version: u32, limit: usize) -> Result<()> {
    let endpoint = endpoint(version, Some(jls_listener_config(false)?))?;
    println!("{}", endpoint.local_addr()?.port());
    let connection = endpoint
        .accept()
        .await
        .ok_or("missing JLS session")?
        .await?;
    assert_eq!(connection.jls_chosen_user().as_deref(), Some(USER));
    let mut bidi = Vec::new();
    let mut uni = Vec::new();
    for _ in 0..limit {
        bidi.push(connection.open_bi().await?);
        uni.push(connection.open_uni().await?);
    }
    let blocked = Duration::from_millis(100);
    assert!(
        tokio::time::timeout(blocked, connection.open_bi())
            .await
            .is_err()
    );
    assert!(
        tokio::time::timeout(blocked, connection.open_uni())
            .await
            .is_err()
    );
    serve_echo(&connection, false).await
}

async fn packet_stream_stop_listener(version: u32) -> Result<()> {
    let endpoint = endpoint(version, Some(jls_listener_config(false)?))?;
    println!("{}", endpoint.local_addr()?.port());
    let connection = endpoint
        .accept()
        .await
        .ok_or("missing JLS session")?
        .await?;
    assert_eq!(connection.jls_chosen_user().as_deref(), Some(USER));
    let (mut control, mut receive) = connection.accept_bi().await?;
    let mut command = [0; 8];
    receive.read_exact(&mut command).await?;
    assert_eq!(command, [4, 1, 0, 0, 0, 0, 0, 0]);
    for port in [8080u16, 8081] {
        let mut header = [0; 9];
        receive.read_exact(&mut header).await?;
        assert_eq!(&header[..7], &connect_header(port)[1..]);
        let id = &header[7..];
        let mut packet = connection.accept_uni().await?;
        let mut frame = [0; 4];
        packet.read_exact(&mut frame).await?;
        assert_eq!(&frame[..2], id);
        assert_eq!(
            usize::from(u16::from_be_bytes([frame[2], frame[3]])),
            MESSAGE.len(),
        );
        let mut payload = [0; MESSAGE.len()];
        packet.read_exact(&mut payload).await?;
        assert_eq!(&payload, MESSAGE);

        control.write_all(&header).await?;
        let mut reply = connection.open_uni().await?;
        reply.write_all(id).await?;
        reply
            .write_all(&((MESSAGE.len() + 2) as u16).to_be_bytes())
            .await?;
        reply.write_all(&port.to_be_bytes()).await?;
        reply.write_all(MESSAGE).await?;
        reply.finish()?;
        reply.stopped().await?;
        if port == 8080 {
            let before = connection.stats();
            packet.stop(0u32.into())?;
            loop {
                let stats = connection.stats();
                if stats.frame_tx.stop_sending > before.frame_tx.stop_sending
                    && stats.frame_rx.acks > before.frame_rx.acks
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            println!("first packet stream stopped");
        }
    }
    Ok(())
}

async fn serve_echo(connection: &Connection, early: bool) -> Result<()> {
    let (mut send, mut receive) = connection.accept_bi().await?;
    assert_eq!(receive.is_0rtt(), early);
    let mut data = [0; 8 + MESSAGE.len()];
    receive.read_exact(&mut data).await?;
    assert_eq!(&data[..8], &connect_header(8080));
    assert_eq!(&data[8..], MESSAGE);
    send.write_all(MESSAGE).await?;
    send.finish()?;
    send.stopped().await?;
    Ok(())
}

async fn serve_early_udp(connection: &Connection, over_stream: bool) -> Result<()> {
    let (mut control, mut receive) = connection.accept_bi().await?;
    assert!(receive.is_0rtt());
    let mut command = [0; 8];
    receive.read_exact(&mut command).await?;
    assert_eq!(
        command,
        [if over_stream { 4 } else { 3 }, 1, 0, 0, 0, 0, 0, 0]
    );
    let mut header = [0; 9];
    receive.read_exact(&mut header).await?;
    assert_eq!(&header[..7], &connect_header(8080)[1..]);
    let id = [header[7], header[8]];
    if over_stream {
        let mut packet = connection.accept_uni().await?;
        let mut frame = [0; 4];
        packet.read_exact(&mut frame).await?;
        assert_eq!(frame[..2], id);
        assert_eq!(
            usize::from(u16::from_be_bytes([frame[2], frame[3]])),
            MESSAGE.len()
        );
        let mut payload = [0; MESSAGE.len()];
        packet.read_exact(&mut payload).await?;
        assert_eq!(payload, MESSAGE);
    } else {
        let payload = connection.read_datagram().await?;
        assert_eq!(&payload[..2], &id);
        assert_eq!(&payload[2..], MESSAGE);
    }
    control.write_all(&header).await?;
    let mut response = 8080u16.to_be_bytes().to_vec();
    response.extend_from_slice(MESSAGE);
    if over_stream {
        let mut stream = connection.open_uni().await?;
        stream.write_all(&id).await?;
        stream
            .write_all(&(response.len() as u16).to_be_bytes())
            .await?;
        stream.write_all(&response).await?;
        stream.finish()?;
        stream.stopped().await?;
    } else {
        let mut packet = id.to_vec();
        packet.extend_from_slice(&response);
        connection.send_datagram(packet.into())?;
        // Keep the association open while the DATAGRAM and control frame are delivered.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}

async fn early_listener(version: u32, scenario: &str) -> Result<()> {
    let endpoint = endpoint(version, Some(jls_listener_config(scenario != "disabled")?))?;
    println!("{}", endpoint.local_addr()?.port());
    let warm = endpoint
        .accept()
        .await
        .ok_or("missing initial session")?
        .await?;
    assert_eq!(warm.jls_chosen_user().as_deref(), Some(USER));
    serve_echo(&warm, false).await?;
    // Allow the post-handshake TLS ticket flight to reach the client before closing the carrier.
    tokio::time::sleep(Duration::from_millis(75)).await;
    if scenario == "reload" {
        endpoint.set_server_config(Some(jls_listener_config(true)?));
    }
    warm.close(0u32.into(), b"reconnect");
    println!("initial session complete");

    let resumed = endpoint.accept().await.ok_or("missing reconnection")?;
    // Leave time for the client to send its first flight before the server advances TLS.
    tokio::time::sleep(Duration::from_millis(75)).await;
    let resumed = resumed.accept()?;
    let early = scenario == "resume" || scenario.starts_with("udp-");
    let connection = if early {
        resumed
            .into_0rtt()
            .map_err(|_| "server could not accept early data")?
    } else {
        resumed.await?
    };
    assert_eq!(connection.jls_chosen_user().as_deref(), Some(USER));
    match scenario {
        "reload" => {
            // A rotated ticket key invalidates the early streams. Observe both the
            // old carrier and a possible redial, keeping the old peer alive.
            let next = tokio::select! {
                incoming = endpoint.accept() => incoming,
                stream = connection.accept_bi() => {
                    if stream.is_ok() {
                        return Err("reused the carrier after a rejected ticket".into());
                    }
                    endpoint.accept().await
                }
            };
            let replacement = next.ok_or("missing replacement carrier")?.await?;
            assert_eq!(replacement.jls_chosen_user().as_deref(), Some(USER));
            serve_echo(&replacement, false).await
        }
        "udp-datagram" => serve_early_udp(&connection, false).await,
        "udp-stream" => serve_early_udp(&connection, true).await,
        _ => serve_echo(&connection, early).await,
    }
}

fn cover_idle_transport() -> Result<Arc<TransportConfig>> {
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(Duration::from_secs(90).try_into()?));
    Ok(Arc::new(transport))
}

async fn cover_listener(
    version: u32,
    certificate: &str,
    reject_proxy_traffic: bool,
    long_idle: bool,
) -> Result<()> {
    let identity = rcgen::generate_simple_self_signed(vec![SNI.to_owned()])?;
    let cert = identity.cert.der().clone();
    std::fs::write(certificate, &cert)?;
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if reject_proxy_traffic {
        tls.max_early_data_size = u32::MAX;
    }
    let mut server = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    if long_idle {
        server.transport_config(cover_idle_transport()?);
    }
    let endpoint = endpoint(version, Some(server))?;
    println!("{}", endpoint.local_addr()?.port());
    if reject_proxy_traffic {
        for _ in 0..2 {
            let incoming = endpoint.accept().await.ok_or("missing cover connection")?;
            tokio::time::sleep(Duration::from_millis(75)).await;
            let connection = incoming
                .accept()?
                .into_0rtt()
                .map_err(|_| "server could not accept the cover handshake")?;
            assert!(
                connection.accept_bi().await.is_err(),
                "ordinary TLS received proxy data"
            );
        }
        return Ok(());
    }
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            let connection = incoming.await?;
            let (mut send, mut receive) = connection.accept_bi().await?;
            let mut buffer = [0; 256];
            while let Some(count) = receive.read(&mut buffer).await? {
                send.write_all(&buffer[..count]).await?;
            }
            send.finish()?;
            send.stopped().await?;
            Result::Ok(())
        });
    }
    Ok(())
}

async fn cover_client(
    version: u32,
    peer: SocketAddr,
    certificate: &str,
    password: Option<String>,
    fragmented: bool,
    migrate: bool,
    long_idle: bool,
) -> Result<()> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(std::fs::read(certificate)?.into())?;
    let mut tls = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    if fragmented {
        fragment_client_hello(&mut tls);
    }
    if let Some(password) = password {
        tls.jls_config = rustls::jls::JlsClientConfig::new(&password, USER);
    }
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    config.version(version);
    if long_idle {
        config.transport_config(cover_idle_transport()?);
    }
    let endpoint = endpoint(version, None)?;
    // Keep the old sockets reserved so each rebind uses a distinct client port.
    let mut sockets = Vec::new();
    if migrate {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        sockets.push(socket.try_clone()?);
        endpoint.rebind(socket)?;
    }
    let connection = endpoint.connect_with(config, peer, SNI)?.await?;
    assert_ne!(connection.is_jls(), Some(true));
    let (mut send, mut receive) = connection.open_bi().await?;
    if long_idle {
        connection.handshake_confirmed().await?;
        send.write_all(MESSAGE).await?;
        let mut echoed = [0; MESSAGE.len()];
        receive.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, MESSAGE);
        println!("ready");

        let command = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            std::io::Result::Ok(line)
        })
        .await??;
        assert_eq!(command.trim(), "resume");
        let payload = b"same QUIC stream after tunnel idle";
        send.write_all(payload).await?;
        send.finish()?;
        assert_eq!(receive.read_to_end(payload.len()).await?, payload);
        println!("resumed");
        return Ok(());
    }
    if migrate {
        let mut local = endpoint.local_addr()?;
        let mut echoed = [0; MESSAGE.len()];
        send.write_all(MESSAGE).await?;
        receive.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, MESSAGE);
        for payload in [b"first migrated path".as_slice(), b"second migrated path"] {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            sockets.push(socket.try_clone()?);
            endpoint.rebind(socket)?;
            let rebound = endpoint.local_addr()?;
            assert_ne!(local, rebound);
            local = rebound;
            send.write_all(payload).await?;
            let mut echoed = vec![0; payload.len()];
            receive.read_exact(&mut echoed).await?;
            assert_eq!(echoed, payload);
        }
        send.finish()?;
        assert!(receive.read_to_end(0).await?.is_empty());
        return Ok(());
    }
    send.write_all(MESSAGE).await?;
    send.finish()?;
    assert_eq!(receive.read_to_end(MESSAGE.len()).await?, MESSAGE);
    Ok(())
}

async fn migrate_jls_client(
    version: u32,
    peer: SocketAddr,
    target: u16,
    marker: u16,
) -> Result<()> {
    let mut config = ClientConfig::new(Arc::new(QuicClientConfig::try_from(jls_tls(PASSWORD))?));
    let mut transport = TransportConfig::default();
    transport.jls_recovery();
    config
        .version(version)
        .transport_config(Arc::new(transport));
    let endpoint = endpoint(version, None)?;
    let connection = endpoint.connect_with(config, peer, SNI)?.await?;
    assert_eq!(connection.is_jls(), Some(true));
    connection.handshake_confirmed().await?;
    let (mut send, mut receive) = connection.open_bi().await?;
    send.write_all(&connect_header(target)).await?;

    let mut source = endpoint.local_addr()?;
    for phase in 0..3 {
        if phase != 0 {
            let socket = UdpSocket::bind("127.0.0.2:0")?;
            endpoint.rebind(socket)?;
            let rebound = endpoint.local_addr()?;
            assert_ne!(source, rebound);
            source = rebound;
        }
        let payload = vec![0x31 + phase; 16 * 1024];
        for _ in 0..8 {
            send.write_all(&payload).await?;
            let mut echoed = vec![0; payload.len()];
            receive.read_exact(&mut echoed).await?;
            assert_eq!(echoed, payload);
            // Continue sending non-probing frames while the peer validates the new path.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let (mut marker_send, mut marker_receive) = connection.open_bi().await?;
        marker_send.write_all(&connect_header(marker)).await?;
        marker_send.write_all(MESSAGE).await?;
        let mut echoed = [0; MESSAGE.len()];
        marker_receive.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, MESSAGE);
        println!("path {source}");
        let reply = tokio::task::spawn_blocking(|| {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            std::io::Result::Ok(line)
        })
        .await??;
        assert_eq!(reply.trim(), "continue");
        marker_send.finish()?;
        assert!(marker_receive.read_to_end(0).await?.is_empty());
    }
    send.finish()?;
    assert!(receive.read_to_end(0).await?.is_empty());
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().ok_or("missing mode")?;
    let version = match args.next().as_deref() {
        Some("v1") => 1,
        Some("v2") => QUIC_VERSION_2,
        _ => return Err("expected v1 or v2".into()),
    };
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| "crypto provider already initialized")?;
    if mode == "brutal-peer" {
        return brutal_peer::run(
            version,
            args.next()
                .ok_or("missing expected receive rate")?
                .parse()?,
            args.next()
                .ok_or("missing advertised receive rate")?
                .parse()?,
            &args.next().ok_or("missing reply type")?,
            args.next().ok_or("missing session count")?.parse()?,
        )
        .await;
    }
    if matches!(mode.as_str(), "cover-listener" | "cover-idle-listener") {
        return cover_listener(
            version,
            &args.next().ok_or("missing certificate path")?,
            args.next().as_deref() == Some("no-proxy-traffic"),
            mode == "cover-idle-listener",
        )
        .await;
    }
    let run = async {
        match mode.as_str() {
            "client" | "stats" | "fragmented-client" => {
                client(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    args.next().ok_or("missing target port")?.parse()?,
                    &args.next().ok_or("missing password")?,
                    mode == "stats",
                    mode == "fragmented-client",
                )
                .await
            }
            "listener" => listener(version).await,
            "stream-limit-listener" => {
                stream_limit_listener(version, args.next().ok_or("missing stream limit")?.parse()?)
                    .await
            }
            "packet-stream-stop-listener" => packet_stream_stop_listener(version).await,
            "brutal-loopback" => brutal_loopback(version).await,
            "brutal-inbound" => {
                brutal_inbound(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    args.next().ok_or("missing target port")?.parse()?,
                    args.next().ok_or("missing receive rate")?.parse()?,
                    args.next().ok_or("missing send rate")?.parse()?,
                    args.next()
                        .ok_or("missing ignore-client-bandwidth")?
                        .parse()?,
                )
                .await
            }
            "key-update-client" => {
                key_update_client(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    args.next().ok_or("missing target port")?.parse()?,
                    &args.next().ok_or("missing cipher suite")?,
                    args.next().as_deref() == Some("standard"),
                )
                .await
            }
            "early-listener" => {
                early_listener(version, &args.next().ok_or("missing early data scenario")?).await
            }
            "early-client" => {
                early_client(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    args.next().ok_or("missing target port")?.parse()?,
                    &args.next().ok_or("missing early data scenario")?,
                )
                .await
            }
            "cover-client"
            | "fragmented-cover-client"
            | "migrate-cover-client"
            | "cover-idle-client" => {
                cover_client(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    &args.next().ok_or("missing certificate path")?,
                    args.next(),
                    mode == "fragmented-cover-client",
                    mode == "migrate-cover-client",
                    mode == "cover-idle-client",
                )
                .await
            }
            "migrate-jls-client" => {
                migrate_jls_client(
                    version,
                    args.next().ok_or("missing peer")?.parse()?,
                    args.next().ok_or("missing target port")?.parse()?,
                    args.next().ok_or("missing marker port")?.parse()?,
                )
                .await
            }
            _ => Err("expected a client, listener, or parity probe mode".into()),
        }
    };
    let timeout = if mode == "cover-idle-client" { 80 } else { 4 };
    tokio::time::timeout(Duration::from_secs(timeout), run).await?
}
