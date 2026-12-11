use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Scenario {
    aead: &'static str,
    mode: &'static str,
    pure_downlink: bool,
    patterns: &'static [&'static str],
}

const SCENARIOS: [Scenario; 3] = [
    Scenario {
        aead: "none",
        mode: "prefer_ascii",
        pure_downlink: true,
        patterns: &[],
    },
    Scenario {
        aead: "aes-128-gcm",
        mode: "up_ascii_down_entropy",
        pure_downlink: false,
        patterns: &["xpxvvpvv", "vxpvxvvp"],
    },
    Scenario {
        aead: "chacha20-poly1305",
        mode: "up_entropy_down_ascii",
        pure_downlink: true,
        patterns: &["xpxvvpvv", "vxpvxvvp"],
    },
];

fn pair(scenario: &Scenario) -> (Config, Config) {
    let options = Options {
        key: format!("02{}", "00".repeat(31)),
        method: scenario.aead.to_owned(),
        table_type: scenario.mode.to_owned(),
        custom_tables: scenario.patterns.iter().map(|&s| s.to_owned()).collect(),
        padding_min: 3,
        padding_max: 7,
        pure_downlink: scenario.pure_downlink,
        ..Options::default()
    };
    let server = Options {
        key: "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022".to_owned(),
        ..options.clone()
    };
    (
        Config::new(options, Role::Client).unwrap(),
        Config::new(server, Role::Server).unwrap(),
    )
}

async fn last_table_client(cfg: &Config) -> EarlyClient {
    let table = cfg.tables.last().unwrap().clone();
    let hint = (cfg.tables.len() > 1).then(|| table.hint());
    cfg.prepare_early_client_for_table(table, hint)
        .await
        .unwrap()
}

#[tokio::test]
async fn early_exchange_handles_nonce_and_uses_fresh_records_with_directional_tables() {
    for scenario in SCENARIOS {
        let (client_config, server_config) = pair(&scenario);
        assert_eq!(client_config.seed(), server_config.seed());
        let mut client = last_table_client(&client_config).await;
        assert!(!client.ready());
        let error = client.wrap(()).err().unwrap();
        assert_eq!(error.to_string(), "early handshake not completed");

        let server = server_config
            .prepare_early_server(client.request_payload())
            .await
            .unwrap();
        assert_eq!(
            server.user_hash(),
            kip::user_hash(&client_config.options.key)
        );
        assert_eq!(server.table.hint(), client.table.hint());
        assert!(client.handle_response(&[]).await.is_err());
        assert!(!client.ready());
        let other = last_table_client(&client_config).await;
        let other_server = server_config
            .prepare_early_server(other.request_payload())
            .await
            .unwrap();
        let error = client
            .handle_response(other_server.response_payload())
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "early handshake nonce mismatch");
        assert!(!client.ready());

        client
            .handle_response(server.response_payload())
            .await
            .unwrap();
        assert!(client.ready());
        assert!(client.handle_response(&[]).await.is_err());
        assert!(client.ready());
        // Early request replay is checked before creating another session.
        assert!(
            server_config
                .prepare_early_server(client.request_payload())
                .await
                .is_err()
        );

        let (client_pipe, server_pipe) = tokio::io::duplex(47);
        let mut outbound = client.wrap(client_pipe).unwrap();
        let mut inbound = server.wrap(server_pipe).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::try_join!(
                async {
                    outbound.write_all(b"new client record").await?;
                    outbound.flush().await?;
                    let mut response = [0; 17];
                    outbound.read_exact(&mut response).await?;
                    assert_eq!(&response, b"new server record");
                    io::Result::Ok(())
                },
                async {
                    let mut request = [0; 17];
                    inbound.read_exact(&mut request).await?;
                    assert_eq!(&request, b"new client record");
                    inbound.write_all(b"new server record").await?;
                    inbound.flush().await
                }
            )
        })
        .await
        .unwrap()
        .unwrap();
    }
}

async fn modified_request(client: &EarlyClient, hello: &ClientHello, kind: u8) -> Vec<u8> {
    let initial = DirectionalKeys::initial(&client.seed);
    let mut records = client
        .codec
        .wrap(Vec::new(), &client.table, &initial, Role::Client)
        .unwrap();
    kip::write_message(&mut records, kind, &hello.encode())
        .await
        .unwrap();
    records.into_inner().into_inner()
}

#[tokio::test]
async fn early_server_checks_message_type_time_skew_and_shared_replay() {
    let (client_config, server_config) = pair(&SCENARIOS[0]);
    let client = last_table_client(&client_config).await;
    let error = server_config.prepare_early_server(&[]).await.err().unwrap();
    assert_eq!(error.to_string(), "empty early payload");
    let wrong_kip_type = modified_request(&client, &client.exchange.hello, kip::SERVER_HELLO).await;
    let error = server_config
        .prepare_early_server(&wrong_kip_type)
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "unexpected early handshake message: 2");

    let mut stale_hello = client.exchange.hello.clone();
    stale_hello.timestamp -= 120;
    let stale = modified_request(&client, &stale_hello, kip::CLIENT_HELLO).await;
    let error = server_config
        .prepare_early_server(&stale)
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "time skew/replay");

    assert!(
        server_config
            .prepare_early_server(client.request_payload())
            .await
            .is_ok()
    );
    let error = kip::validate_client_hello(&client.exchange.hello).unwrap_err();
    assert_eq!(error.to_string(), "replay");
    let error = server_config
        .prepare_early_server(client.request_payload())
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "replay detected");
}

#[tokio::test]
async fn early_server_reports_first_ordered_error_even_when_another_table_is_tried() {
    let (client_config, server_config) = pair(&SCENARIOS[1]);
    let invalid = 0x0000_ed12;
    assert!(
        server_config
            .tables
            .iter()
            .all(|table| table.hint() != invalid)
    );
    let client = client_config
        .prepare_early_client_for_table(client_config.tables[0].clone(), Some(invalid))
        .await
        .unwrap();
    let error = server_config
        .prepare_early_server(client.request_payload())
        .await
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        format!("resolve table hint failed: unknown table hint: {invalid}")
    );
    let error = server_config
        .prepare_early_server(client.request_payload())
        .await
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "replay detected");
}

#[tokio::test]
#[ignore = "build the pinned Go Sudoku early peer with its overlay fixture"]
async fn interoperability_with_pinned_early_sudoku_handshake() {
    use std::io::{BufRead, BufReader, Write as _};
    use std::process::{Command, Stdio};
    use tokio::net::{TcpListener, TcpStream};

    let binary =
        std::env::var_os("MAHORO_SUDOKU_EARLY_GO_PEER").expect("set MAHORO_SUDOKU_EARLY_GO_PEER");
    for scenario in SCENARIOS {
        let command = |side: &str| {
            let mut command = Command::new(&binary);
            command
                .args(["-test.run=^TestMahoroInteropEarlySudokuPeer$", "-test.v"])
                .env("MAHORO_SUDOKU_EARLY_SIDE", side)
                .env("MAHORO_SUDOKU_EARLY_AEAD", scenario.aead)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
            command
        };
        let (client, server) = pair(&scenario);
        let mut state = last_table_client(&client).await;
        let mut peer = command("server").spawn().unwrap();
        writeln!(
            peer.stdin.take().unwrap(),
            "{}",
            hex::encode(state.request_payload())
        )
        .unwrap();
        let mut stdout = BufReader::new(peer.stdout.take().unwrap()).lines();
        let answer = read_early_marker(&mut stdout);
        let (payload, address) = answer.split_once(' ').unwrap();
        state
            .handle_response(&hex::decode(payload).unwrap())
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let tcp = TcpStream::connect(address).await.unwrap();
            let mut wrapped = state.wrap(tcp).unwrap();
            wrapped.write_all(b"request").await.unwrap();
            wrapped.flush().await.unwrap();
            let mut response = [0; 8];
            wrapped.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"response");
        })
        .await
        .unwrap();
        assert!(
            peer.wait().unwrap().success(),
            "{scenario_aead}: {stdout:?}",
            scenario_aead = scenario.aead
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = command("client")
            .env(
                "MAHORO_SUDOKU_EARLY_ADDR",
                listener.local_addr().unwrap().to_string(),
            )
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(peer.stdout.take().unwrap()).lines();
        let request = read_early_marker(&mut stdout);
        let state = server
            .prepare_early_server(&hex::decode(request).unwrap())
            .await
            .unwrap();
        assert_eq!(state.user_hash(), kip::user_hash(&client.options.key));
        writeln!(
            peer.stdin.take().unwrap(),
            "{}",
            hex::encode(state.response_payload())
        )
        .unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut wrapped = state.wrap(tcp).unwrap();
            let mut request = [0; 7];
            wrapped.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"request");
            wrapped.write_all(b"response").await.unwrap();
            wrapped.flush().await.unwrap();
        })
        .await
        .unwrap();
        assert!(
            peer.wait().unwrap().success(),
            "{scenario_aead}: {stdout:?}",
            scenario_aead = scenario.aead
        );
    }
}

fn read_early_marker(stdout: &mut impl Iterator<Item = io::Result<String>>) -> String {
    let mut output = Vec::new();
    for line in stdout {
        let line = line.unwrap();
        if let Some(payload) = line.strip_prefix("EARLY ") {
            return payload.to_owned();
        }
        output.push(line);
    }
    panic!("missing pinned peer early payload: {}", output.join("\n"));
}
