use std::time::Duration;

use quinn_jls::{Connection, RecvStream, SendStream};

use super::{Result, connect_header, endpoint, jls_listener_config};

const OPCODE: u64 = 0x6d69_686f_6d6f_0001;
const WARMUP: &[u8] = b"warmup";
const PAYLOAD: usize = 128 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Reply {
    Fixed,
    Auto,
    Rejected,
    BadVersion,
    Short,
    Oversized,
    Stall,
    Disabled,
}

impl Reply {
    fn parse(value: &str) -> Result<Self> {
        Ok(match value {
            "fixed" => Self::Fixed,
            "auto" => Self::Auto,
            "rejected" => Self::Rejected,
            "bad-version" => Self::BadVersion,
            "short" => Self::Short,
            "oversized" => Self::Oversized,
            "stall" => Self::Stall,
            "disabled" => Self::Disabled,
            _ => return Err("unknown Brutal reply".into()),
        })
    }

    async fn send(self, stream: &mut SendStream, advertised_receive: u64) -> Result<()> {
        let mut response = [0xcc; 68];
        response[..4].copy_from_slice(&[1, 0x80 | u8::from(self == Self::Auto), 0, 64]);
        response[4..12].copy_from_slice(&advertised_receive.to_be_bytes());
        let length = match self {
            Self::Rejected => 0,
            Self::BadVersion => {
                response[0] = 2;
                12
            }
            Self::Oversized => {
                response[3] = 65;
                68
            }
            Self::Short => 11,
            Self::Fixed | Self::Auto => response.len(),
            _ => return Err("this fixture case does not respond to negotiation".into()),
        };
        stream.write_all(&response[..length]).await?;
        stream.finish()?;
        Ok(())
    }
}

pub(super) async fn run(
    version: u32,
    expected_receive: u64,
    advertised_receive: u64,
    reply: &str,
    sessions: usize,
) -> Result<()> {
    let reply = Reply::parse(reply)?;
    let server = endpoint(version, Some(jls_listener_config(sessions > 1)?))?;
    println!("{}", server.local_addr()?.port());
    for _ in 0..sessions {
        let incoming = server
            .accept()
            .await
            .ok_or("missing outgoing QUIC connection")?;
        let connection = incoming.await?;
        tokio::time::timeout(
            Duration::from_secs(17),
            serve(&connection, expected_receive, advertised_receive, reply),
        )
        .await??;
        connection.close(0u32.into(), b"fixture completed");
        println!("closed");
    }
    server.wait_idle().await;
    Ok(())
}

async fn serve(
    connection: &Connection,
    expected_receive: u64,
    advertised_receive: u64,
    reply: Reply,
) -> Result<()> {
    assert_eq!(connection.is_jls(), Some(true));
    let mut negotiation = None;
    let mut business = None;
    while business.is_none() || (negotiation.is_none() && reply != Reply::Disabled) {
        let (send, mut receive) = connection.accept_bi().await?;
        let mut command = [0];
        receive.read_exact(&mut command).await?;
        match command[0] {
            0xff => {
                assert!(negotiation.is_none() && reply != Reply::Disabled);
                let mut opcode = [0; 8];
                receive.read_exact(&mut opcode).await?;
                assert_eq!(u64::from_be_bytes(opcode), OPCODE);
                let mut frame = [0; 12];
                receive.read_exact(&mut frame).await?;
                assert_eq!(frame[..4], [1, 0, 0, 8]);
                assert_eq!(frame[4..], expected_receive.to_be_bytes());
                negotiation = Some((send, receive));
            }
            1 => {
                assert!(business.is_none());
                let mut target = [0; 7];
                receive.read_exact(&mut target).await?;
                assert_eq!(target, connect_header(8080)[1..]);
                business = Some((send, receive));
            }
            _ => return Err("unexpected ShadowQUIC command".into()),
        }
    }
    let (mut app_send, mut app_receive) = business.ok_or("missing CONNECT stream")?;
    // The client must service a business request before receiving the negotiation reply.
    let mut warmup = [0; WARMUP.len()];
    app_receive.read_exact(&mut warmup).await?;
    assert_eq!(&warmup, WARMUP);
    app_send.write_all(WARMUP).await?;

    if let Some((mut send, mut receive)) = negotiation {
        if reply == Reply::Stall {
            println!("ready");
            let upload = check_upload(&mut app_send, &mut app_receive);
            let deadline = async {
                assert!(
                    receive.read(&mut [0]).await?.is_none(),
                    "unexpected negotiation data"
                );
                println!("expired");
                Result::Ok(())
            };
            tokio::try_join!(upload, deadline)?;
            let mut marker = [0u8; 5];
            app_receive.read_exact(&mut marker).await?;
            assert_eq!(&marker, b"after");
            app_send.write_all(&marker).await?;
        } else {
            reply.send(&mut send, advertised_receive).await?;
            send.stopped().await?;
            println!("ready");
            check_upload(&mut app_send, &mut app_receive).await?;
        }
    } else {
        assert!(
            tokio::time::timeout(Duration::from_millis(100), connection.accept_bi())
                .await
                .is_err()
        );
        println!("ready");
        check_upload(&mut app_send, &mut app_receive).await?;
    }
    app_send.finish()?;
    app_send.stopped().await?;
    Ok(())
}

async fn check_upload(send: &mut SendStream, receive: &mut RecvStream) -> Result<()> {
    let mut payload = vec![0u8; PAYLOAD];
    receive.read_exact(&mut payload).await?;
    assert!(payload.iter().all(|byte| *byte == 0x42));
    send.write_all(b"+").await?;
    Ok(())
}
