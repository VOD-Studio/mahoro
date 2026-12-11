use super::*;

use futures_util::poll;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{advance, timeout};

const SOON: Duration = Duration::from_secs(1);

fn open() -> (SplitSessions, String, SplitSession, SplitIo) {
    let sessions = SplitSessions::new(Duration::ZERO);
    let (token, io) = sessions.create().unwrap();
    assert_eq!(URL_SAFE_NO_PAD.decode(&token).unwrap().len(), 16);
    let session = sessions.get(&token).unwrap();
    (sessions, token, session, io)
}

#[tokio::test]
async fn acknowledges_only_consumed_uploads_and_never_replays_a_duplicate() {
    let (_, _, session, mut app) = open();
    assert!(matches!(
        session.upload(2, Bytes::from_static(b"gap")).await,
        Err(UploadError::Gap)
    ));

    let mut first = std::pin::pin!(session.upload(1, Bytes::from_static(b"first")));
    assert!(poll!(first.as_mut()).is_pending());
    let mut prefix = [0; 2];
    timeout(SOON, app.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prefix, b"fi");
    assert!(poll!(first.as_mut()).is_pending());
    let mut rest = [0; 3];
    app.read_exact(&mut rest).await.unwrap();
    assert_eq!(&rest, b"rst");
    first.await.unwrap();

    session
        .upload(1, Bytes::from_static(b"duplicate"))
        .await
        .unwrap();
    session.upload(2, Bytes::new()).await.unwrap();
    let (upload, read) = tokio::join!(
        session.upload(3, Bytes::from_static(b"new")),
        app.read_exact(&mut rest)
    );
    upload.unwrap();
    read.unwrap();
    assert_eq!(&rest, b"new");
}

#[tokio::test]
async fn dropping_http_upload_waiter_does_not_release_a_partially_written_sequence() {
    let (_, _, session, mut app) = open();
    let mut first = Box::pin(session.upload(1, Bytes::from_static(b"upload")));
    assert!(poll!(first.as_mut()).is_pending());
    let mut prefix = [0; 3];
    timeout(SOON, app.read_exact(&mut prefix))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&prefix, b"upl");
    drop(first);

    let mut retry = std::pin::pin!(session.upload(1, Bytes::from_static(b"overlap")));
    assert!(poll!(retry.as_mut()).is_pending());
    let mut remaining = [0; 3];
    app.read_exact(&mut remaining).await.unwrap();
    assert_eq!(&remaining, b"oad");
    timeout(SOON, retry).await.unwrap().unwrap();
    let (result, read) = tokio::join!(
        session.upload(2, Bytes::from_static(b"new")),
        app.read_exact(&mut remaining)
    );
    result.unwrap();
    read.unwrap();
    assert_eq!(&remaining, b"new");
}

#[tokio::test(start_paused = true)]
async fn upload_timeout_closes_the_registration_and_wakes_both_directions() {
    let sessions = SplitSessions::with_timeouts(SOON * 20, SOON * 10, SOON);
    let (token, app) = sessions.create().unwrap();
    let session = sessions.get(&token).unwrap();
    let lease = session.acquire_pull().await.unwrap();
    let mut upload = std::pin::pin!(session.upload(1, Bytes::from_static(b"unread")));
    assert!(poll!(upload.as_mut()).is_pending());
    tokio::task::yield_now().await;
    advance(SOON).await;
    let Err(UploadError::Io(err)) = upload.await else {
        panic!("blocked upload did not time out");
    };
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert!(lease.cancellation().is_cancelled());
    assert!(!sessions.contains(&token));
    let (mut read, mut write) = tokio::io::split(app);
    assert_eq!(read.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(
        write.write(b"gone").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert!(matches!(
        session.upload(1, Bytes::new()).await,
        Err(UploadError::Gone)
    ));
}

#[tokio::test]
async fn pull_takeover_waits_then_replays_an_unfinished_http_frame_once() {
    let (_, _, session, mut app) = open();
    let mut first = session.acquire_pull().await.unwrap();
    let (read, written) = tokio::join!(first.next(), app.write_all(b"retained"));
    written.unwrap();
    assert_eq!(read, PullRead::Data(b"retained"));
    let signal = first.cancellation().clone();
    let mut takeover = std::pin::pin!(session.acquire_pull());
    assert!(poll!(takeover.as_mut()).is_pending());
    assert!(signal.is_cancelled());
    assert_eq!(first.next().await, PullRead::Cancelled);
    assert!(poll!(takeover.as_mut()).is_pending());
    drop(first);

    let mut second = timeout(SOON, takeover).await.unwrap().unwrap();
    assert_eq!(second.next().await, PullRead::Data(b"retained"));
    second.consume_pending();
    drop(second);

    let mut third = session.acquire_pull().await.unwrap();
    let (read, written) = tokio::join!(third.next(), app.write_all(b"fresh"));
    written.unwrap();
    assert_eq!(read, PullRead::Data(b"fresh"));
}

#[tokio::test]
async fn a_cancelled_read_keeps_an_already_reserved_frame_for_the_next_pull() {
    let (_, _, session, mut app) = open();
    let mut first = session.acquire_pull().await.unwrap();
    let mut blocked = Box::pin(first.next());
    assert!(poll!(blocked.as_mut()).is_pending());
    app.write_all(b"reserved").await.unwrap();
    drop(blocked);
    drop(first);
    let mut second = session.acquire_pull().await.unwrap();
    assert_eq!(second.next().await, PullRead::Data(b"reserved"));
}

#[tokio::test]
async fn large_downlink_payloads_require_a_new_read_for_each_bounded_frame() {
    let (_, _, session, mut app) = open();
    let mut lease = session.acquire_pull().await.unwrap();
    let payload = vec![0x31; DOWNLINK_FRAME_SIZE + 1];
    let (read, written) = tokio::join!(lease.next(), app.write(&payload));
    assert_eq!(written.unwrap(), DOWNLINK_FRAME_SIZE);
    assert_eq!(read, PullRead::Data(&payload[..DOWNLINK_FRAME_SIZE]));
    assert!(poll!(std::pin::pin!(app.write(&payload[DOWNLINK_FRAME_SIZE..]))).is_pending());
    lease.consume_pending();
    let (read, written) = tokio::join!(lease.next(), app.write(&payload[DOWNLINK_FRAME_SIZE..]));
    assert_eq!(written.unwrap(), 1);
    assert_eq!(read, PullRead::Data(&payload[DOWNLINK_FRAME_SIZE..]));
}

#[tokio::test]
async fn app_downlink_half_close_leaves_the_uplink_alive() {
    let (sessions, token, session, mut app) = open();
    let mut lease = session.acquire_pull().await.unwrap();
    assert!(poll!(std::pin::pin!(app.write(b"no downlink reader"))).is_pending());
    app.shutdown().await.unwrap();
    assert_eq!(lease.next().await, PullRead::Eof);
    lease.finish_downlink();
    assert!(sessions.contains(&token));
    let mut bytes = [0; 4];
    let (result, read) = tokio::join!(
        session.upload(1, Bytes::from_static(b"tail")),
        app.read_exact(&mut bytes)
    );
    result.unwrap();
    read.unwrap();
    assert_eq!(&bytes, b"tail");
    assert!(sessions.finish_upload(&token));
    assert!(!sessions.contains(&token));
    assert!(!lease.cancellation().is_cancelled());
    assert_eq!(app.read(&mut bytes).await.unwrap(), 0);
}

#[tokio::test]
async fn client_uplink_fin_wakes_app_reads_without_interrupting_the_downlink() {
    let (sessions, token, session, mut app) = open();
    session.upload(1, Bytes::new()).await.unwrap();
    assert!(sessions.finish_upload(&token));
    assert!(sessions.finish_upload(&token));
    session
        .upload(1, Bytes::from_static(b"already acknowledged"))
        .await
        .unwrap();
    session.upload(2, Bytes::new()).await.unwrap();
    assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
    let mut lease = session.acquire_pull().await.unwrap();
    let (read, written) = tokio::join!(lease.next(), app.write_all(b"tail"));
    written.unwrap();
    assert_eq!(read, PullRead::Data(b"tail"));
    lease.consume_pending();
    app.shutdown().await.unwrap();
    assert_eq!(lease.next().await, PullRead::Eof);
    lease.finish_downlink();
    assert!(!sessions.contains(&token));
    assert!(!lease.cancellation().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn fin_interrupts_a_blocked_upload_and_closes_the_session() {
    let (sessions, token, session, mut app) = open();
    let lease = session.acquire_pull().await.unwrap();
    let mut uploading = std::pin::pin!(session.upload(1, Bytes::from_static(b"prefix")));
    assert!(poll!(uploading.as_mut()).is_pending());
    let mut prefix = [0; 3];
    app.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"pre");
    assert!(sessions.finish_upload(&token));
    assert!(
        matches!(uploading.await, Err(UploadError::Io(err)) if err.kind() == io::ErrorKind::BrokenPipe)
    );
    assert_eq!(app.read(&mut prefix).await.unwrap(), 0);
    assert!(!sessions.contains(&token));
    assert!(lease.cancellation().is_cancelled());
}

#[tokio::test(start_paused = true)]
async fn active_pulls_block_idle_reaping_and_header_checks_do_not_extend_ttl() {
    let sessions = SplitSessions::with_timeouts(SOON, SOON / 10, SOON);
    let (unguarded, mut idle_app) = sessions.create().unwrap();
    let (guarded, mut active_app) = sessions.create().unwrap();
    let session = sessions.get(&guarded).unwrap();
    let mut lease = session.acquire_pull().await.unwrap();
    advance(SOON / 2).await;
    assert!(sessions.contains(&unguarded));
    assert_eq!(lease.next().await, PullRead::Timeout);
    advance(SOON).await;
    assert_eq!(idle_app.read(&mut [0]).await.unwrap(), 0);
    assert!(!sessions.contains(&unguarded));
    assert!(sessions.contains(&guarded));
    drop(lease);
    advance(SOON).await;
    assert_eq!(active_app.read(&mut [0]).await.unwrap(), 0);
    assert!(!sessions.contains(&guarded));
    assert!(session.acquire_pull().await.is_none());
}

#[tokio::test]
async fn explicit_close_cancels_the_pull_and_releases_a_waiting_takeover() {
    let (sessions, token, session, app) = open();
    let mut first = session.acquire_pull().await.unwrap();
    let mut takeover = std::pin::pin!(session.acquire_pull());
    assert!(poll!(takeover.as_mut()).is_pending());
    assert!(sessions.close(&token));
    assert!(!sessions.close(&token));
    assert_eq!(first.next().await, PullRead::Cancelled);
    drop(first);
    assert!(timeout(SOON, takeover).await.unwrap().is_none());
    let (mut app, _) = tokio::io::split(app);
    assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
}
