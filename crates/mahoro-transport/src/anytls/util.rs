use std::collections::HashMap;
use std::time::Duration;

use tokio::time::{Instant, sleep, timeout_at};
use tokio_util::sync::{CancellationToken, DropGuard};

pub(super) fn decode_settings(data: &[u8]) -> HashMap<&[u8], &[u8]> {
    data.split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let equals = line.iter().position(|&byte| byte == b'=')?;
            Some((&line[..equals], &line[equals + 1..]))
        })
        .collect()
}

pub(super) fn encode_settings(fields: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut data = Vec::new();
    for (index, &(key, value)) in fields.iter().enumerate() {
        if index != 0 {
            data.push(b'\n');
        }
        data.extend_from_slice(key);
        data.push(b'=');
        data.extend_from_slice(value);
    }
    data
}

pub(super) fn watch_deadline(
    parent: &CancellationToken,
    delay: Duration,
    on_timeout: impl FnOnce() + Send + 'static,
) -> DropGuard {
    let deadline = Instant::now() + delay;
    let watch = parent.child_token();
    let cancel = watch.clone().drop_guard();
    tokio::spawn(async move {
        if timeout_at(deadline, watch.cancelled()).await.is_err() {
            on_timeout();
        }
    });
    cancel
}

pub(super) async fn run_periodic(
    closed: CancellationToken,
    delay: Duration,
    mut callback: impl FnMut(),
) {
    loop {
        sleep(delay).await;
        // The reference checks cancellation after the scheduled callback runs.
        callback();
        if closed.is_cancelled() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::mpsc;
    use tokio::time::advance;

    use super::*;

    #[test]
    fn settings_match_pinned_go_vectors() {
        let vectors = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../rust/app-cases/fixtures/anytls-util-settings.txt"
        ));
        let decode = |value| {
            if value == "-" {
                Vec::new()
            } else {
                hex::decode(value).unwrap()
            }
        };
        for (index, line) in vectors.lines().enumerate() {
            let (raw, expected) = line.split_once(' ').unwrap();
            let raw = decode(raw);
            let mut fields = decode_settings(&raw).into_iter().collect::<Vec<_>>();
            fields.sort_unstable();
            assert_eq!(encode_settings(&fields), decode(expected), "vector {index}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_fires_once_and_can_be_cancelled() {
        let parent = CancellationToken::new();
        let delay = Duration::from_secs(1);
        let (send, mut receive) = mpsc::unbounded_channel();
        let cancelled = send.clone();
        let watch = watch_deadline(&parent, delay, move || cancelled.send(1).unwrap());
        drop(watch);
        let watch = watch_deadline(&parent, delay, move || send.send(2).unwrap());
        assert_eq!(receive.recv().await, Some(2));
        assert_eq!(receive.recv().await, None);
        drop(watch);
    }

    #[tokio::test(start_paused = true)]
    async fn routine_checks_cancellation_after_the_scheduled_callback() {
        let context = CancellationToken::new();
        let delay = Duration::from_secs(1);
        let (send, mut receive) = mpsc::unbounded_channel();
        let routine = tokio::spawn(run_periodic(context.clone(), delay, move || {
            send.send(Instant::now()).unwrap();
        }));
        let started = Instant::now();
        let first = receive.recv().await.unwrap();
        assert!(first >= started + delay);
        advance(delay / 2).await;
        context.cancel();
        let last = receive.recv().await.unwrap();
        assert!(last >= first + delay);
        assert_eq!(receive.recv().await, None);
        routine.await.unwrap();
    }
}
