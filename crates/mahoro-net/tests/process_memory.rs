//! Keep the process under test separate from the workspace's parallel unit tests.
#![cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    windows
))]

use std::hint::black_box;
use std::time::{Duration, Instant};

use mahoro_net::memory::process_memory;

#[test]
fn resident_sample_tracks_pages_held_by_the_process() {
    let pid = std::process::id();
    let before = process_memory(pid).expect("initial memory sample");
    assert!(before.rss > 0 && before.vms > 0, "{before:?}");

    // Touch every page. Merely reserving address space need not change RSS.
    const BYTES: usize = 32 * 1024 * 1024;
    let mut pages = vec![0_u8; BYTES];
    for (index, chunk) in pages.as_chunks_mut::<4096>().0.iter_mut().enumerate() {
        chunk[..size_of::<usize>()].copy_from_slice(&index.to_ne_bytes());
    }
    black_box(&pages);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let held = process_memory(pid).expect("memory sample with live pages");
        if held.rss.saturating_sub(before.rss) >= (BYTES / 2) as u64 {
            break;
        }
        assert!(Instant::now() < deadline, "{before:?} -> {held:?}");
        std::thread::sleep(Duration::from_millis(25));
    }
    black_box(pages);
}
