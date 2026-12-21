//! Only linked into the benchmark example. The worker is single-threaded.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

use serde::Serialize;

struct Meter;

#[global_allocator]
static ALLOCATOR: Meter = Meter;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static BLOCKS: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static REQUESTED: AtomicUsize = AtomicUsize::new(0);

fn record(old: usize, new: usize) {
    ALLOCS.fetch_add(1, Relaxed);
    REQUESTED.fetch_add(new, Relaxed);
    let delta = new.wrapping_sub(old);
    let live = LIVE.fetch_add(delta, Relaxed).wrapping_add(delta);
    if live > PEAK.load(Relaxed) {
        PEAK.fetch_max(live, Relaxed);
    }
}

// SAFETY: forward each operation unchanged to System, never inspecting or
// retaining its pointers. Counters neither allocate nor unwind. A successful
// realloc counts as one request, replacing rather than adding a live block.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            BLOCKS.fetch_add(1, Relaxed);
            record(0, layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            BLOCKS.fetch_add(1, Relaxed);
            record(0, layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let ptr = unsafe { System.realloc(ptr, layout, size) };
        if !ptr.is_null() {
            record(layout.size(), size);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        BLOCKS.fetch_sub(1, Relaxed);
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
}

#[derive(Clone, Copy)]
pub struct Heap {
    live: usize,
    blocks: usize,
    allocations: usize,
    requested: usize,
}

impl Heap {
    pub fn now() -> Self {
        Self {
            live: LIVE.load(Relaxed),
            blocks: BLOCKS.load(Relaxed),
            allocations: ALLOCS.load(Relaxed),
            requested: REQUESTED.load(Relaxed),
        }
    }
}

// No heap buffers or syscalls in the timed region. Process-wide counters
// include allocator slack, code and the harness, unlike the heap deltas.
#[derive(Serialize)]
pub struct Process {
    rss_bytes: usize,
    rss_hwm_bytes: usize,
    private_dirty_bytes: usize,
}

impl Process {
    pub fn sample() -> Self {
        fn kb(text: &str, key: &str) -> usize {
            let rest = text.lines().find_map(|s| s.strip_prefix(key)).unwrap();
            rest.split_whitespace()
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap()
                * 1024
        }
        let mut buf = [0; 8192];
        let n = File::open("/proc/self/smaps_rollup")
            .unwrap()
            .read(&mut buf)
            .unwrap();
        let rollup = std::str::from_utf8(&buf[..n]).unwrap();
        let rss_bytes = kb(rollup, "Rss:");
        let private_dirty_bytes = kb(rollup, "Private_Dirty:");
        let n = File::open("/proc/self/status")
            .unwrap()
            .read(&mut buf)
            .unwrap();
        Self {
            rss_bytes,
            private_dirty_bytes,
            rss_hwm_bytes: kb(std::str::from_utf8(&buf[..n]).unwrap(), "VmHWM:"),
        }
    }
}

#[derive(Serialize)]
pub struct Phase {
    pub elapsed_ns: u128,
    pub live_bytes: usize,
    pub peak_bytes: usize,
    pub live_allocations: usize,
    pub total_allocations: usize,
    pub requested_bytes: usize,
    process: Process,
}

impl Heap {
    pub fn measure<T>(&self, f: impl FnOnce() -> T) -> (T, Phase) {
        let before = Self::now();
        PEAK.store(before.live, Relaxed);
        let start = Instant::now();
        let value = f();
        let elapsed_ns = start.elapsed().as_nanos();
        let end = Self::now();
        let phase = Phase {
            elapsed_ns,
            live_bytes: end.live - self.live,
            peak_bytes: PEAK.load(Relaxed) - self.live,
            live_allocations: end.blocks - self.blocks,
            total_allocations: end.allocations - before.allocations,
            requested_bytes: end.requested - before.requested,
            process: Process::sample(),
        };
        (value, phase)
    }
}
