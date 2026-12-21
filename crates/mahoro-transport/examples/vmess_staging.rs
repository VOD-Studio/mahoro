//! Paired loopback staging microbenchmark, not an interoperable VMess client.
//! Time one read and sealing only; rotate the variants and exclude round zero.

use ring::{
    aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use shake::{ExtendableOutput, Shake128, Shake128Reader, Update, XofReader};
use std::{
    hint::black_box,
    io::{IoSliceMut, Read, Write},
    net::{TcpListener, TcpStream},
    time::Instant,
};
const PAYLOAD: usize = 16384 - 16;
const WIRE: usize = PAYLOAD + 18;
struct Stream {
    tx: TcpStream,
    rx: TcpStream,
    scratch: Vec<u8>,
    wire: Vec<u8>,
    mask: Shake128Reader,
    key: LessSafeKey,
    iv: [u8; 16],
    count: u16,
}
impl Stream {
    fn new() -> Self {
        let srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let tx = TcpStream::connect(srv.local_addr().unwrap()).unwrap();
        tx.set_nodelay(true).unwrap();
        let rx = srv.accept().unwrap().0;
        let rng = SystemRandom::new();
        let mut iv = [0u8; 16];
        let mut key = [0u8; 16];
        rng.fill(&mut iv).unwrap();
        rng.fill(&mut key).unwrap();
        let key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).unwrap());
        let mut shake = Shake128::default();
        shake.update(&iv);
        Self {
            tx,
            rx,
            iv,
            key,
            count: 0,
            scratch: vec![0; 65536],
            wire: vec![0; 65536 + 18 * 5],
            mask: shake.finalize_xof(),
        }
    }
    fn step(
        &mut self,
        packet: &[u8],
        vector: bool,
        timings: &mut u128,
        records: &mut usize,
    ) -> usize {
        self.tx.write_all(packet).unwrap();
        let size = packet.len();
        let start = Instant::now();
        let n = if vector {
            let mut slices: [_; 5] = std::array::from_fn(|_| IoSliceMut::new(&mut []));
            for (slot, buf) in slices
                .iter_mut()
                .zip(self.wire[..size + 18 * size.div_ceil(PAYLOAD)].chunks_mut(WIRE))
            {
                let len = buf.len();
                *slot = IoSliceMut::new(&mut buf[2..len - 16]);
            }
            self.rx
                .read_vectored(&mut slices[..size.div_ceil(PAYLOAD)])
                .unwrap()
        } else {
            self.rx.read(&mut self.scratch[..size]).unwrap()
        };
        let wire = &mut self.wire[..n + n.div_ceil(PAYLOAD) * 18];
        for (i, record) in wire.chunks_mut(WIRE).enumerate() {
            let mut mask = [0u8; 2];
            self.mask.read(&mut mask);
            let total = (record.len() - 2) as u16;
            record[..2].copy_from_slice(&(total ^ u16::from_be_bytes(mask)).to_be_bytes());
            let (data, tag) = record[2..].split_at_mut(total as usize - 16);
            if !vector {
                data.copy_from_slice(&self.scratch[i * PAYLOAD..i * PAYLOAD + data.len()]);
            }
            let mut nonce: [u8; 12] = self.iv[..12].try_into().unwrap();
            nonce[..2].copy_from_slice(&self.count.to_be_bytes());
            self.count = self.count.checked_add(1).unwrap();
            let mac = self
                .key
                .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::empty(), data)
                .unwrap();
            tag.copy_from_slice(mac.as_ref());
        }
        black_box(wire);
        *timings += start.elapsed().as_nanos();
        *records += n.div_ceil(PAYLOAD);
        if n != size {
            self.rx.read_exact(&mut self.scratch[n..size]).unwrap();
        }
        n
    }
}
fn main() {
    println!("streams,round,method,window,ns_per_mib,records,short_reads");
    for count in [1, 16] {
        let data: Vec<_> = (0..65536).map(|i| (i % 251) as u8).collect();
        let mut variants = [
            (false, 65532),
            (false, 65472),
            (true, 65532),
            (true, 65472),
            (true, 65460),
            (false, 16368),
            (true, 16368),
            (false, 4096),
            (true, 4096),
        ];
        for round in 0..13 {
            for &(vector, size) in &variants {
                let mut streams: Vec<_> = (0..count).map(|_| Stream::new()).collect();
                let mut t = 0;
                let mut bytes = 0;
                let mut records = 0;
                let mut short = 0;
                for i in 0..(16 * 1024 * 1024 / size + count) {
                    let n = streams[i % count].step(&data[..size], vector, &mut t, &mut records);
                    short += usize::from(n != size);
                    bytes += n;
                }
                println!(
                    "{count},{round},{},{size},{:.1},{records},{short}",
                    if vector { "readv" } else { "copy" },
                    t as f64 * 1048576. / bytes as f64
                );
            }
            variants.rotate_left(4);
            if round % 4 == 2 {
                variants.reverse();
            }
        }
    }
}
