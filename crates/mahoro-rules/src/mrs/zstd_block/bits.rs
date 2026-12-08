//! Least-significant-bit-first writes for Zstandard's entropy streams.

pub(super) struct Bits<'a> {
    output: &'a mut Vec<u8>,
    pending: u64,
    count: u32,
}

impl<'a> Bits<'a> {
    pub(super) fn new(output: &'a mut Vec<u8>) -> Self {
        Self {
            output,
            pending: 0,
            count: 0,
        }
    }

    pub(super) fn push(&mut self, value: u32, width: u32) {
        self.pending |= (u64::from(value) & ((1 << width) - 1)) << self.count;
        self.count += width;
        while self.count >= 8 {
            self.output.push(self.pending as u8);
            self.pending >>= 8;
            self.count -= 8;
        }
    }

    pub(super) fn finish(self) {
        if self.count != 0 {
            self.output.push(self.pending as u8);
        }
    }

    pub(super) fn finish_reverse(mut self) {
        self.push(1, 1);
        self.finish();
    }
}
