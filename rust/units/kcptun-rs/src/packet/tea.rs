use cfb_mode::cipher::{
    Block, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, Key,
    KeyInit, KeySizeUser, ParBlocksSizeUser,
    consts::{U1, U8, U16},
    inout::InOut,
};
use zeroize::Zeroizing;

const DELTA: u32 = 0x9e37_79b9;
// The pinned Go selector uses 16 half-rounds, or eight TEA cycles.
const CYCLES: usize = 8;

/// Wheeler and Needham's TEA with the Kcptun cycle count and big-endian words.
#[derive(Clone)]
pub(super) struct Tea(Zeroizing<[u32; 4]>);

impl KeySizeUser for Tea {
    type KeySize = U16;
}

impl KeyInit for Tea {
    fn new(key: &Key<Self>) -> Self {
        let (words, _) = key.as_chunks::<4>();
        Self(Zeroizing::new(std::array::from_fn(|index| {
            u32::from_be_bytes(words[index])
        })))
    }
}

impl BlockSizeUser for Tea {
    type BlockSize = U8;
}

impl ParBlocksSizeUser for Tea {
    type ParBlocksSize = U1;
}

impl BlockCipherEncrypt for Tea {
    fn encrypt_with_backend(&self, closure: impl BlockCipherEncClosure<BlockSize = U8>) {
        closure.call(self);
    }
}

impl BlockCipherEncBackend for Tea {
    fn encrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
        let (words, _) = block.get_in().as_chunks::<4>();
        let mut left = u32::from_be_bytes(words[0]);
        let mut right = u32::from_be_bytes(words[1]);
        let mut sum = 0u32;
        for _ in 0..CYCLES {
            sum = sum.wrapping_add(DELTA);
            left = left.wrapping_add(mix(right, sum, self.0[0], self.0[1]));
            right = right.wrapping_add(mix(left, sum, self.0[2], self.0[3]));
        }
        let output = block.get_out();
        output[..4].copy_from_slice(&left.to_be_bytes());
        output[4..].copy_from_slice(&right.to_be_bytes());
    }
}

fn mix(word: u32, sum: u32, left_key: u32, right_key: u32) -> u32 {
    (word << 4).wrapping_add(left_key)
        ^ word.wrapping_add(sum)
        ^ (word >> 5).wrapping_add(right_key)
}
