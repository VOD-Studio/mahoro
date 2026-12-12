use ::xtea::Xtea;
use cfb_mode::cipher::{
    Block, BlockCipherEncBackend, BlockCipherEncClosure, BlockCipherEncrypt, BlockSizeUser, Key,
    KeyInit, KeySizeUser, ParBlocksSizeUser,
    consts::{U1, U8, U16},
    inout::InOut,
};
use zeroize::Zeroizing;

/// Adapt RustCrypto XTEA's little-endian words to the pinned Go convention.
pub(super) struct BigEndianXtea(Xtea);

impl KeySizeUser for BigEndianXtea {
    type KeySize = U16;
}

impl KeyInit for BigEndianXtea {
    fn new(key: &Key<Self>) -> Self {
        let mut converted = Zeroizing::new(<[u8; 16]>::from(*key));
        reverse_words(&mut converted[..]);
        Self(Xtea::new_from_slice(&converted[..]).expect("fixed-size XTEA key"))
    }
}

impl BlockSizeUser for BigEndianXtea {
    type BlockSize = U8;
}

impl ParBlocksSizeUser for BigEndianXtea {
    type ParBlocksSize = U1;
}

impl BlockCipherEncrypt for BigEndianXtea {
    fn encrypt_with_backend(&self, closure: impl BlockCipherEncClosure<BlockSize = U8>) {
        closure.call(self);
    }
}

impl BlockCipherEncBackend for BigEndianXtea {
    fn encrypt_block(&self, mut block: InOut<'_, '_, Block<Self>>) {
        let mut converted = block.clone_in();
        reverse_words(&mut converted);
        BlockCipherEncBackend::encrypt_block(&self.0, (&mut converted).into());
        reverse_words(&mut converted);
        *block.get_out() = converted;
    }
}

fn reverse_words(bytes: &mut [u8]) {
    let (words, remainder) = bytes.as_chunks_mut::<4>();
    debug_assert!(remainder.is_empty());
    for word in words {
        word.reverse();
    }
}
