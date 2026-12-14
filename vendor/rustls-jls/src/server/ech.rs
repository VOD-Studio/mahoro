//! Server-side RFC 9849 ClientHello reconstruction. The key resolver owns the
//! configured key bundle, while a retry always uses the same HPKE context.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::Debug;

use crate::crypto::hpke::{EncapsulatedSecret, HpkeOpener};
use crate::enums::{ContentType, HandshakeType};
use crate::error::InvalidMessage;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    EncryptedClientHello, HandshakeMessagePayload, HandshakePayload, HpkeSymmetricCipherSuite,
};
use crate::msgs::message::{Message, MessagePayload};

/// Decrypt an initial ECH offer with the currently configured keys. Return
/// `None` when no key opens the offer, including GREASE.
pub trait ResolvesServerEch: Debug + Send + Sync {
    /// Authenticate the ciphertext against the exact wire encoding of ClientHelloOuterAAD.
    fn open(
        &self,
        suite: HpkeSymmetricCipherSuite,
        enc: &EncapsulatedSecret,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Option<OpenedClientHello>;
}

/// An authenticated EncodedClientHelloInner and the opener for a possible retry.
pub struct OpenedClientHello {
    /// Decrypted bytes, including padding.
    pub encoded: Vec<u8>,
    /// Recipient context after the first successful HPKE open.
    pub opener: Box<dyn HpkeOpener>,
}

#[derive(Debug)]
pub(super) struct Accepted {
    id: u8,
    suite: HpkeSymmetricCipherSuite,
    opener: Box<dyn HpkeOpener>,
    pub(super) random: [u8; 32],
}

const INVALID: InvalidMessage = InvalidMessage::MissingData("ECH ClientHelloInner");

pub(super) fn open(
    keys: &dyn ResolvesServerEch,
    message: &Message<'_>,
    retry: bool,
    accepted: &mut Option<Accepted>,
) -> Result<Option<Message<'static>>, InvalidMessage> {
    let MessagePayload::Handshake {
        parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(hello)),
        encoded,
    } = &message.payload
    else {
        return Ok(None);
    };
    let Some(EncryptedClientHello::Outer(offer)) = &hello.encrypted_client_hello else {
        return if accepted.is_some() {
            Err(INVALID)
        } else {
            Ok(None)
        };
    };
    if retry && accepted.is_none() {
        return Ok(None);
    }

    let wire = encoded.bytes().get(4..).ok_or(INVALID)?;
    let outer = Hello::parse(wire)?;
    let aad = outer.aad(wire, &offer.payload.0)?;
    let OpenedClientHello { encoded, opener } = match accepted.take() {
        Some(mut first) => {
            if !offer.enc.0.is_empty()
                || first.id != offer.config_id
                || first.suite != offer.cipher_suite
            {
                return Err(INVALID);
            }
            let encoded = first
                .opener
                .open(&aad, &offer.payload.0)
                .map_err(|_| INVALID)?;
            if encoded.get(2..34) != Some(&first.random[..]) {
                return Err(INVALID);
            }
            OpenedClientHello {
                encoded,
                opener: first.opener,
            }
        }
        None => {
            let enc = EncapsulatedSecret(offer.enc.0.clone());
            let Some(opened) = keys.open(offer.cipher_suite, &enc, &aad, &offer.payload.0) else {
                return Ok(None);
            };
            opened
        }
    };

    let inner = Hello::parse(&encoded)?.reconstruct(&outer)?;
    let payload = MessagePayload::new(ContentType::Handshake, message.version, &inner)?;
    let MessagePayload::Handshake {
        parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(hello)),
        ..
    } = &payload
    else {
        return Err(INVALID);
    };
    if !matches!(
        hello.encrypted_client_hello,
        Some(EncryptedClientHello::Inner)
    ) || !hello
        .supported_versions
        .as_ref()
        .is_some_and(|v| v.tls13 && !v.tls12)
    {
        return Err(INVALID);
    }
    *accepted = Some(Accepted {
        id: offer.config_id,
        suite: offer.cipher_suite,
        opener,
        random: hello.random.0,
    });
    Ok(Some(Message {
        version: message.version,
        payload: payload.into_owned(),
    }))
}

// Preserve unrecognized extensions, ordering, and session IDs in the transcript.
// Re-encoding a parsed rustls ClientHello would change its wire representation.
struct Hello<'a> {
    prefix: &'a [u8],
    session: &'a [u8],
    suites_and_compression: &'a [u8],
    extensions: &'a [u8],
}

fn vector8<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], InvalidMessage> {
    let len = u8::read(r)?;
    r.take(usize::from(len)).ok_or(INVALID)
}

fn vector16<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], InvalidMessage> {
    let len = u16::read(r)?;
    r.take(usize::from(len)).ok_or(INVALID)
}

impl<'a> Hello<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, InvalidMessage> {
        let mut r = Reader::init(bytes);
        let prefix = r.take(34).ok_or(INVALID)?;
        let session = vector8(&mut r)?;
        let start = r.used();
        vector16(&mut r)?;
        vector8(&mut r)?;
        let suites_and_compression = &bytes[start..r.used()];
        let extensions = vector16(&mut r)?;
        if r.rest().iter().any(|b| *b != 0) {
            return Err(INVALID);
        }
        Ok(Self {
            prefix,
            session,
            suites_and_compression,
            extensions,
        })
    }

    fn aad(&self, wire: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, InvalidMessage> {
        let mut exts = Reader::init(self.extensions);
        while exts.any_left() {
            let kind = ExtensionType::read(&mut exts)?;
            let data = vector16(&mut exts)?;
            if kind == ExtensionType::EncryptedClientHello {
                if !data.ends_with(ciphertext) {
                    return Err(INVALID);
                }
                let end = wire.len() - exts.left();
                let mut aad = wire.to_vec();
                aad[end - ciphertext.len()..end].fill(0);
                return Ok(aad);
            }
        }
        Err(INVALID)
    }

    fn reconstruct(&self, outer: &Hello<'_>) -> Result<Vec<u8>, InvalidMessage> {
        if !self.session.is_empty() {
            return Err(INVALID);
        }
        let mut out = alloc::vec![u8::from(HandshakeType::ClientHello), 0, 0, 0];
        out.extend_from_slice(self.prefix);
        out.push(outer.session.len() as u8);
        out.extend_from_slice(outer.session);
        out.extend_from_slice(self.suites_and_compression);
        let length = out.len();
        out.extend_from_slice(&[0, 0]);
        let mut r = Reader::init(self.extensions);
        let mut compressed = false;
        while r.any_left() {
            let start = r.used();
            let kind = ExtensionType::read(&mut r)?;
            let data = vector16(&mut r)?;
            if kind != ExtensionType::EncryptedClientHelloOuterExtensions {
                out.extend_from_slice(&self.extensions[start..r.used()]);
                continue;
            }
            if compressed {
                return Err(INVALID);
            }
            compressed = true;
            let mut list = Reader::init(data);
            let mut types = Reader::init(vector8(&mut list)?);
            if list.any_left() || !types.any_left() {
                return Err(INVALID);
            }
            // RFC 9849 Appendix A. A single forward scan enforces the order
            // and bounds all copied bytes by the length of the outer block.
            let mut source = Reader::init(outer.extensions);
            while types.any_left() {
                let wanted = ExtensionType::read(&mut types)?;
                if matches!(
                    wanted,
                    ExtensionType::EncryptedClientHello
                        | ExtensionType::EncryptedClientHelloOuterExtensions
                ) {
                    return Err(INVALID);
                }
                loop {
                    let begin = source.used();
                    let candidate = ExtensionType::read(&mut source)?;
                    vector16(&mut source)?;
                    if candidate == wanted {
                        out.extend_from_slice(&outer.extensions[begin..source.used()]);
                        break;
                    }
                }
            }
        }
        check_versions(&out[length + 2..])?;
        let ext_len = u16::try_from(out.len() - length - 2).map_err(|_| INVALID)?;
        out[length..length + 2].copy_from_slice(&ext_len.to_be_bytes());
        let body_len = (out.len() - 4) as u32;
        out[1..4].copy_from_slice(&body_len.to_be_bytes()[1..]);
        Ok(out)
    }
}

// The generic ClientHello codec only retains versions understood by rustls.
// Pinned Go also rejects old versions it cannot negotiate in an inner hello.
fn check_versions(extensions: &[u8]) -> Result<(), InvalidMessage> {
    let mut extensions = Reader::init(extensions);
    while extensions.any_left() {
        let kind = ExtensionType::read(&mut extensions)?;
        let data = vector16(&mut extensions)?;
        if kind == ExtensionType::SupportedVersions {
            let mut list = Reader::init(data);
            let mut versions = Reader::init(vector8(&mut list)?);
            list.expect_empty("supported versions")?;
            while versions.any_left() {
                let v = u16::read(&mut versions)?;
                if v < 0x0304 {
                    return Err(INVALID);
                }
            }
        }
    }
    Ok(())
}
