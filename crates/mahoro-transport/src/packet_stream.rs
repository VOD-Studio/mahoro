use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::packetaddr;
use crate::socks5::{ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, SocksAddr};

pub(crate) enum PacketFrame<'a, Address = SocketAddr> {
    Datagram {
        source: Address,
        payload: &'a [u8],
        frame_len: usize,
    },
    Skip(usize),
    Discard(usize, io::Error),
}

/// Buffers partial packets across cancelled receive futures on a byte stream.
pub(crate) struct PacketReader<R> {
    stream: R,
    buffer: Vec<u8>,
}

impl<R: AsyncRead + Unpin> PacketReader<R> {
    pub(crate) fn new(stream: R) -> Self {
        Self {
            stream,
            buffer: Vec::with_capacity(4096),
        }
    }

    pub(crate) async fn receive<Address>(
        &mut self,
        output: &mut [u8],
        decode: impl for<'a> Fn(&'a [u8]) -> io::Result<Option<PacketFrame<'a, Address>>>,
    ) -> io::Result<(usize, Address)> {
        loop {
            match decode(&self.buffer)? {
                Some(PacketFrame::Datagram {
                    source,
                    payload,
                    frame_len,
                }) => {
                    let size = payload.len();
                    output
                        .get_mut(..size)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "packet read buffer too small",
                            )
                        })?
                        .copy_from_slice(payload);
                    self.buffer.drain(..frame_len);
                    return Ok((size, source));
                }
                Some(PacketFrame::Skip(frame_len)) => {
                    self.buffer.drain(..frame_len);
                    continue;
                }
                Some(PacketFrame::Discard(frame_len, error)) => {
                    self.buffer.drain(..frame_len);
                    return Err(error);
                }
                None => {}
            }
            if self.stream.read_buf(&mut self.buffer).await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "packet stream closed",
                ));
            }
        }
    }
}

/// Address encoding for datagrams with a two-byte payload length.
pub struct PacketMode {
    address: AddressMode,
    packetaddr: bool,
}

enum AddressMode {
    Fixed(SocksAddr),
    Socks5,
    Uot,
}

impl PacketMode {
    pub(crate) const UOT: Self = Self {
        address: AddressMode::Uot,
        packetaddr: false,
    };

    /// Frames each datagram with its length and uses the session's fixed destination.
    pub fn fixed(dst: SocksAddr) -> Self {
        let packetaddr = is_packetaddr(&dst);
        Self {
            address: AddressMode::Fixed(dst),
            packetaddr,
        }
    }

    pub(crate) fn socks5(dst: &SocksAddr) -> Self {
        Self {
            address: AddressMode::Socks5,
            packetaddr: is_packetaddr(dst),
        }
    }

    pub(crate) fn uot(dst: &SocksAddr) -> Self {
        Self {
            packetaddr: is_packetaddr(dst),
            ..Self::UOT
        }
    }

    /// V2Fly's empty reply destination can only be sent on a connected carrier.
    fn can_reply(&self) -> bool {
        !self.packetaddr || matches!(self.address, AddressMode::Fixed(_))
    }

    pub fn reader<IO: AsyncRead + Unpin>(&self, io: IO) -> UdpReader<'_, IO> {
        UdpReader {
            mode: self,
            reader: PacketReader::new(io),
        }
    }

    pub(crate) fn encode(&self, address: &SocksAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
        if self.packetaddr {
            if !self.can_reply() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "packetaddr has no outer reply address",
                ));
            }
            let target = address.to_socket_addr().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "packetaddr: fqdn unsupported")
            })?;
            return packetaddr::encode_frame(target, payload);
        }
        let length = u16::try_from(payload.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "length-prefixed UDP payload too large",
            )
        })?;
        let mut frame = Vec::with_capacity(payload.len() + 21);
        match &self.address {
            AddressMode::Fixed(_) => {}
            AddressMode::Socks5 => address.encode(&mut frame)?,
            AddressMode::Uot => {
                address.encode(&mut frame)?;
                frame[0] = match address {
                    SocksAddr::Ipv4(..) => 0,
                    SocksAddr::Ipv6(..) => 1,
                    SocksAddr::Domain(..) => 2,
                };
            }
        }
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(payload);
        Ok(frame)
    }

    pub async fn write(
        &self,
        io: &mut (impl AsyncWrite + Unpin),
        address: &SocksAddr,
        payload: &[u8],
    ) -> io::Result<()> {
        io.write_all(&self.encode(address, payload)?).await
    }

    fn decode_address(&self, data: &[u8]) -> io::Result<(SocksAddr, usize)> {
        match &self.address {
            AddressMode::Fixed(address) => Ok((address.clone(), 0)),
            AddressMode::Socks5 => SocksAddr::decode_slice(data),
            AddressMode::Uot => {
                let family = match data.first() {
                    Some(0) => ATYP_IPV4,
                    Some(1) => ATYP_IPV6,
                    Some(2) => ATYP_DOMAIN,
                    Some(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid UDP-over-TCP address",
                        ));
                    }
                    None => return Err(io::ErrorKind::UnexpectedEof.into()),
                };
                SocksAddr::decode_slice_with_family(data, family)
            }
        }
    }

    pub(crate) fn decode<'a>(
        &self,
        data: &'a [u8],
    ) -> io::Result<Option<PacketFrame<'a, SocksAddr>>> {
        let (target, address_len) = match self.decode_address(data) {
            Ok(address) => address,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        };
        let header_len = address_len + 2;
        let Some(length) = data.get(address_len..header_len) else {
            return Ok(None);
        };
        let frame_len = header_len + usize::from(u16::from_be_bytes([length[0], length[1]]));
        let Some(payload) = data.get(header_len..frame_len) else {
            return Ok(None);
        };
        let (target, payload) = if self.packetaddr {
            let (address, payload) = packetaddr::decode_packet(payload)?;
            (SocksAddr::from_socket_addr(address), payload)
        } else {
            (target, payload)
        };
        Ok(Some(PacketFrame::Datagram {
            source: target,
            payload,
            frame_len,
        }))
    }
}

fn is_packetaddr(address: &SocksAddr) -> bool {
    matches!(address, SocksAddr::Domain(host, _) if host == packetaddr::MAGIC_ADDRESS)
}

pub struct UdpReader<'a, IO> {
    mode: &'a PacketMode,
    reader: PacketReader<IO>,
}

impl<IO: AsyncRead + Unpin> UdpReader<'_, IO> {
    pub fn can_reply(&self) -> bool {
        self.mode.can_reply()
    }

    pub async fn read(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocksAddr)> {
        self.reader
            .receive(buffer, |data| self.mode.decode(data))
            .await
    }
}
