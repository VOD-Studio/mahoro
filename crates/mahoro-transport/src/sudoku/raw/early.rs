//! Sudoku KIP inside HTTPMask request and response payloads.

use std::io;

use super::super::session_keys::DirectionalKeys;
use super::{
    ALL_FEATURES, ClientHello, ClientStream, Config, ObfsStream, Options, PrefixedIo, RecordStream,
    Role, ServerStream, Table, invalid_data, kip,
};

#[derive(Clone)]
struct Codec {
    method: String,
    padding_min: i32,
    padding_max: i32,
    pure_downlink: bool,
}

impl Codec {
    fn new(options: &Options) -> Self {
        Self {
            method: options.method.clone(),
            padding_min: options.padding_min,
            padding_max: options.padding_max,
            pure_downlink: options.pure_downlink,
        }
    }

    fn wrap<IO>(
        &self,
        io: IO,
        table: &Table,
        keys: &DirectionalKeys,
        role: Role,
    ) -> io::Result<RecordStream<ObfsStream<IO>>> {
        let (obfs, send, receive) = match role {
            Role::Client => (
                ObfsStream::client(
                    io,
                    table.clone(),
                    self.padding_min,
                    self.padding_max,
                    self.pure_downlink,
                ),
                &keys.client_to_server,
                &keys.server_to_client,
            ),
            Role::Server => (
                ObfsStream::server(
                    io,
                    table.clone(),
                    self.padding_min,
                    self.padding_max,
                    self.pure_downlink,
                    false,
                ),
                &keys.server_to_client,
                &keys.client_to_server,
            ),
        };
        RecordStream::new(obfs, &self.method, send, receive)
    }
}

/// A prepared client hello and the private state needed to process its reply.
pub struct EarlyClient {
    request: Vec<u8>,
    exchange: kip::ClientExchange,
    codec: Codec,
    seed: String,
    table: Table,
    keys: Option<DirectionalKeys>,
}

impl EarlyClient {
    pub fn request_payload(&self) -> &[u8] {
        &self.request
    }

    pub fn ready(&self) -> bool {
        self.keys.is_some()
    }

    pub async fn handle_response(&mut self, payload: &[u8]) -> io::Result<()> {
        let initial = DirectionalKeys::initial(&self.seed);
        let mut records = self
            .codec
            .wrap(payload, &self.table, &initial, Role::Client)
            .map_err(|error| context("client early crypto setup failed", error))?;
        let message = kip::read_message(&mut records)
            .await
            .map_err(|error| context("read early server hello failed", error))?;
        let reply = kip::ServerHello::decode(expected_payload(&message, kip::SERVER_HELLO)?)
            .map_err(|error| context("decode early server hello failed", error))?;
        if reply.nonce != self.exchange.hello.nonce {
            return Err(invalid_data("early handshake nonce mismatch"));
        }
        self.keys = Some(self.exchange.finish(&self.seed, &reply)?);
        Ok(())
    }

    /// Starts the negotiated session with fresh record state on the HTTP tunnel.
    pub fn wrap<IO>(&self, io: IO) -> io::Result<ClientStream<IO>> {
        let keys = self
            .keys
            .as_ref()
            .ok_or_else(|| invalid_data("early handshake not completed"))?;
        self.codec
            .wrap(io, &self.table, keys, Role::Client)
            .map_err(|error| context("setup client session crypto failed", error))
    }
}

/// An accepted client hello, its response and the negotiated tunnel state.
pub struct EarlyServer {
    response: Vec<u8>,
    user_hash: [u8; 8],
    codec: Codec,
    table: Table,
    keys: DirectionalKeys,
}

impl EarlyServer {
    pub fn response_payload(&self) -> &[u8] {
        &self.response
    }

    pub fn user_hash(&self) -> [u8; 8] {
        self.user_hash
    }

    pub fn wrap<IO>(&self, io: IO) -> io::Result<ServerStream<IO>> {
        self.codec
            .wrap(
                PrefixedIo::new(io, Vec::new()),
                &self.table,
                &self.keys,
                Role::Server,
            )
            .map_err(|error| context("setup server session crypto failed", error))
    }
}

impl Config {
    /// Canonical key seed, also used to authenticate the HTTPMask carrier.
    pub fn seed(&self) -> &str {
        &self.seed
    }

    pub async fn prepare_early_client(&self) -> io::Result<EarlyClient> {
        let (table, hint) = self.client_table()?;
        self.prepare_early_client_for_table(table, hint).await
    }

    async fn prepare_early_client_for_table(
        &self,
        table: Table,
        hint: Option<u32>,
    ) -> io::Result<EarlyClient> {
        let exchange =
            kip::ClientExchange::new(kip::user_hash(&self.options.key), ALL_FEATURES, hint)?;
        let codec = Codec::new(&self.options);
        let initial = DirectionalKeys::initial(&self.seed);
        let mut records = codec
            .wrap(Vec::new(), &table, &initial, Role::Client)
            .map_err(|error| context("client early crypto setup failed", error))?;
        kip::write_message(&mut records, kip::CLIENT_HELLO, &exchange.hello.encode())
            .await
            .map_err(|error| context("write early client hello failed", error))?;
        let request = records.into_inner().into_inner();
        Ok(EarlyClient {
            request,
            exchange,
            codec,
            seed: self.seed.clone(),
            table,
            keys: None,
        })
    }

    pub async fn prepare_early_server(&self, payload: &[u8]) -> io::Result<EarlyServer> {
        if payload.is_empty() {
            return Err(invalid_data("empty early payload"));
        }
        let codec = Codec::new(&self.options);
        let initial = DirectionalKeys::initial(&self.seed);
        let mut first_error = None;
        for table in &self.tables {
            match self.early_answer(payload, table, &codec, &initial).await {
                Ok(answer) => return Ok(answer),
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        Err(first_error.unwrap_or_else(|| invalid_data("no tables configured")))
    }

    async fn early_answer(
        &self,
        payload: &[u8],
        table: &Table,
        codec: &Codec,
        initial: &DirectionalKeys,
    ) -> io::Result<EarlyServer> {
        let mut request = codec.wrap(payload, table, initial, Role::Server)?;
        let message = kip::read_message(&mut request).await?;
        let client = ClientHello::decode(expected_payload(&message, kip::CLIENT_HELLO)?)?;
        kip::validate_client_hello(&client).map_err(|error| {
            if error.to_string() == "replay" {
                invalid_data("replay detected")
            } else {
                error
            }
        })?;
        let resolved = self
            .resolve_table(table, &client)
            .map_err(|error| context("resolve table hint failed", error))?;
        let (reply, keys) = kip::server_reply(&self.seed, &client)?;
        let mut records = codec
            .wrap(Vec::new(), resolved, initial, Role::Server)
            .map_err(|error| context("server early crypto setup failed", error))?;
        kip::write_message(&mut records, kip::SERVER_HELLO, &reply.encode())
            .await
            .map_err(|error| context("write early server hello failed", error))?;
        Ok(EarlyServer {
            response: records.into_inner().into_inner(),
            user_hash: client.user_hash,
            codec: codec.clone(),
            table: resolved.clone(),
            keys,
        })
    }
}

fn expected_payload(message: &kip::Message, kind: u8) -> io::Result<&[u8]> {
    if message.kind != kind {
        return Err(invalid_data(format!(
            "unexpected early handshake message: {}",
            message.kind
        )));
    }
    Ok(&message.payload)
}

fn context(message: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{message}: {error}"))
}

#[cfg(test)]
mod tests;
