use std::borrow::Cow;
use std::io;
use std::path::Path;

use indexmap::IndexMap;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::ws::WsOptions;
use mahoro_transport::{smux, v2ray_mux::V2rayMux};

use super::{ClientKeyFiles, StreamNetwork};
use crate::adapter::BoxedStream;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WebSocketPluginKind {
    V2ray,
    Gost,
}

impl WebSocketPluginKind {
    fn name(self) -> &'static str {
        match self {
            Self::V2ray => "v2ray-plugin",
            Self::Gost => "gost-plugin",
        }
    }
}

#[derive(Debug)]
pub(super) struct WebSocketPlugin {
    kind: WebSocketPluginKind,
    pub(super) network: StreamNetwork,
    tls: Option<TlsClientOptions>,
    client_key_files: Option<ClientKeyFiles>,
    pub(super) mux: bool,
}

impl WebSocketPlugin {
    pub(super) fn parse(
        kind: WebSocketPluginKind,
        options: Option<&DynValue>,
        server: &str,
        port: u16,
        home: &Path,
    ) -> Result<Self, String> {
        let plugin = kind.name();
        let empty = IndexMap::new();
        let options = match options {
            None | Some(DynValue::Null) => &empty,
            Some(DynValue::Map(fields)) => fields,
            Some(_) => return Err(format!("{plugin} options must be a mapping")),
        };
        let decoder = StructureDecoder::new_weak(options);
        let text = |key| {
            decoder
                .get_string_opt(key)
                .map_err(|error| error.to_string())
        };
        let flag = |key, default| {
            decoder
                .get_bool_opt(key)
                .map(|value| value.unwrap_or(default))
                .map_err(|error| error.to_string())
        };
        let mode = text("mode")?.unwrap_or_default();
        if mode != "websocket" {
            let address = if server.contains(':') {
                format!("[{server}]:{port}")
            } else {
                format!("{server}:{port}")
            };
            return Err(format!("ss {address} obfs mode error: {mode}"));
        }
        let mut ws = WsOptions {
            host: text("host")?.unwrap_or_else(|| "bing.com".to_owned()),
            path: text("path")?.unwrap_or_default(),
            httpupgrade_fast_open: kind == WebSocketPluginKind::V2ray
                && flag("v2ray-http-upgrade-fast-open", false)?,
            ..WsOptions::default()
        };
        let mut custom_user_agent = false;
        match options.get("headers") {
            None | Some(DynValue::Null) => {}
            Some(DynValue::Map(headers)) => {
                let decoder = StructureDecoder::new_weak(headers);
                for key in headers.keys() {
                    let value = decoder.get_string(key).map_err(|error| error.to_string())?;
                    if key.eq_ignore_ascii_case("host") {
                        if !value.is_empty() {
                            ws.host = value;
                        }
                    } else {
                        if key.eq_ignore_ascii_case("user-agent") {
                            custom_user_agent = true;
                            if value.is_empty() {
                                continue;
                            }
                        }
                        ws.headers
                            .push((key.clone(), value.replace(['\r', '\n'], " ")));
                    }
                }
            }
            Some(_) => return Err(format!("{plugin} headers must be a mapping")),
        }
        if !custom_user_agent {
            ws.headers
                .push(("User-Agent".to_owned(), "Go-http-client/1.1".to_owned()));
        }
        ws.apply_early_data_query();

        let mut client_key_files = None;
        let tls = if flag("tls", false)? {
            let ech = super::ech::parse(options.get("ech-opts"))?;
            let mut tls = TlsClientOptions::default();
            client_key_files = ClientKeyFiles::configure(
                &mut tls,
                home,
                text("certificate")?,
                text("private-key")?,
                plugin,
            )?;
            Some(TlsClientOptions {
                server_name: Some(ws.host.clone()),
                certificate_name: text("name-cert-verify")?.filter(|value| !value.is_empty()),
                alpn: vec!["http/1.1".to_owned()],
                skip_cert_verify: flag("skip-cert-verify", false)?,
                fingerprint: text("fingerprint")?,
                ech,
                ..tls
            })
        } else {
            None
        };
        if ws.host.is_empty() {
            // The plugin leaves the URL port empty, so Go's URL authority is a colon.
            ws.host.push(':');
        }
        let network = if kind == WebSocketPluginKind::V2ray && flag("v2ray-http-upgrade", false)? {
            StreamNetwork::HttpUpgrade(ws)
        } else {
            StreamNetwork::Ws(ws)
        };
        Ok(Self {
            kind,
            network,
            tls,
            client_key_files,
            mux: flag("mux", true)?,
        })
    }

    pub(super) async fn tls_for_connection(&self) -> io::Result<Option<Cow<'_, TlsClientOptions>>> {
        let Some(tls) = &self.tls else {
            return Ok(None);
        };
        ClientKeyFiles::tls_options(tls, self.client_key_files.as_ref())
            .await
            .map(Some)
    }

    pub(super) async fn wrap_mux(&self, stream: BoxedStream) -> io::Result<BoxedStream> {
        match self.kind {
            WebSocketPluginKind::V2ray => Ok(Box::new(V2rayMux::new(stream))),
            WebSocketPluginKind::Gost => Ok(Box::new(smux::open_single(stream).await?)),
        }
    }
}
