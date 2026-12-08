use std::borrow::Cow;
use std::io;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use mahoro_common::safe_path::SafePath;
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::client::TlsClientOptions;
use mahoro_transport::ws::WsOptions;

use super::StreamNetwork;

#[derive(Debug)]
pub(super) struct V2rayPlugin {
    pub(super) network: StreamNetwork,
    tls: Option<TlsClientOptions>,
    client_key_files: Option<ClientKeyFiles>,
    pub(super) mux: bool,
    pub(super) ech_enabled: bool,
}

#[derive(Clone, Debug)]
struct ClientKeyFiles {
    home: PathBuf,
    certificate: PathBuf,
    private_key: PathBuf,
}

impl ClientKeyFiles {
    fn read(self) -> io::Result<(String, String)> {
        let resolve = |path: &Path| {
            SafePath::new(&self.home, path)
                .and_then(|file| file.checked_path())
                .map_err(io::Error::other)
        };
        let certificate = resolve(&self.certificate)?;
        let key = resolve(&self.private_key)?;
        let pem = |path: &Path| {
            std::fs::read_to_string(path).map_err(|error| {
                io::Error::new(error.kind(), format!("read {}: {error}", path.display()))
            })
        };
        Ok((pem(&certificate)?, pem(&key)?))
    }
}

impl V2rayPlugin {
    pub(super) fn parse(
        options: Option<&DynValue>,
        server: &str,
        port: u16,
        home: &Path,
    ) -> Result<Self, String> {
        let empty = IndexMap::new();
        let options = match options {
            None | Some(DynValue::Null) => &empty,
            Some(DynValue::Map(fields)) => fields,
            Some(_) => return Err("v2ray-plugin options must be a mapping".to_owned()),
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
            httpupgrade_fast_open: flag("v2ray-http-upgrade-fast-open", false)?,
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
            Some(_) => return Err("v2ray-plugin headers must be a mapping".to_owned()),
        }
        if !custom_user_agent {
            ws.headers
                .push(("User-Agent".to_owned(), "Go-http-client/1.1".to_owned()));
        }
        ws.apply_early_data_query();

        let mut ech_enabled = false;
        let mut client_key_files = None;
        let tls = if flag("tls", false)? {
            match options.get("ech-opts") {
                None | Some(DynValue::Null) => {}
                Some(DynValue::Map(ech)) => {
                    ech_enabled = StructureDecoder::new_weak(ech)
                        .get_bool_opt("enable")
                        .map_err(|error| error.to_string())?
                        .unwrap_or_default();
                }
                Some(_) => return Err("v2ray-plugin ech-opts must be a mapping".to_owned()),
            }
            let certificate = text("certificate")?.filter(|value| !value.is_empty());
            let private_key = text("private-key")?.filter(|value| !value.is_empty());
            let (client_cert_pem, client_key_pem) = match (certificate, private_key) {
                (Some(certificate), Some(private_key)) => {
                    if certificate.contains("-----BEGIN ") || private_key.contains("-----BEGIN ") {
                        (Some(certificate), Some(private_key))
                    } else {
                        client_key_files = Some(ClientKeyFiles {
                            home: home.to_owned(),
                            certificate: PathBuf::from(certificate),
                            private_key: PathBuf::from(private_key),
                        });
                        (None, None)
                    }
                }
                (None, None) => (None, None),
                _ => {
                    return Err(
                        "v2ray-plugin certificate and private-key must both be set".to_owned()
                    );
                }
            };
            Some(TlsClientOptions {
                server_name: Some(ws.host.clone()),
                certificate_name: text("name-cert-verify")?.filter(|value| !value.is_empty()),
                alpn: vec!["http/1.1".to_owned()],
                skip_cert_verify: flag("skip-cert-verify", false)?,
                fingerprint: text("fingerprint")?,
                client_cert_pem,
                client_key_pem,
                ..TlsClientOptions::default()
            })
        } else {
            None
        };
        if ws.host.is_empty() {
            // The plugin leaves the URL port empty, so Go's URL authority is a colon.
            ws.host.push(':');
        }
        let network = if flag("v2ray-http-upgrade", false)? {
            StreamNetwork::HttpUpgrade(ws)
        } else {
            StreamNetwork::Ws(ws)
        };
        Ok(Self {
            network,
            tls,
            client_key_files,
            mux: flag("mux", true)?,
            ech_enabled,
        })
    }

    pub(super) async fn tls_for_connection(&self) -> io::Result<Option<Cow<'_, TlsClientOptions>>> {
        let Some(tls) = &self.tls else {
            return Ok(None);
        };
        let Some(files) = self.client_key_files.clone() else {
            return Ok(Some(Cow::Borrowed(tls)));
        };
        let (certificate, key) = tokio::task::spawn_blocking(move || files.read())
            .await
            .map_err(io::Error::other)??;
        let mut tls = tls.clone();
        tls.client_cert_pem = Some(certificate);
        tls.client_key_pem = Some(key);
        Ok(Some(Cow::Owned(tls)))
    }
}
