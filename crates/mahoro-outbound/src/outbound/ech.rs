use std::borrow::Cow;
use std::io;

use base64::{Engine, engine::general_purpose::STANDARD};
use mahoro_common::structure::{DynValue, StructureDecoder};
use mahoro_tls::client::{EchSource, TlsClientOptions};

use crate::adapter::DialContext;

pub(super) fn parse(value: Option<&DynValue>) -> Result<Option<EchSource>, String> {
    let fields = match value {
        None | Some(DynValue::Null) => return Ok(None),
        Some(DynValue::Map(fields)) => fields,
        Some(_) => return Err("ech-opts must be a mapping".to_owned()),
    };
    let decoder = StructureDecoder::new_weak(fields);
    let enabled = decoder
        .get_bool_opt("enable")
        .map_err(|error| error.to_string())?
        .unwrap_or_default();
    let config = decoder
        .get_string_opt("config")
        .map_err(|error| error.to_string())?;
    let query = decoder
        .get_string_opt("query-server-name")
        .map_err(|error| error.to_string())?;
    if !enabled {
        return Ok(None);
    }
    let source = if let Some(config) = config.filter(|config| !config.is_empty()) {
        let bytes = STANDARD
            .decode(config.replace(['\r', '\n'], ""))
            .map_err(|error| format!("base64 decode ech config string failed: {error}"))?;
        EchSource::Config(bytes)
    } else {
        EchSource::Dns(query.filter(|name| !name.is_empty()))
    };
    Ok(Some(source))
}

pub(super) async fn resolve<'a>(
    options: &'a TlsClientOptions,
    server: &str,
    ctx: &DialContext,
) -> io::Result<Cow<'a, TlsClientOptions>> {
    let Some(EchSource::Dns(override_name)) = &options.ech else {
        return Ok(Cow::Borrowed(options));
    };
    let name = override_name
        .as_deref()
        .or(options.server_name.as_deref())
        .filter(|name| !name.is_empty())
        .unwrap_or(server);
    let configuration = ctx
        .resolver
        .proxy_server()
        .resolve_ech(name)
        .await
        .map_err(|error| io::Error::other(format!("resolve ECH config error: {error}")))?;
    let mut options = options.clone();
    options.ech = Some(EchSource::Config(configuration));
    Ok(Cow::Owned(options))
}
