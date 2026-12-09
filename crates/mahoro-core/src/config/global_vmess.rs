//! Top-level VMess listener URL and controller representation.

use mahoro_transport::vless::map_uuid_bytes;

use super::NamedVmessUser;
use super::global_listener::{ListenerUrl, go_json_string, go_utf8};

// GET /configs returns the Go VmessServer JSON as a string, including zero-valued options.
const DEFAULT_OPTIONS: &str = concat!(
    r#","WsPath":"","GrpcServiceName":"","Certificate":"","PrivateKey":"","ClientAuthType":"","ClientAuthCert":"","EchKey":"""#,
    r#","shadow-tls":{"Enable":false,"Version":0,"Password":"","Users":null,"Handshake":{"Dest":"","Proxy":""},"HandshakeForServerName":null,"StrictMode":false,"WildcardSNI":""}"#,
    r#","res-tls":{"Enable":false,"Dest":"","Password":"","RestlsScript":"","MinRecordLen":0,"RateLimit":0,"Proxy":""}"#,
    r#","jls-config":{"Enable":false,"Users":null,"SNI":"","Dest":"","ALPN":null,"Proxy":"","RateLimit":0}"#,
    r#","reality-config":{"Dest":"","PrivateKey":"","ShortID":null,"ServerNames":null,"MaxTimeDifference":0,"Proxy":"","LimitFallbackUpload":{"AfterBytes":0,"BytesPerSec":0,"BurstBytesPerSec":0},"LimitFallbackDownload":{"AfterBytes":0,"BytesPerSec":0,"BurstBytesPerSec":0}}"#,
    r#","tlsmirror-config":{"defer-instance-derived-write-time":{},"transport-layer-padding":{}},"mekya-config":{"kcp":{}},"mkcp-config":{},"mux-option":{"brutal":{"enabled":false}}"#,
);

#[derive(Clone, PartialEq, Eq)]
pub struct GlobalVmessConfig {
    pub listen: String,
    username: Vec<u8>,
    credential: Vec<u8>,
}

impl GlobalVmessConfig {
    pub fn parse(value: &str) -> Option<Self> {
        if value.is_empty() {
            return None;
        }
        let ListenerUrl {
            listen,
            username,
            password,
        } = ListenerUrl::parse(value)?;
        Some(Self {
            listen,
            username,
            credential: password,
        })
    }

    #[must_use]
    pub fn user(&self) -> NamedVmessUser {
        NamedVmessUser {
            uuid: *map_uuid_bytes(&self.credential).as_bytes(),
            username: go_utf8(&self.username),
            alter_id: 1,
        }
    }

    #[must_use]
    pub fn controller_config(&self) -> String {
        format!(
            r#"{{"Enable":true,"Listen":{},"Users":[{{"Username":{},"UUID":{},"AlterID":1}}]{DEFAULT_OPTIONS}}}"#,
            go_json_string(&self.listen),
            go_json_string(&go_utf8(&self.username)),
            go_json_string(&go_utf8(&self.credential)),
        )
    }
}
