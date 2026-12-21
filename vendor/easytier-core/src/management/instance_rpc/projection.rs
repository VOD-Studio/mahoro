use crate::instance::{CoreInstance, CoreInstanceHost};

#[cfg(not(feature = "management"))]
pub(super) fn format_last_update(
    last_update: &easytier_proto::common::RuntimeTimestamp,
) -> anyhow::Result<String> {
    let last_update = last_update.normalized();
    time::UtcDateTime::from_unix_timestamp(last_update.seconds)
        .map_err(|_| anyhow::anyhow!("invalid protobuf timestamp"))?;
    // Prost prints RFC 3339 with the protobuf 0/3/6/9 fractional digits.
    Ok(format!("\"{last_update}\""))
}

#[cfg(feature = "management")]
pub(super) fn format_last_update(
    last_update: &easytier_proto::common::RuntimeTimestamp,
) -> anyhow::Result<String> {
    serde_json::to_string(last_update).map_err(anyhow::Error::from)
}

#[cfg(not(feature = "management"))]
pub(super) fn node_config<H>(_instance: &CoreInstance<H>) -> anyhow::Result<String>
where
    H: CoreInstanceHost,
{
    Ok(String::new())
}

#[cfg(feature = "management")]
pub(super) fn node_config<H>(instance: &CoreInstance<H>) -> anyhow::Result<String>
where
    H: CoreInstanceHost,
{
    use crate::config::toml::ConfigLoader as _;

    instance
        .toml_config()
        .ok_or_else(|| anyhow::anyhow!("shared TOML configuration is not available"))
        .map(|config| config.dump())
}
