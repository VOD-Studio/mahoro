//! Calculate latency to collections of derp servers.

use core::{fmt::Debug, net::SocketAddr, time::Duration};

use ts_control::DerpMap;
use ts_derp::RegionId;
use ts_http_util::NetUnderlay;

/// Configuration for probing derp map latency.
#[derive(Debug, Copy, Clone)]
pub struct Config {
    /// The number of region probes that must succeed for the probe to end.
    ///
    /// After `complete_threshold` and `min_timeout` are met (or all region probes
    /// complete), the derp map measurement ends.
    pub complete_threshold: usize,

    /// The shortest duration for a derp map probe.
    ///
    /// After `complete_threshold` and `min_timeout` are met (or all region probes
    /// complete), the derp map measurement ends.
    pub min_timeout: Duration,

    /// Config for HTTP probes.
    pub https: crate::https::Config,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            complete_threshold: 3,
            min_timeout: Duration::from_millis(250),

            https: Default::default(),
        }
    }
}

/// Result of measuring latency for a particular derp region.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RegionResult {
    // NOTE(npry): field order is load-bearing wrt. *Ord derives. `latency` must come first to
    // ensure results are primarily sorted by latency.
    /// The measured latency.
    pub latency: Duration,
    /// The id of the region.
    pub id: RegionId,
    /// The latency map key (in the format to be submitted to control).
    pub latency_map_key: String,
    /// The remote peer we successfully ran the measurement against.
    pub connected_remote: SocketAddr,
}

/// The key for a region's IPv4 latency in the latency map, submitted to control.
pub fn latency_map_key(id: RegionId) -> String {
    format!("{id}-v4")
}

/// Measure all regions in the supplied [`DerpMap`] and return a binary heap sorted by
/// mean per-region sample time.
#[tracing::instrument(skip_all)]
pub async fn measure_derp_map(
    map: DerpMap,
    config: &Config,
    underlay: &NetUnderlay,
) -> Vec<RegionResult> {
    let mut joinset = tokio::task::JoinSet::new();
    let mut out = Vec::with_capacity(map.len());

    for (id, region) in map {
        if region.info.no_measure_no_home {
            tracing::trace!(region_id = %id, "skip! region is no_measure_no_home");
            continue;
        }

        let config = config.https;
        let underlay = underlay.clone();
        joinset.spawn(async move {
            let (latency, _, connected_remote) =
                crate::measure_https_latency(&region.servers, config, &underlay).await?;
            Some(RegionResult {
                latency,
                id,
                latency_map_key: latency_map_key(id),
                connected_remote,
            })
        });
    }

    // 区域数少于阈值时不能反复轮询已完成的最短计时器，也不能等阻塞的代理无限期返回。
    let mut minimum = core::pin::pin!(tokio::time::sleep(config.min_timeout));
    let mut deadline = core::pin::pin!(tokio::time::sleep(Duration::from_secs(5)));
    while out.len() < config.complete_threshold || !minimum.is_elapsed() {
        tokio::select! {
            ret = joinset.join_next() => match ret {
                Some(Ok(Some(result))) => out.push(result),
                Some(Ok(None)) => {}
                Some(Err(e)) => tracing::error!(error = %e, "failed to join"),
                None => break,
            },
            _ = &mut minimum, if !minimum.is_elapsed() => {},
            _ = &mut deadline => break,
        }
    }

    while let Some(result) = joinset.try_join_next() {
        if let Ok(Some(result)) = result {
            out.push(result);
        }
    }

    out.sort();

    out
}

#[cfg(test)]
mod test {
    use super::*;

    #[tracing_test::traced_test]
    #[tokio::test]
    async fn map() {
        if !ts_test_util::run_net_tests() {
            return;
        }

        let map = load_derp_map().await;
        let result = measure_derp_map(map, &Default::default(), &Default::default()).await;

        tracing::info!("measured latencies:\n{result:#?}");
    }

    async fn load_derp_map() -> DerpMap {
        const DERP_MAP_URL: &str = "https://login.tailscale.com/derpmap/default";

        let result = reqwest::get(DERP_MAP_URL).await.unwrap();
        let body = result.bytes().await.unwrap();

        let map = serde_json::from_slice::<ts_control_serde::DerpMap>(&body).unwrap();

        ts_control::convert_derp_map(&map).collect()
    }
}
