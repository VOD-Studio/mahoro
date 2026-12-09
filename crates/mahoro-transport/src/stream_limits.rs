#[derive(Debug, Default)]
pub(crate) struct StreamLimits {
    pub(crate) max_connections: i64,
    pub(crate) min_streams: i64,
    pub(crate) max_streams: i64,
}

impl StreamLimits {
    pub(crate) fn reuse(&self, active: usize, connections: usize) -> bool {
        let active = active as i64;
        active == 0
            || if self.max_connections > 0 {
                active < self.min_streams || connections as i64 >= self.max_connections
            } else {
                active < self.max_streams
            }
    }
}
