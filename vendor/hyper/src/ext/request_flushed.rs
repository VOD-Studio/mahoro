use std::fmt;
use std::sync::Arc;

/// Registers a callback for when an HTTP/1 client's complete request has
/// reached the underlying transport and flushing has succeeded.
///
/// The callback should perform only a short notification. A request aborted
/// before its final write is flushed does not trigger it.
pub fn on_request_flushed<B, F>(request: &mut http::Request<B>, callback: F)
where
    F: Fn() + Send + Sync + 'static,
{
    request
        .extensions_mut()
        .insert(OnRequestFlushed(Arc::new(callback)));
}

#[derive(Clone)]
pub(crate) struct OnRequestFlushed(Arc<dyn Fn() + Send + Sync>);

impl OnRequestFlushed {
    pub(crate) fn notify(self) {
        (self.0)();
    }
}

impl fmt::Debug for OnRequestFlushed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnRequestFlushed").finish_non_exhaustive()
    }
}
