//! Control's request to slow down (capability versions 137 and 147).
//!
//! Control answers a `/machine/` request with HTTP 429, or with 503 plus a `Retry-After` header,
//! when it wants the client to wait before trying again. Go turns that response into a
//! `rateLimitError` (`control/controlclient/direct.go`), and its retry loops wait the requested
//! delay, capped at `maxRetryWindow`, instead of their own backoff (`control/controlclient/auto.go`).

use core::time::Duration;

/// The longest control can make the client wait before it retries a request, however long its
/// `Retry-After` asks for. Go `maxRetryWindow` (`control/controlclient/auto.go`).
///
/// The cap applies where the client waits ([`RateLimitError::wait`]), not where the header is
/// parsed: a parsed delay of up to an hour is kept as it is, as in Go.
pub const MAX_RETRY_WINDOW: Duration = Duration::from_secs(5 * 60);

/// 控制端要求限流。正文只供显式读取，诊断仅记录重试延时。
#[derive(Clone, Eq, PartialEq, thiserror::Error)]
#[error("rate limited (retry after {retry_after:?})")]
pub struct RateLimitError {
    /// The response body, with surrounding whitespace trimmed.
    pub msg: String,
    /// The delay control asked for in `Retry-After`, or a random 5 to 10 s when the header was
    /// missing, unparseable, not positive, or longer than an hour.
    pub retry_after: Duration,
}

impl RateLimitError {
    /// A rate limit with the given delay and message.
    pub fn new(retry_after: Duration, msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            retry_after,
        }
    }

    /// How long to wait before the next attempt: [`retry_after`](Self::retry_after), capped at
    /// [`MAX_RETRY_WINDOW`]. Go `waitRetryAfter`.
    pub fn wait(&self) -> Duration {
        self.retry_after.min(MAX_RETRY_WINDOW)
    }
}

impl core::fmt::Debug for RateLimitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_keep_retry_after_but_not_the_response_body() {
        let error = RateLimitError::new(Duration::from_secs(5), "secret\nforged message");
        assert!(error.to_string().contains("5s"));
        assert!(!format!("{error} {error:?}").contains("secret"));
        assert_eq!(error.msg, "secret\nforged message");
    }
}
