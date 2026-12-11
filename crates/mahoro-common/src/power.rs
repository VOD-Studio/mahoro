//! System power notifications.

use std::fmt;
use std::io;

use tokio::sync::mpsc::UnboundedReceiver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerEvent {
    Suspend,
    Resume,
    ResumeAutomatic,
}

impl fmt::Display for PowerEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Suspend => "SUSPEND",
            Self::Resume => "RESUME",
            Self::ResumeAutomatic => "RESUMEAUTOMATIC",
        })
    }
}

/// Receives power events until dropped, which releases the native registration.
pub struct PowerEvents {
    receiver: UnboundedReceiver<PowerEvent>,
    #[cfg(windows)]
    _registration: windows::Registration,
}

impl PowerEvents {
    pub async fn recv(&mut self) -> Option<PowerEvent> {
        self.receiver.recv().await
    }
}

/// Subscribes to suspend and resume notifications on Windows.
#[cfg(windows)]
pub fn subscribe() -> io::Result<PowerEvents> {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let registration = windows::Registration::new(sender)?;
    Ok(PowerEvents {
        receiver,
        _registration: registration,
    })
}

#[cfg(not(windows))]
pub fn subscribe() -> io::Result<PowerEvents> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "not support on this platform",
    ))
}

#[cfg(windows)]
#[path = "power_windows.rs"]
mod windows;

#[cfg(all(test, not(windows)))]
mod tests {
    #[test]
    fn reports_power_events_as_unsupported() {
        let error = super::subscribe().err().unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        assert_eq!(error.to_string(), "not support on this platform");
    }
}
