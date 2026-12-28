use std::io;

use futures_util::stream;
use tailscale::DeviceState;
use tokio::sync::watch::Receiver;
use url::Url;

use super::registration_error;
use crate::adapter::{TailscaleLogin, TailscaleLoginStream};

fn authorize(control: &Url, url: &Url) -> io::Result<TailscaleLogin> {
    if !ts_control::valid_browser_url(control, url) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Tailscale authorization URL",
        ));
    }
    Ok(TailscaleLogin::Authorize(url.as_str().to_owned()))
}

fn status(state: &DeviceState, control: &Url, has_key: bool) -> io::Result<TailscaleLogin> {
    match state {
        DeviceState::Running => Ok(TailscaleLogin::Running),
        DeviceState::NeedsMachineAuth => Ok(TailscaleLogin::NeedsApproval),
        DeviceState::Failed(kind) => Err(registration_error(*kind)),
        DeviceState::Expired => Err(registration_error(io::ErrorKind::PermissionDenied)),
        _ if has_key => Ok(TailscaleLogin::KeyConfigured),
        DeviceState::NeedsLogin(url) => authorize(control, url),
        _ => Ok(TailscaleLogin::Pending),
    }
}

// 只订阅两个已有的状态槽，不保活节点，也不为每个登录请求复制整张节点表。
pub(super) fn watch(
    mut state: Receiver<DeviceState>,
    browser: Receiver<Option<Url>>,
    control: Url,
    has_key: bool,
) -> TailscaleLoginStream {
    state.mark_changed();
    Box::pin(stream::try_unfold(
        (state, browser, control),
        move |(mut state, mut browser, control)| async move {
            let event = tokio::select! {
                biased;
                result = state.changed() => {
                    if result.is_err() {
                        return Ok(None);
                    }
                    status(&state.borrow_and_update(), &control, has_key)?
                }
                result = browser.changed(), if !has_key => {
                    if result.is_err() {
                        return Ok(None);
                    }
                    let current = state.borrow();
                    match (&*current, &*browser.borrow_and_update()) {
                        (DeviceState::Running | DeviceState::Reauthenticating, Some(url)) => {
                            authorize(&control, url)?
                        }
                        _ => status(&current, &control, has_key)?,
                    }
                }
            };
            Ok(Some((event, (state, browser, control))))
        },
    ))
}

#[cfg(test)]
mod tests {
    use futures_util::StreamExt;
    use tokio::sync::watch;

    use super::*;

    fn control() -> Url {
        "https://control.example.test:8443".parse().unwrap()
    }

    #[tokio::test]
    async fn login_tracks_approval_and_new_consent_but_does_not_replay_old_consent() {
        let (state, rx) = watch::channel(DeviceState::Connecting);
        let (browser, consent) = watch::channel(None);
        let mut events = watch(rx, consent, control(), false);
        assert_eq!(
            events.next().await.unwrap().unwrap(),
            TailscaleLogin::Pending
        );
        let url = control().join("/login/sensitive").unwrap();
        state.send_replace(DeviceState::NeedsLogin(url.clone()));
        let event = events.next().await.unwrap().unwrap();
        assert_eq!(event, TailscaleLogin::Authorize(url.to_string()));
        assert!(!format!("{event:?}").contains("sensitive"));
        state.send_replace(DeviceState::NeedsMachineAuth);
        assert_eq!(
            events.next().await.unwrap().unwrap(),
            TailscaleLogin::NeedsApproval
        );
        state.send_replace(DeviceState::Running);
        assert_eq!(
            events.next().await.unwrap().unwrap(),
            TailscaleLogin::Running
        );
        let next = control().join("/consent").unwrap();
        browser.send_replace(Some(next.clone()));
        assert_eq!(
            events.next().await.unwrap().unwrap(),
            TailscaleLogin::Authorize(next.into())
        );
        let mut fresh = watch(state.subscribe(), browser.subscribe(), control(), false);
        assert_eq!(
            fresh.next().await.unwrap().unwrap(),
            TailscaleLogin::Running
        );
        assert!(futures_util::poll!(fresh.next()).is_pending());
        drop(events);
        drop(state);
        assert!(fresh.next().await.is_none());
        assert_eq!(browser.receiver_count(), 0);
    }

    #[tokio::test]
    async fn official_control_accepts_login_handoff_but_not_a_lookalike_domain() {
        let login = Url::parse("https://login.tailscale.com/a/test").unwrap();
        let (state, rx) = watch::channel(DeviceState::NeedsLogin(login.clone()));
        let (browser, consent) = watch::channel(None);
        let mut events = watch(
            rx,
            consent,
            ts_control::DEFAULT_CONTROL_SERVER.clone(),
            false,
        );
        assert_eq!(
            events.next().await.unwrap().unwrap(),
            TailscaleLogin::Authorize(login.into())
        );
        state.send_replace(DeviceState::Running);
        assert_eq!(
            events.next().await.unwrap().unwrap(),
            TailscaleLogin::Running
        );
        browser.send_replace(Some(
            Url::parse("https://login.tailscale.com.example/consent").unwrap(),
        ));
        let err = events.next().await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(events.next().await.is_none());
    }

    #[tokio::test]
    async fn neither_registration_nor_later_consent_can_redirect_to_another_origin() {
        let hostile = Url::parse("https://control.example.test/secret").unwrap();
        for initial in [true, false] {
            let (state, rx) = watch::channel(DeviceState::Running);
            let (browser, consent) = watch::channel(None);
            let mut events = watch(rx, consent, control(), false);
            if initial {
                state.send_replace(DeviceState::NeedsLogin(hostile.clone()));
            } else {
                assert_eq!(
                    events.next().await.unwrap().unwrap(),
                    TailscaleLogin::Running
                );
                browser.send_replace(Some(hostile.clone()));
            }
            let error = events.next().await.unwrap().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!format!("{error:?}").contains("secret"));
            assert!(events.next().await.is_none());
        }
    }

    #[test]
    fn auth_keys_suppress_interactive_login_but_not_approval_or_failure() {
        let url = control().join("/secret").unwrap();
        for state in [
            DeviceState::Connecting,
            DeviceState::NeedsLogin(url.clone()),
        ] {
            assert_eq!(
                status(&state, &control(), true).unwrap(),
                TailscaleLogin::KeyConfigured
            );
        }
        assert_eq!(
            status(&DeviceState::NeedsMachineAuth, &control(), true).unwrap(),
            TailscaleLogin::NeedsApproval
        );
        assert_eq!(
            status(&DeviceState::Running, &control(), true).unwrap(),
            TailscaleLogin::Running
        );
        assert_eq!(
            status(&DeviceState::Reauthenticating, &control(), false).unwrap(),
            TailscaleLogin::Pending
        );
        for state in [
            DeviceState::Expired,
            DeviceState::Failed(io::ErrorKind::PermissionDenied),
        ] {
            let err = status(&state, &control(), true).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(!format!("{err:?}").contains("secret"));
        }
    }
}
