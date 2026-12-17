// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Report successful routes after the embedding transport drains each group
//! of physical datagrams. Coalesce frequent changes of the same route kind.

use super::*;
use mahoro_zerotier_bonding::Selection;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Route {
    endpoint: Option<SocketAddr>,
    path_count: usize,
}

impl Route {
    fn new(direct: bool, selected: &[PathKey]) -> Option<Self> {
        if selected.is_empty() {
            return None;
        }
        let path_count = if direct { selected.len() } else { 0 };
        let endpoint = (path_count == 1).then(|| selected[0].endpoint);
        Some(Self {
            endpoint,
            path_count,
        })
    }

    fn event(self, address: u64) -> Event {
        Event::PeerRouteChanged {
            address,
            endpoint: self.endpoint,
            path_count: self.path_count,
        }
    }

    fn direct(self) -> bool {
        self.path_count > 0
    }
}

#[derive(Default)]
pub(super) struct Reports {
    last: Option<(Route, Instant)>,
    pending: Option<Route>,
}

impl Reports {
    fn observe(&mut self, address: u64, route: Route, now: Instant) -> Option<Event> {
        if let Some((reported, time)) = self.last {
            if route == reported {
                self.pending = None;
                return None;
            }
            if route.direct() == reported.direct() && now.saturating_duration_since(time) < SECOND {
                self.pending = Some(route);
                return None;
            }
        }
        self.pending = None;
        self.last = Some((route, now));
        Some(route.event(address))
    }

    pub(super) fn deadline(&self, now: Instant) -> Duration {
        match (self.pending, self.last) {
            (Some(_), Some((_, time))) => {
                SECOND.saturating_sub(now.saturating_duration_since(time))
            }
            _ => Duration::MAX,
        }
    }

    pub(super) fn flush(&mut self, address: u64, now: Instant) -> Option<Event> {
        if !self.deadline(now).is_zero() {
            return None;
        }
        let route = self.pending.take()?;
        self.observe(address, route, now)
    }
}

enum Action {
    Event(Event),
    Route {
        address: u64,
        id: u64,
        at: Instant,
        direct: bool,
        paths: Selection,
    },
}

/// Route markers follow their wire events. A failed write can still amend the
/// marker before it is processed, including a failure halfway through a frame.
#[derive(Default)]
pub(super) struct Actions(VecDeque<Action>);

impl Actions {
    pub(super) fn push_back(&mut self, event: Event) {
        self.0.push_back(Action::Event(event));
    }
    pub(super) fn route(
        &mut self,
        address: u64,
        id: u64,
        at: Instant,
        direct: bool,
        paths: Selection,
    ) {
        self.0.push_back(Action::Route {
            address,
            id,
            at,
            direct,
            paths,
        });
    }
    pub(super) fn failed(&mut self, path: PathKey, id: u64) {
        let prefix = id.to_be_bytes();
        // Stop the remaining fragments of this copy, retaining other paths.
        while matches!(self.0.front(), Some(Action::Event(Event::Send(key,data)))
            if *key==path && data.get(13)==Some(&0xff) && data.starts_with(&prefix))
        {
            self.0.pop_front();
        }
        for action in &mut self.0 {
            match action {
                Action::Event(Event::Send(_, data)) if data.starts_with(&prefix) => continue,
                Action::Route {
                    id: current, paths, ..
                } if *current == id => match paths {
                    Selection::Single(key) if *key == path => *paths = Selection::None,
                    Selection::Broadcast(keys) => keys.retain(|key| *key != path),
                    _ => (),
                },
                _ => (),
            }
            break;
        }
    }
    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    #[cfg(test)]
    pub(super) fn clear(&mut self) {
        self.0.clear();
    }
}

impl Node {
    /// Drain events in order. Report an unsuccessful wire write with
    /// [Self::failed_send] before requesting the next event.
    pub fn pop_event(&mut self) -> Option<Event> {
        while let Some(action) = self.actions.0.pop_front() {
            match action {
                Action::Event(event) => return Some(event),
                Action::Route {
                    address,
                    at,
                    direct,
                    paths,
                    ..
                } => {
                    if let Some(route) = Route::new(direct, &paths)
                        && let Some(peer) = self.peers.get_mut(&address)
                        && let Some(event) = peer.routes.observe(address, route, at)
                    {
                        return Some(event);
                    }
                }
            }
        }
        None
    }
}
