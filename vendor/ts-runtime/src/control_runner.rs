use core::net::{Ipv4Addr, Ipv6Addr};
use std::{sync::Arc, time::Duration};

use futures::StreamExt;
use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, StreamMessage},
    prelude::{Message, ReplySender},
    reply::DelegatedReply,
    supervision::RestartPolicy,
};
use tokio::sync::watch;
use ts_control::{
    ControlDialer, DialPlan, Endpoint, Error as ControlError, Node, RegistrationError, StateUpdate,
    client::{HttpConn, handle_ping, map_stream, send_map_request},
};

use crate::{
    DeviceState, Task,
    derp_latency::{self, DerpLatencyMeasurer},
    direct,
    env::Env,
    kv,
};

/// Actor responsible for maintaining the connection to control.
///
/// This actor is responsible for proxying the map response stream onto the message bus.
pub struct ControlRunner {
    params: Params,
    state: RegState,

    endpoints: Vec<Endpoint>,

    self_node: Option<Node>,
    pending_node_requests: Vec<PendingNodeRequest>,
    resume_failures: usize,
}

/// The response to [`AuthUrl`]: what the state of control server auth is.
#[derive(Debug, Clone, PartialEq, Eq, kameo::Reply)]
pub enum AuthResponse {
    /// The device is authorized.
    Authorized,
    /// The device is not authorized and an interactive auth URL is provided.
    InteractiveAuthRequired(url::Url),
    /// The device is not authorized because the key was rejected.
    ///
    /// Interactive auth is impossible (control server doesn't supply a URL in this case).
    KeyRejected,
}

enum RegState {
    NotRegistered {
        pending_auth_requests: Vec<ReplySender<AuthResponse>>,
    },
    AuthRequired(url::Url),
    Registered(HttpConn, watch::Receiver<bool>),
    AuthKeyRejected,
}

impl RegState {
    /// Update this to `new_state`, sending `value_for_pending` to any pending auth
    /// requests.
    fn update(&mut self, new_state: Self, value_for_pending: AuthResponse) {
        let old_state = core::mem::replace(self, new_state);

        if let RegState::NotRegistered {
            pending_auth_requests,
        } = old_state
        {
            for req in pending_auth_requests {
                req.send(value_for_pending.clone());
            }
        }
    }
}

/// Control runner args.
#[derive(Clone)]
pub struct Params {
    /// Control config.
    pub(crate) config: ts_control::Config,
    pub(crate) session: crate::Session,

    /// Auth key (if needed).
    pub(crate) auth_key: Option<String>,

    /// The [`Env`] for this actor.
    pub(crate) env: Env,
}

pub(crate) const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("control");

#[doc(hidden)]
#[derive(Debug, Clone, thiserror::Error)]
pub enum ControlRunnerError {
    #[error(transparent)]
    Control(#[from] ControlError),

    #[error(transparent)]
    Crate(#[from] crate::Error),
}

#[derive(Clone)]
struct AuthRequired(url::Url);

struct RegisterResult(Result<HttpConn, RegistrationError>, watch::Receiver<bool>);

impl kameo::Actor for ControlRunner {
    type Args = Params;
    type Error = ControlRunnerError;

    async fn on_start(params: Params, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        // 先注册 actor，再异步拨控制端。慢速握手不能阻塞宿主获得登录事件流。
        if matches!(*params.session.state.borrow(), DeviceState::Running) {
            params
                .session
                .state
                .send_replace(DeviceState::Reauthenticating);
        }
        Task::supervise_with(&slf, {
            let aref = slf.downgrade();
            let params = params.clone();
            move || {
                let aref = aref.clone();
                let params = params.clone();
                async move {
                    let client = params
                        .env
                        .ask::<DialerActor, _>(
                            None,
                            DialNext {
                                url: params.config.server_url.clone(),
                                resume: None,
                            },
                            true,
                        )
                        .await;
                    let Ok(client) = client else {
                        if let Some(aref) = aref.upgrade() {
                            let result = Err(RegistrationError::NetworkError);
                            drop(aref.tell(RegisterResult(result, params.env.link.subscribe())).await);
                        }
                        return;
                    };
                    let mut followup = None;

                    loop {
                        let result = ts_control::register(
                            &params.config,
                            &params.config.server_url,
                            params.auth_key.as_deref(),
                            followup,
                            &params.env.keys,
                            &client,
                        )
                        .await;

                        if let Err(RegistrationError::MachineNotAuthorized(Some(u))) = result {
                            followup = Some(u.clone());

                            let Some(aref) = aref.upgrade() else {
                                // if the control runner is dead, we should die shortly, no reason
                                // to keep running.
                                return;
                            };

                            if let Err(e) = aref.tell(AuthRequired(u)).await {
                                tracing::error!(error = %e, "failed to tell control runner required auth");
                            }

                            continue;
                        }

                        let Some(aref) = aref.upgrade() else {
                            return;
                        };
                        let result = match result {
                            Err(RegistrationError::MachineNotAuthorized(None)) => {
                                params.session.state.send_replace(DeviceState::NeedsMachineAuth);
                                Ok(client)
                            }
                            other => other.map(|_| client),
                        };
                        drop(aref.tell(RegisterResult(result, params.env.link.subscribe())).await);

                        break;
                    }
                }
            }
        })
        .restart_policy(RestartPolicy::Transient)
        .spawn()
        .await;

        params.env.subscribe::<direct::NewEndpoints>(&slf).await?;
        params
            .env
            .subscribe_store::<kv::DerpLatency>(&slf, KV_OWNER);

        DerpLatencyMeasurer::supervise(&slf, params.env.clone())
            .spawn()
            .await;

        params.env.register(None, &slf).await?;

        Ok(Self {
            state: RegState::NotRegistered {
                pending_auth_requests: Default::default(),
            },
            params,
            endpoints: Default::default(),
            self_node: None,
            pending_node_requests: Default::default(),
            resume_failures: 0,
        })
    }
}

#[kameo::messages]
impl ControlRunner {
    /// Fetch the IPv4 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv4(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv4Addr>>>,
    ) -> DelegatedReply<Option<Ipv4Addr>> {
        if let Some(node) = &self.self_node {
            let ip = node.tailnet_address.ipv4.addr();
            return ctx.reply((!ip.is_unspecified()).then_some(ip));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv4(replier));
        }

        deleg
    }

    /// Fetch the IPv6 address for this tailscale device.
    #[message(ctx)]
    pub fn ipv6(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Ipv6Addr>>>,
    ) -> DelegatedReply<Option<Ipv6Addr>> {
        if let Some(node) = &self.self_node {
            let ip = node.tailnet_address.ipv6.addr();
            return ctx.reply((!ip.is_unspecified()).then_some(ip));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::Ipv6(replier));
        }

        deleg
    }

    /// Fetch the self node for this tailscale device.
    #[message(ctx)]
    pub fn self_node(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<Option<Node>>>,
    ) -> DelegatedReply<Option<Node>> {
        if let Some(node) = &self.self_node {
            return ctx.reply(Some(node.clone()));
        }

        let (deleg, replier) = ctx.reply_sender();
        if let Some(replier) = replier {
            self.pending_node_requests
                .push(PendingNodeRequest::SelfNode(replier));
        }

        deleg
    }

    /// Wait for a report of whether interactive auth is needed, and if so, what the URL is.
    #[message(ctx)]
    pub fn auth_url(
        &mut self,
        ctx: &mut Context<Self, DelegatedReply<AuthResponse>>,
    ) -> DelegatedReply<AuthResponse> {
        match &mut self.state {
            RegState::Registered(..) => ctx.reply(AuthResponse::Authorized),
            RegState::AuthRequired(u) => {
                ctx.reply(AuthResponse::InteractiveAuthRequired(u.clone()))
            }
            RegState::NotRegistered {
                pending_auth_requests,
            } => {
                let (deleg, replier) = ctx.reply_sender();
                if let Some(replier) = replier {
                    pending_auth_requests.push(replier);
                }

                deleg
            }
            RegState::AuthKeyRejected => ctx.reply(AuthResponse::KeyRejected),
        }
    }
}

impl ControlRunner {
    /// Call `f` with a map request built from the current control actor state.
    ///
    /// `stream` dictates whether the request is built for a streaming netmap response or as a
    /// request to update to this node's fields in control.
    ///
    /// This takes a closure rather than returning the built request for lifetime reasons.
    async fn with_map_request<T>(
        &self,
        stream: bool,
        f: impl AsyncFnOnce(ts_control::MapRequest) -> T,
    ) -> T {
        let mut mrb = ts_control::MapRequestBuilder::new(&self.params.env.keys);

        mrb = if stream {
            mrb.as_stream()
        } else {
            mrb.as_request()
        };

        mrb = mrb.endpoints(self.endpoints.clone());

        if let Some(hostname) = self.params.config.hostname.as_deref() {
            mrb = mrb.hostname(hostname);
        }

        let store = self.params.env.kv_store();
        if let Some(id) = derp_latency::preferred_region(store, KV_OWNER) {
            mrb = mrb.preferred_derp(id);
        }

        if !store.DerpLatency.is_empty() {
            mrb = store.DerpLatency.with_iter(KV_OWNER, |latencies| {
                mrb.derp_latencies(
                    latencies.map(|(id, latency)| (ts_netcheck::latency_map_key(*id), *latency)),
                )
            });
        }

        let client_name = self.params.config.format_client_name();

        let mut request = mrb.build();
        let host_info = request.host_info.get_or_insert_default();
        host_info.app = &client_name;
        host_info.ipn_version = ts_control::PKG_VERSION;
        if !self.params.config.tags.is_empty() {
            host_info.request_tags =
                Some(self.params.config.tags.iter().map(String::as_str).collect());
        }

        f(request).await
    }

    async fn update_map_request(&self) {
        let RegState::Registered(conn, link) = &self.state else {
            tracing::debug!("attempt to update map request while not registered");
            return;
        };

        let mut link = link.clone();
        tokio::select! {
            biased;
            _ = link.changed() => {}
            result = self.with_map_request(false, async |req| {
                let url = self.params.config.server_url.join("machine/map").unwrap();
                send_map_request(req, &url, conn).await
            }) => {
                if result.is_err() {
                    tracing::warn!("control map update failed");
                }
            }
        }
    }

    fn can_resume(&self) -> bool {
        matches!(
            *self.params.session.state.borrow(),
            DeviceState::Running | DeviceState::Reauthenticating
        )
    }

    async fn resume_map(&mut self, slf: &ActorRef<Self>, delay: Duration) {
        // 已认证设备只需重新建立 TS2021 流，保留虚拟网卡、对端及存量 TCP。
        // 清除本机映射，避免在新流只收到心跳时误报 Running。
        self.self_node = None;
        if !matches!(self.state, RegState::NotRegistered { .. }) {
            self.state = RegState::NotRegistered {
                pending_auth_requests: Vec::new(),
            };
        }
        self.params
            .session
            .state
            .send_replace(DeviceState::Reauthenticating);

        let env = self.params.env.clone();
        let url = self.params.config.server_url.clone();
        let actor = slf.downgrade();
        let mut link = env.link.subscribe();
        Task::spawn_link(slf, async move {
            if !delay.is_zero() {
                tokio::select! {
                    _ = link.changed() => {}
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            if link.wait_for(|online| *online).await.is_err() {
                return;
            }
            let dial = DialNext {
                url,
                resume: Some(link.clone()),
            };
            let result = env
                .ask::<DialerActor, _>(None, dial, true)
                .await
                .map_err(|_| RegistrationError::NetworkError);
            if let Some(actor) = actor.upgrade() {
                drop(actor.tell(RegisterResult(result, link)).await);
            }
        })
        .await;
    }

    async fn retry_interrupted_map(&mut self, slf: &ActorRef<Self>) -> bool {
        // 原链路的 EOF 常早于宿主切网通知，新链路也可能还不能拨号。仅重拨已认证的
        // 控制流，首次登录、访问拒绝和节点过期不走这里；新的链路事件可打断退避。
        const DELAYS_MS: [u64; 4] = [350, 1000, 2000, 4000];
        let Some(&ms) = DELAYS_MS.get(self.resume_failures) else {
            return false;
        };
        if !self.can_resume() {
            return false;
        }
        self.resume_failures += 1;
        self.resume_map(slf, Duration::from_millis(ms)).await;
        true
    }
}

impl Message<AuthRequired> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        AuthRequired(auth_url): AuthRequired,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        self.params
            .session
            .state
            .send_replace(DeviceState::NeedsLogin(auth_url.clone()));
        self.state.update(
            RegState::AuthRequired(auth_url.clone()),
            AuthResponse::InteractiveAuthRequired(auth_url),
        );
    }
}

impl Message<RegisterResult> for ControlRunner {
    type Reply = ();

    #[tracing::instrument(skip_all)]
    async fn handle(&mut self, msg: RegisterResult, ctx: &mut Context<Self, Self::Reply>) {
        if matches!(self.state, RegState::Registered(..)) {
            tracing::warn!("got register result after already in registered state");
            return;
        }

        let mut link = msg.1;
        if self.can_resume() && link.has_changed().unwrap_or(false) {
            self.resume_map(ctx.actor_ref(), Duration::ZERO).await;
            return;
        }
        let conn = match msg.0 {
            Ok(conn) => conn,
            Err(RegistrationError::NetworkError)
                if self.retry_interrupted_map(ctx.actor_ref()).await =>
            {
                return;
            }
            Err(error) => {
                let kind = match error {
                    RegistrationError::NetworkError => std::io::ErrorKind::NetworkUnreachable,
                    _ => std::io::ErrorKind::PermissionDenied,
                };
                self.params
                    .session
                    .state
                    .send_replace(DeviceState::Failed(kind));
                self.state
                    .update(RegState::AuthKeyRejected, AuthResponse::KeyRejected);
                ctx.stop();
                return;
            }
        };

        self.state.update(
            RegState::Registered(conn.clone(), link.clone()),
            AuthResponse::Authorized,
        );
        let result = tokio::select! {
            biased;
            _ = link.changed(), if self.can_resume() => {
                self.resume_map(ctx.actor_ref(), Duration::ZERO).await;
                return;
            }
            result = self.with_map_request(true, async |req| {
                let map_url = self.params.config.server_url.join("machine/map").unwrap();
                send_map_request(req, &map_url, &conn).await.map_err(ControlError::from)
            }) => result,
        };
        let Ok(reader) = result else {
            if matches!(result, Err(ControlError::NetworkError(_)))
                && self.retry_interrupted_map(ctx.actor_ref()).await
            {
                return;
            }
            self.params
                .session
                .state
                .send_replace(DeviceState::Failed(std::io::ErrorKind::ConnectionAborted));
            ctx.stop();
            return;
        };

        // 旧物理网络可能长时间不返回 EOF。让重绑和 EOF 共用唯一的流结束事件。
        let stream = map_stream(reader).map(Arc::new).take_until(async move {
            let _ = link.changed().await;
        });

        ctx.actor_ref().attach_stream(stream.boxed(), (), ());
    }
}

enum PendingNodeRequest {
    Ipv4(ReplySender<Option<Ipv4Addr>>),
    Ipv6(ReplySender<Option<Ipv6Addr>>),
    SelfNode(ReplySender<Option<Node>>),
}

impl Message<StreamMessage<Arc<StateUpdate>, (), ()>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<Arc<StateUpdate>, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let msg = match msg {
            StreamMessage::Started(_) => {
                tracing::trace!("started listening to state updates");
                return;
            }

            StreamMessage::Next(msg) => msg,

            StreamMessage::Finished(_) => {
                let switched = matches!(&self.state, RegState::Registered(_, link) if link.has_changed().unwrap_or(false));
                if self.can_resume() && (self.self_node.is_some() || switched) {
                    self.resume_map(ctx.actor_ref(), Duration::ZERO).await;
                    return;
                }
                if self.retry_interrupted_map(ctx.actor_ref()).await {
                    return;
                }
                self.params
                    .session
                    .state
                    .send_replace(DeviceState::Failed(std::io::ErrorKind::ConnectionAborted));
                ctx.stop();
                return;
            }
        };

        let session = &self.params.session;
        // 上游尚未实现 Tailnet Lock 校验，不能把需要签名的节点表交给转发层。
        if msg.tka_required || msg.node.as_ref().is_some_and(|node| node.expired) {
            session.state.send_replace(if msg.tka_required {
                DeviceState::Failed(std::io::ErrorKind::Unsupported)
            } else {
                DeviceState::Expired
            });
            ctx.stop();
            return;
        }
        if let Some(dns) = msg.dns_config.as_ref() {
            session.dns.send_replace(Some(dns.clone()));
        }
        if let Some(url) = msg.pop_browser_url.as_ref()
            && ts_control::valid_browser_url(&self.params.config.server_url, url)
        {
            session.browser.send_replace(Some(url.clone()));
        }
        if let RegState::Registered(conn, link) = &self.state {
            let mut link = link.clone();
            tokio::select! {
                _ = link.changed() => {}
                _ = handle_ping(&msg, &self.params.config.server_url, conn) => {}
            }
        }

        if let Some(dial_plan) = &msg.dial_plan
            && self
                .params
                .env
                .ask::<DialerActor, _>(
                    None,
                    UpdateDialPlan {
                        dial_plan: dial_plan.clone(),
                    },
                    true,
                )
                .await
                .unwrap()
        {
            tracing::trace!(new_dial_plan = ?dial_plan);
        }

        if let Some(node) = msg.node.as_ref() {
            if matches!(*session.state.borrow(), DeviceState::NeedsMachineAuth)
                && !node.machine_authorized
            {
                return;
            }
            self.resume_failures = 0;
            self.self_node = Some(node.clone());
        }

        if let Some(derp_map) = &msg.derp {
            let mut txn = self.params.env.kv_store().begin_transaction(KV_OWNER);
            txn.DerpMap.clear();
            for (id, region) in derp_map {
                txn.DerpMap.insert(*id, region.clone());
            }
            txn.commit().unwrap();
        }

        if let Err(e) = self.params.env.publish(msg).await {
            tracing::error!(error = %e, "publishing netmap update");
        }

        if let Some(node) = &self.self_node {
            session.state.send_if_modified(|state| {
                if *state == DeviceState::Running {
                    false
                } else {
                    *state = DeviceState::Running;
                    true
                }
            });
            for req in self.pending_node_requests.drain(..) {
                match req {
                    PendingNodeRequest::Ipv4(sender) => {
                        let ip = node.tailnet_address.ipv4.addr();
                        sender.send((!ip.is_unspecified()).then_some(ip));
                    }
                    PendingNodeRequest::Ipv6(sender) => {
                        let ip = node.tailnet_address.ipv6.addr();
                        sender.send((!ip.is_unspecified()).then_some(ip));
                    }
                    PendingNodeRequest::SelfNode(sender) => {
                        sender.send(Some(node.clone()));
                    }
                }
            }
        }
    }
}

impl Message<direct::NewEndpoints> for ControlRunner {
    type Reply = ();

    async fn handle(&mut self, msg: direct::NewEndpoints, _ctx: &mut Context<Self, Self::Reply>) {
        if self.endpoints == msg.0.as_ref() {
            return;
        }

        self.endpoints = msg.0.to_vec();
        self.update_map_request().await;
    }
}

impl Message<ts_kv_store_kameo::Message<kv::Notification>> for ControlRunner {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: ts_kv_store_kameo::Message<kv::Notification>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        match msg {
            StreamMessage::Next(notifications) => {
                if kv::has_derp_latency(&notifications) {
                    self.update_map_request().await;
                }
            }
            StreamMessage::Finished(()) => {
                tracing::error!("kv store subscription ended, resubscribing");
                self.params
                    .env
                    .subscribe_store::<kv::DerpLatency>(ctx.actor_ref(), KV_OWNER);
            }
            _ => {}
        }
    }
}

/// Control server dialer.
pub struct DialerActor {
    dialer: ControlDialer,
    env: Env,
}

impl kameo::Actor for DialerActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.register(None, &slf).await?;

        Ok(Self {
            dialer: Default::default(),
            env,
        })
    }
}

#[kameo::messages]
impl DialerActor {
    #[message]
    async fn dial_next(
        &mut self,
        url: url::Url,
        resume: Option<watch::Receiver<bool>>,
    ) -> Result<HttpConn, ts_control::Error> {
        let dial =
            self.dialer
                .full_connect_next(&url, &self.env.keys.machine_keys, &self.env.underlay);
        let Some(mut link) = resume else {
            return dial.await;
        };
        // 同一拨号器串行处理请求；不能让已失效链路的握手挡住下一次切网。
        let failed = ControlError::NetworkError(ts_control::Operation::ConnectToControlServer);
        tokio::select! {
            biased;
            _ = link.changed() => Err(failed),
            result = tokio::time::timeout(Duration::from_secs(15), dial) => {
                result.unwrap_or(Err(failed))
            }
        }
    }

    #[message]
    fn update_dial_plan(&mut self, dial_plan: DialPlan) -> bool {
        self.dialer.update_dial_plan(&dial_plan)
    }
}
