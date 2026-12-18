//! Non-blocking streaming [`TapBody`], [`CaptureInterceptor`], and RFC 6455 WebSocket
//! frame observer integrating [`CaptureStore`] with [`crate::http_engine::HttpEngine`].

use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use http::Version;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderMap};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};

use crate::capture::{
    CaptureEntry, CaptureStatus, CaptureStore, CaptureTimings, CaptureUpdateKind, CapturedBody,
    CapturedWsFrame, WsDirection, current_unix_ms,
};
use crate::interceptor::{
    BoxBody, Interceptor, RequestAction, RequestContext, WsStreamObserver, current_request_url,
    empty_body,
};
use crate::{BoxFuture, MitmError};

/// Summary produced once a [`TapBody`] stream finishes (reaches EOF or is dropped).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TappedBodyResult {
    /// Captured prefix bytes (`<= max_bytes`).
    pub data: Bytes,
    /// Total wire bytes observed across all polled data frames.
    pub total_bytes: u64,
    /// `true` when the wire payload exceeded `max_bytes`.
    pub truncated: bool,
    /// Monotonic instant when the body completed.
    pub finished_at: Instant,
}

type TapCallback = Box<dyn FnOnce(TappedBodyResult) + Send + Sync>;

/// Zero-buffering pass-through [`Body`] wrapper that copies up to `max_bytes` of data
/// chunks as downstream/upstream polls them and invokes `on_finish` once on EOF or drop.
pub struct TapBody {
    inner: BoxBody,
    max_bytes: usize,
    captured: BytesMut,
    total_bytes: u64,
    truncated: bool,
    on_finish: Option<TapCallback>,
}

impl TapBody {
    /// Wraps `inner` in a non-blocking streaming [`TapBody`].
    ///
    /// If `inner.is_end_stream()` is already `true` (e.g. an empty body), `on_finish` fires
    /// immediately with 0 bytes and `inner` is returned without wrapper overhead.
    pub fn wrap<F>(inner: BoxBody, max_bytes: usize, on_finish: F) -> BoxBody
    where
        F: FnOnce(TappedBodyResult) + Send + Sync + 'static,
    {
        if inner.is_end_stream() {
            on_finish(TappedBodyResult {
                data: Bytes::new(),
                total_bytes: 0,
                truncated: false,
                finished_at: Instant::now(),
            });
            return inner;
        }
        Self {
            inner,
            max_bytes,
            captured: BytesMut::new(),
            total_bytes: 0,
            truncated: false,
            on_finish: Some(Box::new(on_finish)),
        }
        .boxed()
    }

    fn finish_once(&mut self) {
        if let Some(callback) = self.on_finish.take() {
            let data = std::mem::take(&mut self.captured).freeze();
            callback(TappedBodyResult {
                data,
                total_bytes: self.total_bytes,
                truncated: self.truncated,
                finished_at: Instant::now(),
            });
        }
    }
}

impl Drop for TapBody {
    fn drop(&mut self) {
        self.finish_once();
    }
}

impl Body for TapBody {
    type Data = Bytes;
    type Error = MitmError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.finish_once();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.total_bytes = this.total_bytes.saturating_add(data.len() as u64);
                    if this.captured.len() < this.max_bytes {
                        let remaining = this.max_bytes - this.captured.len();
                        let take = remaining.min(data.len());
                        this.captured.extend_from_slice(&data[..take]);
                        if take < data.len() {
                            this.truncated = true;
                        }
                    } else if !data.is_empty() {
                        this.truncated = true;
                    }
                }
                if this.inner.is_end_stream() {
                    this.finish_once();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.finish_once();
                Poll::Ready(Some(Err(error)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Passive observer [`Interceptor`] feeding HTTP/1.1, HTTP/2, pre-dial short-circuit,
/// rewrite annotation, error, and WebSocket traffic into a [`CaptureStore`] without
/// ever forcing `BufferBody`.
pub struct CaptureInterceptor {
    store: Arc<CaptureStore>,
}

impl fmt::Debug for CaptureInterceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptureInterceptor")
            .field("store", &self.store)
            .finish()
    }
}

impl CaptureInterceptor {
    /// Creates a new [`CaptureInterceptor`] writing into `store`.
    #[must_use]
    pub fn new(store: Arc<CaptureStore>) -> Self {
        Self { store }
    }

    /// Returns the underlying [`CaptureStore`].
    #[must_use]
    pub fn store(&self) -> &Arc<CaptureStore> {
        &self.store
    }

    fn build_initial_entry(
        ctx: &RequestContext,
        req: &http::Request<()>,
        status: CaptureStatus,
        short_circuited: bool,
    ) -> CaptureEntry {
        let effective_url = current_request_url(ctx, req);
        let request_headers = collect_headers(req.headers());
        let req_ct = header_string(req.headers(), &CONTENT_TYPE);
        let req_ce = header_string(req.headers(), &CONTENT_ENCODING);
        CaptureEntry {
            id: 0,
            connection_id: ctx.connection_id,
            started_at_unix_ms: current_unix_ms(),
            timings: CaptureTimings::default(),
            client_addr: ctx.client_addr,
            server_ip: ctx.dst_ip,
            host: effective_host(ctx, req),
            port: ctx.port,
            is_tls: ctx.is_tls,
            sni: ctx.sni.clone(),
            http_version: format_http_version(req.version()),
            method: req.method().as_str().to_owned(),
            original_url: ctx.original_url.clone(),
            effective_url,
            rule_tags: ctx.annotations.rule_tags(),
            short_circuited,
            replayed_from: None,
            request_headers,
            request_body: CapturedBody {
                data: Bytes::new(),
                total_bytes: 0,
                truncated: false,
                content_type: req_ct,
                content_encoding: req_ce,
            },
            response_status: None,
            response_reason: None,
            response_headers: Vec::new(),
            response_body: CapturedBody::default(),
            ws_frames: Vec::new(),
            ws_frames_dropped: 0,
            status,
        }
    }

    fn ensure_entry(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        status: CaptureStatus,
        short_circuited: bool,
    ) -> Option<u64> {
        if let Some(existing) = ctx.annotations.capture_id() {
            return Some(existing);
        }
        let host = effective_host(ctx, req);
        if !self
            .store
            .should_capture(&host, ctx.dst_ip, ctx.port, ctx.is_tls)
        {
            return None;
        }
        let entry = Self::build_initial_entry(ctx, req, status, short_circuited);
        let id = self.store.insert(entry)?;
        ctx.annotations.set_capture_id(id);
        Some(id)
    }

    fn attach_response_tap(
        &self,
        entry_id: u64,
        ctx: &RequestContext,
        resp: &mut http::Response<BoxBody>,
        final_status: CaptureStatus,
    ) {
        let status_code = resp.status().as_u16();
        let reason = resp.status().canonical_reason().map(str::to_owned);
        let resp_headers = collect_headers(resp.headers());
        let resp_ct = header_string(resp.headers(), &CONTENT_TYPE);
        let resp_ce = header_string(resp.headers(), &CONTENT_ENCODING);
        let rule_tags = ctx.annotations.rule_tags();
        let (connect_ms, tls_ms) = ctx.annotations.upstream_timings();
        let ttfb_ms = elapsed_ms(ctx.started_at, Instant::now());

        self.store
            .update_entry(entry_id, CaptureUpdateKind::Updated, |entry| {
                entry.response_status = Some(status_code);
                entry.response_reason = reason;
                entry.response_headers = resp_headers;
                entry.response_body.content_type = resp_ct;
                entry.response_body.content_encoding = resp_ce;
                entry.rule_tags = rule_tags;
                if connect_ms.is_some() {
                    entry.timings.connect_ms = connect_ms;
                }
                if tls_ms.is_some() {
                    entry.timings.tls_ms = tls_ms;
                }
                entry.timings.ttfb_ms = Some(ttfb_ms);
                if matches!(final_status, CaptureStatus::ShortCircuited) {
                    entry.short_circuited = true;
                }
            });

        let store = Arc::clone(&self.store);
        let started_at = ctx.started_at;
        let max_bytes = self.store.config().max_body_size;
        let original_body = std::mem::replace(resp.body_mut(), empty_body());
        let tapped = TapBody::wrap(original_body, max_bytes, move |result| {
            let total_ms = elapsed_ms(started_at, result.finished_at);
            store.update_entry(entry_id, CaptureUpdateKind::Completed, |entry| {
                entry.response_body.data = result.data;
                entry.response_body.total_bytes = result.total_bytes;
                entry.response_body.truncated = result.truncated;
                entry.timings.total_ms = Some(total_ms);
                entry.status = final_status;
            });
        });
        *resp.body_mut() = tapped;
    }
}

impl Interceptor for CaptureInterceptor {
    fn on_request<'a>(
        &'a self,
        ctx: &'a RequestContext,
        req: &'a mut http::Request<()>,
    ) -> BoxFuture<'a, RequestAction> {
        let _ = self.ensure_entry(ctx, req, CaptureStatus::Pending, false);
        Box::pin(std::future::ready(RequestAction::Continue))
    }

    fn on_short_circuit(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        resp: &mut http::Response<BoxBody>,
    ) {
        let Some(entry_id) = self.ensure_entry(ctx, req, CaptureStatus::Pending, true) else {
            return;
        };
        let effective_url = current_request_url(ctx, req);
        let request_headers = collect_headers(req.headers());
        let rule_tags = ctx.annotations.rule_tags();
        self.store
            .update_entry(entry_id, CaptureUpdateKind::Silent, |entry| {
                entry.effective_url = effective_url;
                entry.request_headers = request_headers;
                entry.rule_tags = rule_tags;
                entry.short_circuited = true;
            });
        self.attach_response_tap(entry_id, ctx, resp, CaptureStatus::ShortCircuited);
    }

    fn on_request_dropped(&self, ctx: &RequestContext, req: &http::Request<()>) {
        let Some(entry_id) = self.ensure_entry(ctx, req, CaptureStatus::Pending, true) else {
            return;
        };
        let effective_url = current_request_url(ctx, req);
        let request_headers = collect_headers(req.headers());
        let rule_tags = ctx.annotations.rule_tags();
        let total_ms = elapsed_ms(ctx.started_at, Instant::now());
        self.store
            .update_entry(entry_id, CaptureUpdateKind::Completed, |entry| {
                entry.effective_url = effective_url;
                entry.request_headers = request_headers;
                entry.rule_tags = rule_tags;
                entry.short_circuited = true;
                entry.timings.total_ms = Some(total_ms);
                entry.status = CaptureStatus::ShortCircuited;
            });
    }

    fn tap_request_body(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        body: BoxBody,
    ) -> BoxBody {
        let Some(entry_id) = ctx.annotations.capture_id() else {
            return body;
        };
        let effective_url = current_request_url(ctx, req);
        let request_headers = collect_headers(req.headers());
        let req_ct = header_string(req.headers(), &CONTENT_TYPE);
        let req_ce = header_string(req.headers(), &CONTENT_ENCODING);
        let rule_tags = ctx.annotations.rule_tags();
        self.store
            .update_entry(entry_id, CaptureUpdateKind::Silent, |entry| {
                entry.effective_url = effective_url;
                entry.request_headers = request_headers;
                entry.request_body.content_type = req_ct;
                entry.request_body.content_encoding = req_ce;
                entry.rule_tags = rule_tags;
            });

        let store = Arc::clone(&self.store);
        let max_bytes = self.store.config().max_body_size;
        TapBody::wrap(body, max_bytes, move |result| {
            store.update_entry(entry_id, CaptureUpdateKind::Silent, |entry| {
                entry.request_body.data = result.data;
                entry.request_body.total_bytes = result.total_bytes;
                entry.request_body.truncated = result.truncated;
            });
        })
    }

    fn tap_response_body(&self, ctx: &RequestContext, resp: &mut http::Response<BoxBody>) {
        let Some(entry_id) = ctx.annotations.capture_id() else {
            return;
        };
        self.attach_response_tap(entry_id, ctx, resp, CaptureStatus::Completed);
    }

    fn on_upstream_error(&self, ctx: &RequestContext, req: &http::Request<()>, error: &MitmError) {
        let Some(entry_id) = self.ensure_entry(ctx, req, CaptureStatus::Pending, false) else {
            return;
        };
        let total_ms = elapsed_ms(ctx.started_at, Instant::now());
        let (connect_ms, tls_ms) = ctx.annotations.upstream_timings();
        let err_msg = error.to_string();
        self.store
            .update_entry(entry_id, CaptureUpdateKind::Completed, |entry| {
                entry.response_status = Some(502);
                entry.response_reason = Some("Bad Gateway".to_owned());
                if connect_ms.is_some() {
                    entry.timings.connect_ms = connect_ms;
                }
                if tls_ms.is_some() {
                    entry.timings.tls_ms = tls_ms;
                }
                entry.timings.total_ms = Some(total_ms);
                entry.status = CaptureStatus::Failed(err_msg);
            });
    }

    fn on_websocket_upgrade(
        &self,
        ctx: &RequestContext,
        req: &http::Request<()>,
        resp: &http::Response<()>,
    ) -> Option<Arc<dyn WsStreamObserver>> {
        let entry_id = self.ensure_entry(ctx, req, CaptureStatus::WebSocket, false)?;
        let resp_headers = collect_headers(resp.headers());
        let (connect_ms, tls_ms) = ctx.annotations.upstream_timings();
        let ttfb_ms = elapsed_ms(ctx.started_at, Instant::now());
        let rule_tags = ctx.annotations.rule_tags();

        self.store
            .update_entry(entry_id, CaptureUpdateKind::Updated, |entry| {
                entry.response_status = Some(resp.status().as_u16());
                entry.response_reason = resp.status().canonical_reason().map(str::to_owned);
                entry.response_headers = resp_headers;
                entry.rule_tags = rule_tags;
                if connect_ms.is_some() {
                    entry.timings.connect_ms = connect_ms;
                }
                if tls_ms.is_some() {
                    entry.timings.tls_ms = tls_ms;
                }
                entry.timings.ttfb_ms = Some(ttfb_ms);
                entry.status = CaptureStatus::WebSocket;
            });

        let max_frame_bytes = self.store.config().max_ws_frame_bytes;
        Some(Arc::new(CaptureWsObserver {
            store: Arc::clone(&self.store),
            entry_id,
            started_at: ctx.started_at,
            client_parser: Mutex::new(WsFrameParser::new(WsDirection::Send, max_frame_bytes)),
            server_parser: Mutex::new(WsFrameParser::new(WsDirection::Receive, max_frame_bytes)),
        }))
    }
}

struct CaptureWsObserver {
    store: Arc<CaptureStore>,
    entry_id: u64,
    started_at: Instant,
    client_parser: Mutex<WsFrameParser>,
    server_parser: Mutex<WsFrameParser>,
}

impl WsStreamObserver for CaptureWsObserver {
    fn on_client_bytes(&self, data: &[u8]) {
        let frames = {
            let mut parser = self
                .client_parser
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            parser.feed(data)
        };
        for frame in frames {
            self.store.append_ws_frame(self.entry_id, frame);
        }
    }

    fn on_server_bytes(&self, data: &[u8]) {
        let frames = {
            let mut parser = self
                .server_parser
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            parser.feed(data)
        };
        for frame in frames {
            self.store.append_ws_frame(self.entry_id, frame);
        }
    }

    fn on_close(&self) {
        let total_ms = elapsed_ms(self.started_at, Instant::now());
        self.store
            .update_entry(self.entry_id, CaptureUpdateKind::Completed, |entry| {
                entry.timings.total_ms = Some(total_ms);
            });
    }
}

#[derive(Debug)]
enum WsParseState {
    Header,
    Payload {
        fin: bool,
        opcode: u8,
        mask_key: Option<[u8; 4]>,
        total_len: u64,
        offset: u64,
        captured: BytesMut,
        truncated: bool,
    },
}

/// Incremental, O(1)-memory RFC 6455 WebSocket frame parser.
struct WsFrameParser {
    direction: WsDirection,
    max_frame_bytes: usize,
    header_buf: Vec<u8>,
    state: WsParseState,
}

impl WsFrameParser {
    fn new(direction: WsDirection, max_frame_bytes: usize) -> Self {
        Self {
            direction,
            max_frame_bytes,
            header_buf: Vec::with_capacity(14),
            state: WsParseState::Header,
        }
    }

    fn feed(&mut self, mut input: &[u8]) -> Vec<CapturedWsFrame> {
        let mut completed = Vec::new();
        while !input.is_empty() {
            match &mut self.state {
                WsParseState::Header => {
                    let needed = required_header_len(&self.header_buf);
                    if self.header_buf.len() < needed {
                        let take = (needed - self.header_buf.len()).min(input.len());
                        self.header_buf.extend_from_slice(&input[..take]);
                        input = &input[take..];
                    }
                    let needed_now = required_header_len(&self.header_buf);
                    if self.header_buf.len() < needed_now {
                        continue;
                    }
                    let parsed = parse_ws_header(&self.header_buf);
                    self.header_buf.clear();
                    if parsed.total_len == 0 {
                        completed.push(CapturedWsFrame {
                            direction: self.direction,
                            opcode: parsed.opcode,
                            fin: parsed.fin,
                            timestamp_unix_ms: current_unix_ms(),
                            payload: Bytes::new(),
                            total_bytes: 0,
                            truncated: false,
                        });
                    } else {
                        self.state = WsParseState::Payload {
                            fin: parsed.fin,
                            opcode: parsed.opcode,
                            mask_key: parsed.mask_key,
                            total_len: parsed.total_len,
                            offset: 0,
                            captured: BytesMut::new(),
                            truncated: false,
                        };
                    }
                }
                WsParseState::Payload {
                    fin,
                    opcode,
                    mask_key,
                    total_len,
                    offset,
                    captured,
                    truncated,
                } => {
                    let remaining_payload = total_len.saturating_sub(*offset);
                    let take = usize::try_from(remaining_payload)
                        .unwrap_or(input.len())
                        .min(input.len());
                    let chunk = &input[..take];
                    input = &input[take..];

                    if captured.len() < self.max_frame_bytes {
                        let cap_avail = self.max_frame_bytes - captured.len();
                        let copy_len = cap_avail.min(chunk.len());
                        if let Some(mask) = *mask_key {
                            for (i, &byte) in chunk[..copy_len].iter().enumerate() {
                                let mask_idx = ((*offset + i as u64) & 3) as usize;
                                captured.extend_from_slice(&[byte ^ mask[mask_idx]]);
                            }
                        } else {
                            captured.extend_from_slice(&chunk[..copy_len]);
                        }
                        if copy_len < chunk.len() {
                            *truncated = true;
                        }
                    } else if !chunk.is_empty() {
                        *truncated = true;
                    }

                    *offset = offset.saturating_add(take as u64);
                    if *offset >= *total_len {
                        let frame = CapturedWsFrame {
                            direction: self.direction,
                            opcode: *opcode,
                            fin: *fin,
                            timestamp_unix_ms: current_unix_ms(),
                            payload: std::mem::take(captured).freeze(),
                            total_bytes: *total_len,
                            truncated: *truncated,
                        };
                        completed.push(frame);
                        self.state = WsParseState::Header;
                    }
                }
            }
        }
        completed
    }
}

struct ParsedWsHeader {
    fin: bool,
    opcode: u8,
    mask_key: Option<[u8; 4]>,
    total_len: u64,
}

fn required_header_len(buf: &[u8]) -> usize {
    if buf.len() < 2 {
        return 2;
    }
    let masked = (buf[1] & 0x80) != 0;
    let len_code = buf[1] & 0x7F;
    let ext_len = match len_code {
        126 => 2,
        127 => 8,
        _ => 0,
    };
    2 + ext_len + if masked { 4 } else { 0 }
}

fn parse_ws_header(buf: &[u8]) -> ParsedWsHeader {
    let fin = (buf[0] & 0x80) != 0;
    let opcode = buf[0] & 0x0F;
    let masked = (buf[1] & 0x80) != 0;
    let len_code = buf[1] & 0x7F;
    let (total_len, mut pos) = match len_code {
        126 => (u64::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
        127 => (
            u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]),
            10,
        ),
        other => (u64::from(other), 2),
    };
    let mask_key = if masked {
        let key = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        let _ = pos;
        Some(key)
    } else {
        None
    };
    ParsedWsHeader {
        fin,
        opcode,
        mask_key,
        total_len,
    }
}

fn collect_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect()
}

fn header_string(headers: &HeaderMap, name: &http::header::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn effective_host(ctx: &RequestContext, req: &http::Request<()>) -> String {
    if let Some(auth) = req.uri().authority() {
        return auth.host().trim_matches(['[', ']']).to_owned();
    }
    if !ctx.host.is_empty() {
        return ctx.host.clone();
    }
    if let Some(host_hdr) = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        && let Ok(auth) = host_hdr.parse::<http::uri::Authority>()
    {
        return auth.host().trim_matches(['[', ']']).to_owned();
    }
    ctx.dst_ip.map(|ip| ip.to_string()).unwrap_or_default()
}

fn format_http_version(version: Version) -> String {
    match version {
        Version::HTTP_09 => "HTTP/0.9".to_owned(),
        Version::HTTP_10 => "HTTP/1.0".to_owned(),
        Version::HTTP_11 => "HTTP/1.1".to_owned(),
        Version::HTTP_2 => "HTTP/2.0".to_owned(),
        Version::HTTP_3 => "HTTP/3.0".to_owned(),
        _ => format!("{version:?}"),
    }
}

fn elapsed_ms(start: Instant, end: Instant) -> f64 {
    end.saturating_duration_since(start).as_secs_f64() * 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_ws_frame(fin: bool, opcode: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0F));
        let mask_bit = if mask.is_some() { 0x80 } else { 0 };
        if payload.len() <= 125 {
            out.push(mask_bit | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if let Some(m) = mask {
            out.extend_from_slice(&m);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ m[i & 3]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    #[test]
    fn ws_frame_parser_handles_masked_unmasked_fragmented_and_truncated_frames() {
        let mut parser = WsFrameParser::new(WsDirection::Send, 8);
        let mask = [0x37, 0xFA, 0x21, 0x3D];
        let mut wire = encode_ws_frame(true, 1, b"hello", Some(mask));
        wire.extend_from_slice(&encode_ws_frame(true, 2, &[0xAB; 200], Some(mask)));

        // Feed byte-by-byte to exercise incremental parsing across every header/payload boundary.
        let mut frames = Vec::new();
        for b in &wire {
            frames.extend(parser.feed(&[*b]));
        }
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].opcode, 1);
        assert!(frames[0].fin);
        assert_eq!(frames[0].payload.as_ref(), b"hello");
        assert_eq!(frames[0].total_bytes, 5);
        assert!(!frames[0].truncated);

        assert_eq!(frames[1].opcode, 2);
        assert_eq!(frames[1].payload.as_ref(), &[0xAB; 8]);
        assert_eq!(frames[1].total_bytes, 200);
        assert!(frames[1].truncated);
    }
}
