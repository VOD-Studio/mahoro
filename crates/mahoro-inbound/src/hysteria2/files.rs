use std::collections::VecDeque;
use std::fmt::Write;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use futures_util::stream;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody};
use mahoro_transport::hysteria2::{MasqueradeBody, MasqueradeHandler};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tower_http::services::ServeFile;

const LINK_ESCAPE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/')
    .remove(b':')
    .remove(b'@')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b';')
    .remove(b'=');

pub fn file_masquerade(root: PathBuf) -> MasqueradeHandler {
    let root = Arc::new(root);
    Arc::new(move |request| {
        let root = root.clone();
        Box::pin(async move { serve_path(&root, request.map(drop)).await })
    })
}

async fn serve_path(root: &Path, request: Request<()>) -> Response<MasqueradeBody> {
    let head = request.method() == Method::HEAD;
    let Ok(path) = percent_decode_str(request.uri().path()).decode_utf8() else {
        return file_error(io::ErrorKind::NotFound.into(), head);
    };
    if path.ends_with("/index.html") {
        return redirect("./", request.uri().query());
    }
    let mut relative = PathBuf::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                relative.pop();
            }
            name => {
                let mut components = Path::new(name).components();
                if !matches!(components.next(), Some(Component::Normal(_)))
                    || components.next().is_some()
                {
                    return file_error(io::ErrorKind::NotFound.into(), head);
                }
                relative.push(name);
            }
        }
    }
    let mut filename = root.join(relative);
    let metadata = match fs::metadata(&filename).await {
        Ok(metadata) => metadata,
        Err(error) => return file_error(error, head),
    };
    if metadata.is_dir() {
        if !path.ends_with('/') {
            return redirect(
                &format!("{}/", last_component(&path)),
                request.uri().query(),
            );
        }
        let index = filename.join("index.html");
        match fs::metadata(&index).await {
            Ok(metadata) if metadata.is_file() => filename = index,
            Ok(metadata) if metadata.is_dir() => {
                return directory(&index, metadata.modified().ok(), &request).await;
            }
            _ => return directory(&filename, metadata.modified().ok(), &request).await,
        }
    } else if !metadata.is_file() {
        return file_error(io::ErrorKind::NotFound.into(), head);
    } else if path.ends_with('/') {
        return redirect(
            &format!("../{}", last_component(&path)),
            request.uri().query(),
        );
    }
    serve_file(&filename, request).await
}

fn last_component(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
}

async fn directory(
    path: &Path,
    modified: Option<SystemTime>,
    request: &Request<()>,
) -> Response<MasqueradeBody> {
    let head = request.method() == Method::HEAD;
    let mut builder = Response::builder();
    if let Some(modified) = modified {
        builder = builder.header(header::LAST_MODIFIED, httpdate::fmt_http_date(modified));
        if matches!(*request.method(), Method::GET | Method::HEAD)
            && let Some(since) = header_date(request.headers(), header::IF_MODIFIED_SINCE)
            && date_not_after(modified, since)
        {
            return builder
                .status(StatusCode::NOT_MODIFIED)
                .body(full(Bytes::new()))
                .unwrap();
        }
    }
    let mut entries = Vec::new();
    let mut files = match fs::read_dir(path).await {
        Ok(files) => files,
        Err(error) => return file_error(error, head),
    };
    loop {
        let entry = match files.next_entry().await {
            Ok(Some(entry)) => entry,
            Ok(None) => break,
            Err(_) => {
                return text(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Error reading directory\n",
                    head,
                );
            }
        };
        let mut name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type().await.is_ok_and(|kind| kind.is_dir()) {
            name.push('/');
        }
        entries.push(name);
    }
    entries.sort();
    let mut body = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
    );
    for name in entries {
        let link = utf8_percent_encode(&name, LINK_ESCAPE);
        let dot = if name.contains(':') { "./" } else { "" };
        writeln!(body, "<a href=\"{dot}{link}\">{}</a>", escape_html(&name)).unwrap();
    }
    body.push_str("</pre>\n");
    builder
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CONTENT_LENGTH, body.len())
        .body(full(if head {
            Bytes::new()
        } else {
            Bytes::from(body)
        }))
        .unwrap()
}

async fn serve_file(path: &Path, mut request: Request<()>) -> Response<MasqueradeBody> {
    let head = request.method() == Method::HEAD;
    let safe_method = matches!(*request.method(), Method::GET | Method::HEAD);
    let conditions = std::mem::take(request.headers_mut());
    if !safe_method {
        *request.method_mut() = Method::GET;
    }

    let mut base = match ServeFile::new(path).try_call(request).await {
        Ok(response) => response.map(BodyExt::boxed_unsync),
        Err(error) => return file_error(error, head),
    };
    if base.status() != StatusCode::OK {
        return base;
    }
    let headers = base.headers_mut();
    let modified = header_date(headers, header::LAST_MODIFIED);
    if let Some(status) = file_precondition(&conditions, modified, safe_method) {
        let mut response = empty(status);
        if let Some(modified) = headers.get(header::LAST_MODIFIED) {
            response
                .headers_mut()
                .insert(header::LAST_MODIFIED, modified.clone());
        }
        return response;
    }
    let size = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or_default();
    let mime = content_type(path, headers).await;
    headers.insert(header::CONTENT_TYPE, mime.clone());
    // The file server does not produce an ETag, so an If-Range validator must match Last-Modified.
    if safe_method
        && find_header(&conditions, header::IF_RANGE).is_some()
        && (modified.is_none() || header_date(&conditions, header::IF_RANGE) != modified)
    {
        return base;
    }
    let Some(header) = conditions.get(header::RANGE) else {
        return base;
    };
    let ranges = match parse_ranges(header.to_str().unwrap_or_default(), size) {
        Ok(ranges) if !ranges.is_empty() => ranges,
        Ok(_) => return base,
        Err(false) => return text(StatusCode::RANGE_NOT_SATISFIABLE, "invalid range\n", head),
        Err(true) => {
            if size == 0 {
                return base;
            }
            let mut failure = text(
                StatusCode::RANGE_NOT_SATISFIABLE,
                "invalid range: failed to overlap\n",
                head,
            );
            failure.headers_mut().insert(
                header::CONTENT_RANGE,
                format!("bytes */{size}").parse().unwrap(),
            );
            return failure;
        }
    };
    let file = match File::open(path).await {
        Ok(file) => file,
        Err(error) => return file_error(error, head),
    };
    let (mut parts, _) = base.into_parts();
    parts.status = StatusCode::PARTIAL_CONTENT;
    if let [span] = ranges.as_slice() {
        parts.headers.insert(
            header::CONTENT_RANGE,
            span.content_range(size).parse().unwrap(),
        );
        parts
            .headers
            .insert(header::CONTENT_LENGTH, span.len.into());
        let chunks = VecDeque::from([Chunk::File(*span)]);
        return Response::from_parts(
            parts,
            if head {
                full(Bytes::new())
            } else {
                file_body(file, chunks)
            },
        );
    }

    let mut random = [0; 30];
    if getrandom::fill(&mut random).is_err() {
        return text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "500 Internal Server Error\n",
            head,
        );
    }
    let mut boundary = String::with_capacity(60);
    for byte in random {
        write!(boundary, "{byte:02x}").unwrap();
    }
    let mut chunks = VecDeque::new();
    let mut length = 0;
    let mime = mime.to_str().expect("ASCII MIME type");
    for (index, span) in ranges.into_iter().enumerate() {
        let crlf = if index == 0 { "" } else { "\r\n" };
        let prefix = format!(
            "{crlf}--{boundary}\r\nContent-Range: {}\r\nContent-Type: {mime}\r\n\r\n",
            span.content_range(size)
        );
        length += prefix.len() as u64 + span.len;
        chunks.extend([Chunk::Bytes(Bytes::from(prefix)), Chunk::File(span)]);
    }
    let end = format!("\r\n--{boundary}--\r\n");
    length += end.len() as u64;
    chunks.push_back(Chunk::Bytes(Bytes::from(end)));
    parts.headers.insert(
        header::CONTENT_TYPE,
        format!("multipart/byteranges; boundary={boundary}")
            .parse()
            .unwrap(),
    );
    parts.headers.insert(header::CONTENT_LENGTH, length.into());
    Response::from_parts(
        parts,
        if head {
            full(Bytes::new())
        } else {
            file_body(file, chunks)
        },
    )
}

#[derive(Clone, Copy)]
struct Span {
    offset: u64,
    len: u64,
}

impl Span {
    fn content_range(self, size: u64) -> String {
        format!(
            "bytes {}-{}/{size}",
            self.offset,
            self.offset + self.len - 1
        )
    }
}

fn parse_ranges(header: &str, size: u64) -> Result<Vec<Span>, bool> {
    let ranges = header.strip_prefix("bytes=").ok_or(false)?;
    let mut spans = Vec::new();
    let mut sum = 0u64;
    let mut no_overlap = false;
    for entry in ranges
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let (start, end) = entry.split_once('-').ok_or(false)?;
        let (start, end) = (start.trim(), end.trim());
        let span = if start.is_empty() {
            let len = end.parse::<u64>().map_err(|_| false)?.min(size);
            if len == 0 {
                continue;
            }
            Span {
                offset: size - len,
                len,
            }
        } else {
            let offset = start.parse::<u64>().map_err(|_| false)?;
            if offset >= size {
                no_overlap = true;
                continue;
            }
            let cap = if end.is_empty() {
                size - 1
            } else {
                end.parse::<u64>().map_err(|_| false)?.min(size - 1)
            };
            let len = cap.checked_sub(offset).ok_or(false)? + 1;
            Span { offset, len }
        };
        sum = sum.saturating_add(span.len);
        spans.push(span);
    }
    if spans.is_empty() && no_overlap {
        return Err(true);
    }
    if sum > size {
        spans.clear();
    }
    Ok(spans)
}

enum Chunk {
    Bytes(Bytes),
    File(Span),
}

fn file_body(file: File, chunks: VecDeque<Chunk>) -> MasqueradeBody {
    let stream = stream::try_unfold((file, chunks), |(mut file, mut chunks)| async move {
        let Some(chunk) = chunks.pop_front() else {
            return Ok(None);
        };
        let data = match chunk {
            Chunk::Bytes(data) => data,
            Chunk::File(Span { offset, len }) => {
                file.seek(SeekFrom::Start(offset)).await?;
                let take = len.min(64 * 1024);
                let mut data = vec![0; take as usize];
                file.read_exact(&mut data).await?;
                if len > take {
                    chunks.push_front(Chunk::File(Span {
                        offset: offset + take,
                        len: len - take,
                    }));
                }
                Bytes::from(data)
            }
        };
        Ok(Some((http_body::Frame::data(data), (file, chunks))))
    });
    StreamBody::new(stream).boxed_unsync()
}

async fn content_type(path: &Path, headers: &HeaderMap) -> HeaderValue {
    let mime = headers
        .get(header::CONTENT_TYPE)
        .cloned()
        .unwrap_or(HeaderValue::from_static("application/octet-stream"));
    let value = mime.to_str().unwrap_or_default();
    if value.starts_with("text/") && !value.contains(';') {
        return format!("{value}; charset=utf-8").parse().unwrap();
    }
    if value == "application/octet-stream"
        && let Ok(mut file) = File::open(path).await
    {
        let mut bytes = [0; 512];
        if let Ok(len) = file.read(&mut bytes).await
            && bytes[..len]
                .iter()
                .all(|byte| !matches!(byte, 0..=8 | 11 | 14..=26 | 28..=31))
        {
            return HeaderValue::from_static("text/plain; charset=utf-8");
        }
    }
    mime
}

fn header_date(headers: &HeaderMap, name: header::HeaderName) -> Option<SystemTime> {
    httpdate::parse_http_date(headers.get(name)?.to_str().ok()?).ok()
}

fn date_not_after(modified: SystemTime, since: SystemTime) -> bool {
    modified
        .duration_since(since)
        .map_or(true, |delta| delta.as_secs() == 0)
}

fn find_header(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers
        .get(name)?
        .to_str()
        .ok()
        .filter(|value| !value.is_empty())
}

fn has_star(value: &str) -> bool {
    value.split(',').any(|tag| tag.trim() == "*")
}

fn file_precondition(
    headers: &HeaderMap,
    modified: Option<SystemTime>,
    safe_method: bool,
) -> Option<StatusCode> {
    let failed_match = match find_header(headers, header::IF_MATCH) {
        Some(value) => !has_star(value),
        None => modified
            .zip(header_date(headers, header::IF_UNMODIFIED_SINCE))
            .is_some_and(|(modified, since)| !date_not_after(modified, since)),
    };
    if failed_match {
        return Some(StatusCode::PRECONDITION_FAILED);
    }
    match find_header(headers, header::IF_NONE_MATCH) {
        Some(value) if has_star(value) => Some(if safe_method {
            StatusCode::NOT_MODIFIED
        } else {
            StatusCode::PRECONDITION_FAILED
        }),
        None if safe_method
            && modified
                .zip(header_date(headers, header::IF_MODIFIED_SINCE))
                .is_some_and(|(modified, since)| date_not_after(modified, since)) =>
        {
            Some(StatusCode::NOT_MODIFIED)
        }
        _ => None,
    }
}

fn escape_html(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for ch in input.chars() {
        output.push_str(match ch {
            '&' => "&amp;",
            '<' => "&lt;",
            '>' => "&gt;",
            '"' => "&#34;",
            '\'' => "&#39;",
            ch => {
                output.push(ch);
                continue;
            }
        });
    }
    output
}

fn redirect(location: &str, query: Option<&str>) -> Response<MasqueradeBody> {
    let location = match query.filter(|query| !query.is_empty()) {
        Some(query) => format!("{location}?{query}"),
        None => location.to_owned(),
    };
    Response::builder()
        .status(StatusCode::MOVED_PERMANENTLY)
        .header(header::LOCATION, location)
        .body(full(Bytes::new()))
        .unwrap_or_else(|_| empty(StatusCode::BAD_REQUEST))
}

fn file_error(error: io::Error, head: bool) -> Response<MasqueradeBody> {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            text(StatusCode::NOT_FOUND, "404 page not found\n", head)
        }
        io::ErrorKind::PermissionDenied => text(StatusCode::FORBIDDEN, "403 Forbidden\n", head),
        _ => text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "500 Internal Server Error\n",
            head,
        ),
    }
}

fn empty(status: StatusCode) -> Response<MasqueradeBody> {
    Response::builder()
        .status(status)
        .body(full(Bytes::new()))
        .unwrap()
}

fn text(status: StatusCode, message: &'static str, head: bool) -> Response<MasqueradeBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header("x-content-type-options", "nosniff")
        .header(header::CONTENT_LENGTH, message.len())
        .body(full(if head {
            Bytes::new()
        } else {
            Bytes::from_static(message.as_bytes())
        }))
        .unwrap()
}

fn full(bytes: Bytes) -> MasqueradeBody {
    Full::new(bytes)
        .map_err(|error| match error {})
        .boxed_unsync()
}
