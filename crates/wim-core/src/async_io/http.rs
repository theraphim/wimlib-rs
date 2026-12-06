use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, ETAG, HeaderName, HeaderValue, LOCATION, RANGE,
    USER_AGENT,
};
use http::{HeaderMap, Method, Request, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{Notify, Semaphore, SemaphorePermit};

use crate::error::{Result, WimError};
use crate::http_source::{
    HttpRangeOptions, HttpRangeStats, ParsedUrl, build_tls_client_config,
    parse_content_range_header,
};

use super::BoxFuture;
use super::source::AsyncReadAt;

const MAX_REDIRECTS: usize = 10;
const MAX_DRAIN_BYTES: usize = 256 * 1024;
const MAX_PROBE_BODY_BYTES: usize = 1024 * 1024;

type HttpClient = Client<HttpsConnector<HttpConnector>, Empty<Bytes>>;

/// Tuning options for [`AsyncHttpRangeSource`].
#[derive(Debug, Clone)]
pub struct AsyncHttpRangeOptions {
    /// Aligned read-ahead block size cached across small metadata/header/blob reads (`4 MiB`).
    pub block_size: usize,
    /// Maximum cached blocks in memory (`16` blocks x `4 MiB` = `64 MiB`). Set `0` to disable cache.
    pub max_cached_blocks: usize,
    /// Reads `>= direct_read_threshold` stream directly without populating the block cache (`4 MiB`).
    pub direct_read_threshold: usize,
    /// TCP/TLS connection timeout (`15s` by default).
    pub connect_timeout: Duration,
    /// Per-request timeout covering request dispatch and response body collection (`60s` by default).
    pub request_timeout: Duration,
    /// Retry attempts for transient network/timeout or 5xx/429 server responses (`4` by default).
    pub max_retries: usize,
    /// Maximum idle keep-alive connections retained per host (`32` by default).
    pub max_idle_conns: usize,
    /// Maximum simultaneous in-flight HTTP requests (`8` by default).
    pub max_concurrent_requests: usize,
    /// Preferred range prefetch concurrency advertised via [`AsyncReadAt::preferred_prefetch`] (`4`).
    pub prefetch_concurrency: usize,
    /// Use HTTP/2 prior knowledge (h2c on plain HTTP or H2-only) (`false` by default).
    pub http2_prior_knowledge: bool,
    /// Extra HTTP headers attached to every request (e.g. `Authorization`).
    pub headers: Vec<(String, String)>,
    /// Skip TLS certificate & hostname verification (`false` by default).
    pub insecure_skip_verify: bool,
    /// `User-Agent` header value sent on every request.
    pub user_agent: String,
}

impl Default for AsyncHttpRangeOptions {
    fn default() -> Self {
        Self {
            block_size: 4 * 1024 * 1024,
            max_cached_blocks: 16,
            direct_read_threshold: 4 * 1024 * 1024,
            connect_timeout: Duration::from_secs(15),
            request_timeout: Duration::from_secs(60),
            max_retries: 4,
            max_idle_conns: 32,
            max_concurrent_requests: 8,
            prefetch_concurrency: 4,
            http2_prior_knowledge: false,
            headers: Vec::new(),
            insecure_skip_verify: false,
            user_agent: "wimlib-rs/0.1".to_string(),
        }
    }
}

impl From<HttpRangeOptions> for AsyncHttpRangeOptions {
    fn from(opts: HttpRangeOptions) -> Self {
        Self {
            block_size: opts.block_size,
            max_cached_blocks: opts.max_cached_blocks,
            direct_read_threshold: opts.direct_read_threshold,
            connect_timeout: opts.connect_timeout,
            request_timeout: opts.read_timeout,
            max_retries: opts.max_retries,
            max_idle_conns: opts.max_idle_conns,
            headers: opts.headers,
            insecure_skip_verify: opts.insecure_skip_verify,
            user_agent: opts.user_agent,
            ..Self::default()
        }
    }
}

struct CacheInner {
    max_blocks: usize,
    blocks: HashMap<u64, Bytes>,
    lru: VecDeque<u64>,
    in_flight: HashMap<u64, Arc<Notify>>,
}

struct AsyncBlockCache {
    inner: Mutex<CacheInner>,
}

enum CacheStep {
    Hit(Bytes),
    Wait(Pin<Box<OwnedNotified>>),
    Leader(Arc<Notify>),
}

struct InFlightGuard<'a> {
    cache: &'a AsyncBlockCache,
    block_idx: u64,
    notify: Arc<Notify>,
    active: bool,
}

impl InFlightGuard<'_> {
    fn finish(&mut self, bytes: Bytes) {
        {
            let mut g = self.cache.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.in_flight.remove(&self.block_idx);
            if g.max_blocks > 0 {
                g.blocks.insert(self.block_idx, bytes);
                touch_lru(&mut g.lru, self.block_idx);
                while g.blocks.len() > g.max_blocks
                    && let Some(evict) = g.lru.pop_front()
                {
                    g.blocks.remove(&evict);
                }
            }
        }
        self.active = false;
        self.notify.notify_waiters();
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            {
                let mut g = self.cache.inner.lock().unwrap_or_else(|p| p.into_inner());
                g.in_flight.remove(&self.block_idx);
            }
            self.notify.notify_waiters();
        }
    }
}

fn touch_lru(lru: &mut VecDeque<u64>, block_idx: u64) {
    if let Some(pos) = lru.iter().position(|&b| b == block_idx) {
        lru.remove(pos);
    }
    lru.push_back(block_idx);
}

impl AsyncBlockCache {
    fn new(max_blocks: usize) -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                max_blocks,
                blocks: HashMap::new(),
                lru: VecDeque::new(),
                in_flight: HashMap::new(),
            }),
        }
    }

    /// Runs cache lookup/registration synchronously so the `MutexGuard` never enters an async frame.
    fn step(&self, block_idx: u64, hits: &AtomicU64) -> CacheStep {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(bytes) = g.blocks.get(&block_idx).cloned() {
            touch_lru(&mut g.lru, block_idx);
            hits.fetch_add(1, Ordering::Relaxed);
            return CacheStep::Hit(bytes);
        }
        if let Some(notify) = g.in_flight.get(&block_idx) {
            // Enable waiter before releasing the mutex to guarantee zero missed wakeups.
            let mut notified = Box::pin(Arc::clone(notify).notified_owned());
            let _ = notified.as_mut().enable();
            return CacheStep::Wait(notified);
        }
        let notify = Arc::new(Notify::new());
        g.in_flight.insert(block_idx, Arc::clone(&notify));
        CacheStep::Leader(notify)
    }

    async fn get_or_fetch<F, Fut>(
        &self,
        block_idx: u64,
        hits: &AtomicU64,
        misses: &AtomicU64,
        fetch: F,
    ) -> Result<Bytes>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Bytes>>,
    {
        let notify = loop {
            match self.step(block_idx, hits) {
                CacheStep::Hit(bytes) => return Ok(bytes),
                CacheStep::Wait(notified) => {
                    notified.await;
                }
                CacheStep::Leader(notify) => break notify,
            }
        };

        misses.fetch_add(1, Ordering::Relaxed);
        let mut guard = InFlightGuard {
            cache: self,
            block_idx,
            notify,
            active: true,
        };

        let bytes = fetch().await?;
        guard.finish(bytes.clone());
        Ok(bytes)
    }
}

struct ResponseHeaders {
    accept_bytes: bool,
    accept_none: bool,
    content_length: Option<u64>,
    content_range: Option<String>,
    etag: Option<String>,
    location: Option<String>,
}

enum RangeOutcome {
    Ok(Bytes),
    Redirect(String),
    Retryable {
        err: Option<WimError>,
        status: Option<u16>,
    },
    Fatal(WimError),
}

enum ProbeOutcome {
    Response {
        status: StatusCode,
        headers: ResponseHeaders,
        bytes_read: usize,
    },
    Redirect(String),
    Retryable {
        err: Option<WimError>,
        status: Option<u16>,
    },
    Fatal(WimError),
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 429 | 500 | 502 | 503 | 504)
}

fn extract_headers(headers: &HeaderMap) -> ResponseHeaders {
    let mut accept_bytes = false;
    let mut accept_none = false;
    for val in headers.get_all(ACCEPT_RANGES) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let tok = token.trim();
                if tok.eq_ignore_ascii_case("bytes") {
                    accept_bytes = true;
                } else if tok.eq_ignore_ascii_case("none") {
                    accept_none = true;
                }
            }
        }
    }

    let content_length = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok());

    let content_range = headers
        .get(CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let etag = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());

    let location = headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    ResponseHeaders {
        accept_bytes,
        accept_none,
        content_length,
        content_range,
        etag,
        location,
    }
}

async fn drain_body(mut body: Incoming, max_bytes: usize) {
    let mut drained = 0usize;
    while let Some(frame_res) = body.frame().await {
        let Ok(frame) = frame_res else {
            break;
        };
        if let Some(data) = frame.data_ref() {
            drained = drained.saturating_add(data.len());
            if drained > max_bytes {
                break;
            }
        }
    }
}

/// Asynchronous random-access [`AsyncReadAt`] source backed by HTTP/2 & HTTP/1.1 `Range` requests
/// and a cancellation-safe single-flight LRU block cache.
pub struct AsyncHttpRangeSource {
    initial_url: ParsedUrl,
    resolved_url: Mutex<ParsedUrl>,
    len: u64,
    etag: Option<String>,
    options: AsyncHttpRangeOptions,
    client: HttpClient,
    semaphore: Semaphore,
    cache: AsyncBlockCache,
    http_requests: AtomicU64,
    http_bytes_fetched: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    retries: AtomicU64,
    http2_responses: AtomicU64,
}

impl AsyncHttpRangeSource {
    /// Opens an asynchronous HTTP/HTTPS Range source with default options.
    pub async fn open(url: &str) -> Result<Self> {
        Self::open_with(url, AsyncHttpRangeOptions::default()).await
    }

    /// Opens an asynchronous HTTP/HTTPS Range source with custom options, validating Range support.
    pub async fn open_with(url: &str, options: AsyncHttpRangeOptions) -> Result<Self> {
        if options.block_size == 0 {
            return Err(WimError::Apply("http block_size must be > 0".into()));
        }
        for (k, v) in &options.headers {
            if k.contains(['\r', '\n', '\0']) || v.contains(['\r', '\n', '\0']) {
                return Err(WimError::InvalidPath("control char in HTTP header".into()));
            }
            HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                WimError::InvalidPath(format!("invalid HTTP header name \"{k}\": {e}"))
            })?;
            HeaderValue::from_str(v).map_err(|e| {
                WimError::InvalidPath(format!("invalid HTTP header value for \"{k}\": {e}"))
            })?;
        }
        if options.user_agent.contains(['\r', '\n', '\0']) {
            return Err(WimError::InvalidPath("control char in User-Agent".into()));
        }
        HeaderValue::from_str(&options.user_agent)
            .map_err(|e| WimError::InvalidPath(format!("invalid User-Agent header: {e}")))?;

        let initial_url = ParsedUrl::parse(url)?;
        let tls_config = build_tls_client_config(options.insecure_skip_verify)?;

        let mut http_conn = HttpConnector::new();
        http_conn.enforce_http(false);
        http_conn.set_connect_timeout(Some(options.connect_timeout));
        http_conn.set_nodelay(true);
        http_conn.set_keepalive(Some(Duration::from_secs(30)));

        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_or_http()
            .enable_all_versions()
            .wrap_connector(http_conn);

        let client: HttpClient = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(options.max_idle_conns)
            .http2_adaptive_window(true)
            .http2_initial_stream_window_size(4 * 1024 * 1024_u32)
            .http2_initial_connection_window_size(16 * 1024 * 1024_u32)
            .http2_only(options.http2_prior_knowledge)
            .build(connector);

        let semaphore = Semaphore::new(options.max_concurrent_requests.max(1));
        let cache = AsyncBlockCache::new(options.max_cached_blocks);

        let mut src = Self {
            initial_url: initial_url.clone(),
            resolved_url: Mutex::new(initial_url),
            len: 0,
            etag: None,
            options,
            client,
            semaphore,
            cache,
            http_requests: AtomicU64::new(0),
            http_bytes_fetched: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            retries: AtomicU64::new(0),
            http2_responses: AtomicU64::new(0),
        };

        let (resolved, len, etag) = src.probe_endpoint().await?;
        src.set_probed_state(resolved);
        src.len = len;
        src.etag = etag;
        Ok(src)
    }

    /// Returns snapshot metrics for HTTP requests, bytes fetched, cache hits/misses, and retries.
    pub fn stats(&self) -> HttpRangeStats {
        HttpRangeStats {
            http_requests: self.http_requests.load(Ordering::Relaxed),
            http_bytes_fetched: self.http_bytes_fetched.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            retries: self.retries.load(Ordering::Relaxed),
        }
    }

    /// Returns the number of HTTP/2 responses observed by this source.
    pub fn http2_responses(&self) -> u64 {
        self.http2_responses.load(Ordering::Relaxed)
    }

    fn set_probed_state(&self, resolved: ParsedUrl) {
        *self
            .resolved_url
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = resolved;
    }

    fn snapshot_target(&self) -> ParsedUrl {
        self.resolved_url
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn effective_headers(&self, target: &ParsedUrl) -> Vec<(String, String)> {
        if self.initial_url.same_origin(target) {
            return self.options.headers.clone();
        }
        self.options
            .headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
            .cloned()
            .collect()
    }

    fn record_response_metrics(&self, version: Version) {
        self.http_requests.fetch_add(1, Ordering::Relaxed);
        if version == Version::HTTP_2 {
            self.http2_responses.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn acquire_permit(&self) -> Result<SemaphorePermit<'_>> {
        self.semaphore
            .acquire()
            .await
            .map_err(|_| WimError::Io(io::Error::other("HTTP request semaphore closed")))
    }

    fn build_request(
        &self,
        method: Method,
        target: &ParsedUrl,
        range: Option<(u64, u64)>,
    ) -> Result<Request<Empty<Bytes>>> {
        let uri: Uri = target
            .to_uri_string()
            .parse()
            .map_err(|e| WimError::InvalidPath(format!("invalid HTTP URI: {e}")))?;

        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(USER_AGENT, &self.options.user_agent)
            .body(Empty::<Bytes>::new())
            .map_err(|e| WimError::Apply(format!("failed to build HTTP request: {e}")))?;

        let hdrs = req.headers_mut();
        for (k, v) in self.effective_headers(target) {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                WimError::InvalidPath(format!("invalid HTTP header name \"{k}\": {e}"))
            })?;
            let val = HeaderValue::from_str(&v).map_err(|e| {
                WimError::InvalidPath(format!("invalid HTTP header value for \"{k}\": {e}"))
            })?;
            if name == USER_AGENT {
                hdrs.insert(name, val);
            } else {
                hdrs.append(name, val);
            }
        }
        if let Some((start, end_inclusive)) = range {
            let val = HeaderValue::from_str(&format!("bytes={start}-{end_inclusive}"))
                .map_err(|e| WimError::Apply(format!("invalid Range header: {e}")))?;
            hdrs.insert(RANGE, val);
        }

        Ok(req)
    }

    async fn probe_endpoint(&self) -> Result<(ParsedUrl, u64, Option<String>)> {
        let mut cur = self.initial_url.clone();
        let (head_status, head_hdrs) = self
            .probe_request_with_redirects(Method::HEAD, &mut cur, None)
            .await?;

        if head_status.is_success()
            && !head_hdrs.accept_none
            && head_hdrs.accept_bytes
            && let Some(len) = head_hdrs.content_length
        {
            return Ok((cur, len, head_hdrs.etag));
        }

        if head_status == StatusCode::METHOD_NOT_ALLOWED
            || head_status == StatusCode::NOT_IMPLEMENTED
            || head_status.is_success()
        {
            if head_hdrs.accept_none {
                return Err(WimError::UnsupportedFeature(
                    "HTTP server returned Accept-Ranges: none".into(),
                ));
            }
            let (get_status, get_hdrs) = self
                .probe_request_with_redirects(Method::GET, &mut cur, Some((0, 0)))
                .await?;
            if get_status != StatusCode::PARTIAL_CONTENT {
                return Err(WimError::UnsupportedFeature(format!(
                    "HTTP server does not support Range requests (probe status {})",
                    get_status.as_u16()
                )));
            }
            if get_hdrs.accept_none {
                return Err(WimError::UnsupportedFeature(
                    "HTTP server returned Accept-Ranges: none".into(),
                ));
            }
            let len = get_hdrs
                .content_range
                .as_deref()
                .and_then(parse_content_range_header)
                .map(|(_, _, total)| total)
                .ok_or_else(|| {
                    WimError::Apply("HTTP 206 probe missing total size in Content-Range".into())
                })?;
            return Ok((cur, len, get_hdrs.etag.or(head_hdrs.etag)));
        }

        Err(WimError::Apply(format!(
            "HTTP HEAD failed with status {}",
            head_status.as_u16()
        )))
    }

    async fn wait_for_retry(&self, attempt: &mut usize) -> bool {
        if *attempt < self.options.max_retries {
            self.retries.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(100u64 << (*attempt).min(5))).await;
            *attempt += 1;
            true
        } else {
            false
        }
    }

    async fn probe_request_with_redirects(
        &self,
        method: Method,
        cur: &mut ParsedUrl,
        range: Option<(u64, u64)>,
    ) -> Result<(StatusCode, ResponseHeaders)> {
        let read_probe_body = method == Method::GET && range == Some((0, 0));
        for _hop in 0..=MAX_REDIRECTS {
            let mut attempt = 0usize;
            loop {
                let req = self.build_request(method.clone(), cur, range)?;
                let permit = self.acquire_permit().await?;
                let attempt_res = tokio::time::timeout(
                    self.options.request_timeout,
                    self.send_and_collect_probe(req, read_probe_body),
                )
                .await;
                drop(permit);

                match attempt_res {
                    Ok(ProbeOutcome::Response {
                        status,
                        headers,
                        bytes_read,
                    }) => {
                        if bytes_read > 0 {
                            self.http_bytes_fetched
                                .fetch_add(bytes_read as u64, Ordering::Relaxed);
                        }
                        return Ok((status, headers));
                    }
                    Ok(ProbeOutcome::Redirect(loc)) => {
                        *cur = cur.resolve_location(&loc)?;
                        break;
                    }
                    Ok(ProbeOutcome::Retryable { err, status }) => {
                        if self.wait_for_retry(&mut attempt).await {
                            continue;
                        }
                        return match status {
                            Some(code) => Err(WimError::Apply(format!(
                                "HTTP {} probe failed with status {code}",
                                method.as_str()
                            ))),
                            None => Err(err.unwrap_or_else(|| {
                                WimError::Io(io::Error::other("HTTP probe failed"))
                            })),
                        };
                    }
                    Ok(ProbeOutcome::Fatal(err)) => return Err(err),
                    Err(_elapsed) => {
                        if self.wait_for_retry(&mut attempt).await {
                            continue;
                        }
                        return Err(WimError::Io(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "HTTP probe timed out after {:?}",
                                self.options.request_timeout
                            ),
                        )));
                    }
                }
            }
        }

        Err(WimError::Apply(
            "exceeded maximum HTTP redirects (10)".into(),
        ))
    }

    async fn send_and_collect_probe(
        &self,
        req: Request<Empty<Bytes>>,
        read_probe_body: bool,
    ) -> ProbeOutcome {
        let resp = match self.client.request(req).await {
            Ok(r) => r,
            Err(e) => {
                return ProbeOutcome::Retryable {
                    err: Some(WimError::Io(io::Error::other(format!(
                        "HTTP probe failed: {e}"
                    )))),
                    status: None,
                };
            }
        };

        self.record_response_metrics(resp.version());
        let status = resp.status();
        let hdrs = extract_headers(resp.headers());

        if is_redirect_status(status) {
            drain_body(resp.into_body(), MAX_DRAIN_BYTES).await;
            return match hdrs.location {
                Some(loc) => ProbeOutcome::Redirect(loc),
                None => ProbeOutcome::Fatal(WimError::Apply(format!(
                    "HTTP {} redirect missing Location header",
                    status.as_u16()
                ))),
            };
        }

        if is_retryable_status(status) {
            drain_body(resp.into_body(), MAX_DRAIN_BYTES).await;
            return ProbeOutcome::Retryable {
                err: None,
                status: Some(status.as_u16()),
            };
        }

        if read_probe_body && status == StatusCode::PARTIAL_CONTENT {
            let mut body = resp.into_body();
            let mut read_len = 0usize;
            while let Some(frame_res) = body.frame().await {
                let frame = match frame_res {
                    Ok(f) => f,
                    Err(e) => {
                        return ProbeOutcome::Retryable {
                            err: Some(WimError::Io(io::Error::other(format!(
                                "HTTP probe body error: {e}"
                            )))),
                            status: None,
                        };
                    }
                };
                if let Some(data) = frame.data_ref() {
                    let Some(next_len) = read_len.checked_add(data.len()) else {
                        return ProbeOutcome::Fatal(WimError::UnexpectedEof);
                    };
                    read_len = next_len;
                    if read_len > MAX_PROBE_BODY_BYTES {
                        return ProbeOutcome::Fatal(WimError::Apply(
                            "HTTP 206 probe body exceeded maximum size".into(),
                        ));
                    }
                }
            }
            if let Some(cl) = hdrs.content_length
                && (read_len as u64) != cl
            {
                return ProbeOutcome::Retryable {
                    err: Some(WimError::UnexpectedEof),
                    status: None,
                };
            }
            return ProbeOutcome::Response {
                status,
                headers: hdrs,
                bytes_read: read_len,
            };
        }

        drain_body(resp.into_body(), MAX_DRAIN_BYTES).await;
        ProbeOutcome::Response {
            status,
            headers: hdrs,
            bytes_read: 0,
        }
    }

    async fn fetch_range(&self, start: u64, end_inclusive: u64) -> Result<Bytes> {
        let expected_len_u64 = end_inclusive
            .checked_sub(start)
            .and_then(|d| d.checked_add(1))
            .ok_or(WimError::UnexpectedEof)?;
        let expected_len =
            usize::try_from(expected_len_u64).map_err(|_| WimError::UnexpectedEof)?;

        let mut cur_url = self.snapshot_target();
        let mut attempt = 0usize;
        let mut redirects = 0usize;

        loop {
            let req = self.build_request(Method::GET, &cur_url, Some((start, end_inclusive)))?;
            let permit = self.acquire_permit().await?;
            let attempt_res = tokio::time::timeout(
                self.options.request_timeout,
                self.send_and_collect_range(req, start, end_inclusive, expected_len),
            )
            .await;
            drop(permit);

            match attempt_res {
                Ok(RangeOutcome::Ok(bytes)) => {
                    self.http_bytes_fetched
                        .fetch_add(expected_len as u64, Ordering::Relaxed);
                    return Ok(bytes);
                }
                Ok(RangeOutcome::Redirect(location)) => {
                    if redirects >= MAX_REDIRECTS {
                        return Err(WimError::Apply(
                            "exceeded maximum HTTP redirects (10)".into(),
                        ));
                    }
                    redirects += 1;
                    cur_url = cur_url.resolve_location(&location)?;
                    self.set_probed_state(cur_url.clone());
                }
                Ok(RangeOutcome::Retryable { err, status }) => {
                    if self.wait_for_retry(&mut attempt).await {
                        continue;
                    }
                    return match status {
                        Some(code) => Err(WimError::Apply(format!(
                            "HTTP Range request bytes={start}-{end_inclusive} failed with status {code}"
                        ))),
                        None => Err(err.unwrap_or_else(|| {
                            WimError::Io(io::Error::other("HTTP Range request failed"))
                        })),
                    };
                }
                Ok(RangeOutcome::Fatal(err)) => return Err(err),
                Err(_elapsed) => {
                    if self.wait_for_retry(&mut attempt).await {
                        continue;
                    }
                    return Err(WimError::Io(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "HTTP Range request bytes={start}-{end_inclusive} timed out after {:?}",
                            self.options.request_timeout
                        ),
                    )));
                }
            }
        }
    }

    async fn send_and_collect_range(
        &self,
        req: Request<Empty<Bytes>>,
        start: u64,
        end_inclusive: u64,
        expected_len: usize,
    ) -> RangeOutcome {
        let resp = match self.client.request(req).await {
            Ok(r) => r,
            Err(e) => {
                return RangeOutcome::Retryable {
                    err: Some(WimError::Io(io::Error::other(format!(
                        "HTTP request failed: {e}"
                    )))),
                    status: None,
                };
            }
        };

        self.record_response_metrics(resp.version());
        let status = resp.status();
        let hdrs = extract_headers(resp.headers());

        if is_redirect_status(status) {
            drain_body(resp.into_body(), MAX_DRAIN_BYTES).await;
            return match hdrs.location {
                Some(loc) => RangeOutcome::Redirect(loc),
                None => RangeOutcome::Fatal(WimError::Apply(format!(
                    "HTTP {} redirect missing Location",
                    status.as_u16()
                ))),
            };
        }

        if is_retryable_status(status) {
            drain_body(resp.into_body(), MAX_DRAIN_BYTES).await;
            return RangeOutcome::Retryable {
                err: None,
                status: Some(status.as_u16()),
            };
        }

        if status == StatusCode::OK {
            return RangeOutcome::Fatal(WimError::UnsupportedFeature(
                "HTTP server returned 200 OK instead of 206 Partial Content for Range read".into(),
            ));
        }

        if status != StatusCode::PARTIAL_CONTENT {
            return RangeOutcome::Fatal(WimError::Apply(format!(
                "HTTP Range request bytes={start}-{end_inclusive} failed with status {}",
                status.as_u16()
            )));
        }

        if let Some(cr_raw) = hdrs.content_range.as_deref() {
            let Some((cr_start, cr_end, cr_total)) = parse_content_range_header(cr_raw) else {
                return RangeOutcome::Fatal(WimError::Apply(format!(
                    "invalid Content-Range header \"{cr_raw}\" for bytes={start}-{end_inclusive}"
                )));
            };
            if cr_start != start || cr_end != end_inclusive || cr_total != self.len {
                return RangeOutcome::Fatal(WimError::Apply(format!(
                    "unexpected Content-Range \"{cr_raw}\" (expected bytes {start}-{end_inclusive}/{})",
                    self.len
                )));
            }
        }

        if let (Some(exp), Some(actual)) = (self.etag.as_deref(), hdrs.etag.as_deref())
            && exp != actual
        {
            return RangeOutcome::Fatal(WimError::Apply(format!(
                "remote WIM ETag changed mid-stream ({exp} -> {actual})"
            )));
        }

        if let Some(cl) = hdrs.content_length
            && cl != expected_len as u64
        {
            return RangeOutcome::Fatal(WimError::Io(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Content-Length {cl} != expected range len {expected_len}"),
            )));
        }

        let mut body = resp.into_body();
        let mut buf = Vec::with_capacity(expected_len);
        while let Some(frame_res) = body.frame().await {
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    return RangeOutcome::Retryable {
                        err: Some(WimError::Io(io::Error::other(format!(
                            "HTTP body read error: {e}"
                        )))),
                        status: None,
                    };
                }
            };
            if let Some(data) = frame.data_ref() {
                let Some(next_len) = buf.len().checked_add(data.len()) else {
                    return RangeOutcome::Fatal(WimError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP range body length overflow",
                    )));
                };
                if next_len > expected_len {
                    return RangeOutcome::Fatal(WimError::Io(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("HTTP range body exceeded expected {expected_len} bytes"),
                    )));
                }
                buf.extend_from_slice(data);
            }
        }

        if buf.len() != expected_len {
            return RangeOutcome::Retryable {
                err: Some(WimError::UnexpectedEof),
                status: None,
            };
        }

        RangeOutcome::Ok(Bytes::from(buf))
    }
}

impl AsyncReadAt for AsyncHttpRangeSource {
    fn read_range_at<'a>(&'a self, offset: u64, len: usize) -> BoxFuture<'a, Result<Bytes>> {
        Box::pin(async move {
            if len == 0 {
                return if offset <= self.len {
                    Ok(Bytes::new())
                } else {
                    Err(WimError::UnexpectedEof)
                };
            }
            let end = offset
                .checked_add(len as u64)
                .ok_or(WimError::UnexpectedEof)?;
            if end > self.len {
                return Err(WimError::UnexpectedEof);
            }

            if self.options.max_cached_blocks == 0 || len >= self.options.direct_read_threshold {
                return self.fetch_range(offset, end - 1).await;
            }

            let bs = self.options.block_size as u64;
            let first_block = offset / bs;
            let last_block = (end - 1) / bs;

            if first_block == last_block {
                let block_start = first_block * bs;
                let block_end = (block_start + bs).min(self.len);
                let block = self
                    .cache
                    .get_or_fetch(first_block, &self.cache_hits, &self.cache_misses, || {
                        self.fetch_range(block_start, block_end - 1)
                    })
                    .await?;
                let in_off = (offset - block_start) as usize;
                let slice_end = in_off.checked_add(len).ok_or(WimError::UnexpectedEof)?;
                if slice_end > block.len() {
                    return Err(WimError::UnexpectedEof);
                }
                return Ok(block.slice(in_off..slice_end));
            }

            let mut out = Vec::with_capacity(len);
            let mut pos = offset;
            let mut remaining = len;
            while remaining > 0 {
                let block_idx = pos / bs;
                let block_start = block_idx * bs;
                let block_end = (block_start + bs).min(self.len);
                let block = self
                    .cache
                    .get_or_fetch(block_idx, &self.cache_hits, &self.cache_misses, || {
                        self.fetch_range(block_start, block_end - 1)
                    })
                    .await?;
                let in_off = (pos - block_start) as usize;
                if in_off >= block.len() {
                    return Err(WimError::UnexpectedEof);
                }
                let take = remaining.min(block.len() - in_off);
                out.extend_from_slice(&block[in_off..in_off + take]);
                pos += take as u64;
                remaining -= take;
            }
            Ok(Bytes::from(out))
        })
    }

    fn len(&self) -> u64 {
        self.len
    }

    fn preferred_prefetch(&self) -> usize {
        self.options.prefetch_concurrency.max(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn read_http_head(stream: &mut tokio::net::TcpStream) {
        let mut buf = [0u8; 1024];
        let mut total = Vec::new();
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    total.extend_from_slice(&buf[..n]);
                    if total.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
            }
        }
    }

    async fn spawn_raw_sequence_server<F, Fut>(handler: F) -> (u16, Arc<AtomicUsize>)
    where
        F: Fn(usize, tokio::net::TcpStream) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let count = Arc::new(AtomicUsize::new(0));
        let count_bg = Arc::clone(&count);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let idx = count_bg.fetch_add(1, Ordering::SeqCst);
                let fut = handler(idx, stream);
                tokio::spawn(fut);
            }
        });
        (port, count)
    }

    #[tokio::test]
    async fn probe_retries_on_transport_reset() {
        let (port, count) = spawn_raw_sequence_server(|idx, mut stream| async move {
            if idx < 2 {
                drop(stream);
                return;
            }
            read_http_head(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n",
                )
                .await;
        })
        .await;

        let opts = AsyncHttpRangeOptions {
            max_retries: 3,
            request_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let src = AsyncHttpRangeSource::open_with(&format!("http://127.0.0.1:{port}/boot.wim"), opts)
            .await
            .unwrap();
        assert_eq!(src.len(), 1024);
        assert_eq!(src.stats().retries, 2);
        assert_eq!(count.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn probe_retries_on_timeout() {
        let (port, count) = spawn_raw_sequence_server(|idx, mut stream| async move {
            read_http_head(&mut stream).await;
            if idx == 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
                return;
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 512\r\nConnection: close\r\n\r\n",
                )
                .await;
        })
        .await;

        let opts = AsyncHttpRangeOptions {
            max_retries: 2,
            request_timeout: Duration::from_millis(60),
            ..Default::default()
        };
        let src = AsyncHttpRangeSource::open_with(&format!("http://127.0.0.1:{port}/boot.wim"), opts)
            .await
            .unwrap();
        assert_eq!(src.len(), 512);
        assert_eq!(src.stats().retries, 1);
        assert_eq!(count.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn probe_retries_503_and_get_body_error_but_not_404_or_501() {
        // 503 twice -> 501 (immediate fallback, no retries) -> 206 truncated body -> 206 valid body.
        let (port, count) = spawn_raw_sequence_server(|idx, mut stream| async move {
            read_http_head(&mut stream).await;
            let resp: &[u8] = match idx {
                0 | 1 => b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                2 => b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                3 => b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-0/2048\r\nContent-Length: 1\r\nConnection: close\r\n\r\n",
                _ => b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-0/2048\r\nContent-Length: 1\r\nConnection: close\r\n\r\nZ",
            };
            let _ = stream.write_all(resp).await;
        })
        .await;

        let opts = AsyncHttpRangeOptions {
            max_retries: 4,
            request_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let src = AsyncHttpRangeSource::open_with(&format!("http://127.0.0.1:{port}/boot.wim"), opts)
            .await
            .unwrap();
        assert_eq!(src.len(), 2048);
        assert_eq!(src.stats().retries, 3);
        assert_eq!(count.load(Ordering::SeqCst), 5);

        // 404 must fail immediately without retrying.
        let (port_404, count_404) = spawn_raw_sequence_server(|_idx, mut stream| async move {
            read_http_head(&mut stream).await;
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
        })
        .await;
        let opts_404 = AsyncHttpRangeOptions {
            max_retries: 4,
            request_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let err = AsyncHttpRangeSource::open_with(
            &format!("http://127.0.0.1:{port_404}/missing.wim"),
            opts_404,
        )
        .await
        .err()
        .expect("404 should fail");
        assert!(matches!(err, WimError::Apply(_)), "unexpected err: {err:?}");
        assert_eq!(count_404.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn probe_retries_per_hop_after_redirect_and_errors_when_exhausted() {
        // Hop 0: reset once -> 302 redirect. Hop 1: reset twice -> 200 OK.
        let (port, count) = spawn_raw_sequence_server(|idx, mut stream| async move {
            match idx {
                0 | 2 | 3 => drop(stream),
                1 => {
                    read_http_head(&mut stream).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: /final.wim\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
                _ => {
                    read_http_head(&mut stream).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nAccept-Ranges: bytes\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        })
        .await;

        let opts = AsyncHttpRangeOptions {
            max_retries: 2,
            request_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let src = AsyncHttpRangeSource::open_with(&format!("http://127.0.0.1:{port}/boot.wim"), opts)
            .await
            .unwrap();
        assert_eq!(src.len(), 4096);
        assert_eq!(src.stats().retries, 3);
        assert_eq!(count.load(Ordering::SeqCst), 5);

        // Exhausting max_retries fails with Io error after max_retries + 1 attempts.
        let (port_fail, count_fail) = spawn_raw_sequence_server(|_idx, stream| async move {
            drop(stream);
        })
        .await;
        let opts_fail = AsyncHttpRangeOptions {
            max_retries: 2,
            request_timeout: Duration::from_secs(2),
            ..Default::default()
        };
        let err = AsyncHttpRangeSource::open_with(
            &format!("http://127.0.0.1:{port_fail}/dead.wim"),
            opts_fail,
        )
        .await
        .err()
        .expect("exhausted retries should fail");
        assert!(matches!(err, WimError::Io(_)), "unexpected err: {err:?}");
        assert_eq!(count_fail.load(Ordering::SeqCst), 3);
    }
}
