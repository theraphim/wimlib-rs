use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
#[cfg(feature = "https")]
use std::sync::OnceLock;
use std::time::Duration;

#[cfg(feature = "https")]
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
#[cfg(feature = "https")]
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore,
    SignatureScheme, StreamOwned,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
};

use crate::error::{Result, WimError};
use crate::source::ReadAt;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 10;

/// Tuning options for [`HttpRangeSource`].
#[derive(Debug, Clone)]
pub struct HttpRangeOptions {
    /// Aligned read-ahead block size cached across small metadata/header/blob reads (`4 MiB`).
    pub block_size: usize,
    /// Maximum cached blocks in memory (`16` blocks x `4 MiB` = `64 MiB`). Set `0` to disable cache.
    pub max_cached_blocks: usize,
    /// Reads `>= direct_read_threshold` stream directly into the caller's buffer (`4 MiB`).
    pub direct_read_threshold: usize,
    /// TCP connection timeout (`15s` by default).
    pub connect_timeout: Duration,
    /// Socket read/write timeout (`60s` by default).
    pub read_timeout: Duration,
    /// Retry attempts for transient I/O or 5xx/429 server responses (`4` by default).
    pub max_retries: usize,
    /// Maximum idle keep-alive connections retained in the pool (`32` by default).
    pub max_idle_conns: usize,
    /// Extra HTTP headers attached to every request (e.g. `Authorization`).
    pub headers: Vec<(String, String)>,
    /// Skip TLS certificate & hostname verification (`false` by default).
    pub insecure_skip_verify: bool,
    /// `User-Agent` header value sent on every request.
    pub user_agent: String,
}

impl Default for HttpRangeOptions {
    fn default() -> Self {
        Self {
            block_size: 4 * 1024 * 1024,
            max_cached_blocks: 16,
            direct_read_threshold: 4 * 1024 * 1024,
            connect_timeout: Duration::from_secs(15),
            read_timeout: Duration::from_secs(60),
            max_retries: 4,
            max_idle_conns: 32,
            headers: Vec::new(),
            insecure_skip_verify: false,
            user_agent: "wimlib-rs/0.1".to_string(),
        }
    }
}

/// Snapshot counters exposed by [`HttpRangeSource::stats`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HttpRangeStats {
    pub http_requests: u64,
    pub http_bytes_fetched: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub retries: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    pub(crate) is_https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) host_header: String,
    pub(crate) target: String,
}

impl ParsedUrl {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        let no_frag = raw.split('#').next().unwrap_or(raw);
        if no_frag.contains(['\r', '\n', '\0']) {
            return Err(WimError::InvalidPath("control character in HTTP URL".into()));
        }

        let (is_https, rest) = if let Some(s) = no_frag.strip_prefix("http://") {
            (false, s)
        } else if let Some(s) = no_frag.strip_prefix("https://") {
            #[cfg(not(feature = "https"))]
            {
                let _ = s;
                return Err(WimError::UnsupportedFeature(
                    "HTTPS requires building wim-core with the `https` feature".into(),
                ));
            }
            #[cfg(feature = "https")]
            (true, s)
        } else {
            return Err(WimError::InvalidPath(format!(
                "expected http:// or https:// URL, got \"{raw}\""
            )));
        };

        let default_port = if is_https { 443 } else { 80 };
        let split_pos = rest
            .find(['/', '?'])
            .unwrap_or(rest.len());
        let authority = &rest[..split_pos];
        let raw_target = &rest[split_pos..];
        let target = if raw_target.is_empty() {
            "/".to_string()
        } else if raw_target.starts_with('?') {
            format!("/{raw_target}")
        } else {
            raw_target.to_string()
        };

        if authority.is_empty() || authority.contains('@') {
            return Err(WimError::InvalidPath(format!(
                "invalid authority in URL \"{raw}\""
            )));
        }

        let (host, port, host_header) = if let Some(after_open) = authority.strip_prefix('[') {
            let close = after_open
                .find(']')
                .ok_or_else(|| WimError::InvalidPath(format!("unclosed IPv6 host in \"{raw}\"")))?;
            let h = &after_open[..close];
            let rem = &after_open[close + 1..];
            let port = if rem.is_empty() {
                default_port
            } else if let Some(p_str) = rem.strip_prefix(':') {
                p_str
                    .parse::<u16>()
                    .map_err(|_| WimError::InvalidPath(format!("invalid port in \"{raw}\"")))?
            } else {
                return Err(WimError::InvalidPath(format!("invalid host in \"{raw}\"")));
            };
            let hdr = if port == default_port {
                format!("[{h}]")
            } else {
                format!("[{h}]:{port}")
            };
            (h.to_string(), port, hdr)
        } else if let Some((h, p_str)) = authority.rsplit_once(':') {
            if h.is_empty() {
                return Err(WimError::InvalidPath(format!("empty host in \"{raw}\"")));
            }
            let port = p_str
                .parse::<u16>()
                .map_err(|_| WimError::InvalidPath(format!("invalid port in \"{raw}\"")))?;
            let hdr = if port == default_port {
                h.to_string()
            } else {
                format!("{h}:{port}")
            };
            (h.to_string(), port, hdr)
        } else {
            (authority.to_string(), default_port, authority.to_string())
        };

        if host.is_empty() {
            return Err(WimError::InvalidPath(format!("empty host in \"{raw}\"")));
        }

        Ok(Self {
            is_https,
            host,
            port,
            host_header,
            target,
        })
    }

    #[cfg_attr(not(feature = "async"), allow(dead_code))]
    pub(crate) fn to_uri_string(&self) -> String {
        let scheme = if self.is_https { "https" } else { "http" };
        format!("{scheme}://{}{}", self.host_header, self.target)
    }

    pub(crate) fn same_origin(&self, other: &Self) -> bool {
        self.is_https == other.is_https
            && self.port == other.port
            && self.host.eq_ignore_ascii_case(&other.host)
    }

    pub(crate) fn resolve_location(&self, location: &str) -> Result<Self> {
        let loc = location.trim();
        if loc.contains(['\r', '\n', '\0']) {
            return Err(WimError::Apply("invalid control char in redirect Location".into()));
        }
        if loc.starts_with("http://") || loc.starts_with("https://") {
            return Self::parse(loc);
        }
        if let Some(after_slashes) = loc.strip_prefix("//") {
            let scheme = if self.is_https { "https://" } else { "http://" };
            return Self::parse(&format!("{scheme}{after_slashes}"));
        }

        let new_target = if loc.starts_with('/') {
            loc.split('#').next().unwrap_or(loc).to_string()
        } else if loc.starts_with('?') {
            let path_only = self.target.split('?').next().unwrap_or("/");
            format!("{path_only}{}", loc.split('#').next().unwrap_or(loc))
        } else {
            let path_only = self.target.split('?').next().unwrap_or("/");
            let dir = match path_only.rfind('/') {
                Some(idx) => &path_only[..=idx],
                None => "/",
            };
            format!("{dir}{}", loc.split('#').next().unwrap_or(loc))
        };

        let mut next = self.clone();
        next.target = new_target;
        Ok(next)
    }
}

#[cfg(feature = "https")]
#[derive(Debug)]
struct InsecureCertVerifier {
    schemes: Vec<SignatureScheme>,
}

#[cfg(feature = "https")]
impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[cfg(feature = "https")]
pub(crate) fn build_tls_client_config(insecure: bool) -> Result<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = if insecure {
        let schemes = provider.signature_verification_algorithms.supported_schemes();
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| WimError::Apply(format!("TLS config error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier { schemes }))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }

        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| WimError::Apply(format!("TLS config error: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    Ok(cfg)
}

#[cfg(feature = "https")]
fn build_tls_config(insecure: bool) -> Result<Arc<ClientConfig>> {
    Ok(Arc::new(build_tls_client_config(insecure)?))
}

#[cfg_attr(not(feature = "async"), allow(dead_code))]
pub(crate) fn parse_content_range_header(val: &str) -> Option<(u64, u64, u64)> {
    let trimmed = val.trim();
    let rest = trimmed
        .strip_prefix("bytes ")
        .or_else(|| trimmed.strip_prefix("BYTES "))
        .or_else(|| trimmed.get(0..6).filter(|p| p.eq_ignore_ascii_case("bytes ")).map(|_| &trimmed[6..]))?;
    let (range_part, total_part) = rest.trim().split_once('/')?;
    if total_part.trim() == "*" {
        return None;
    }
    let total = total_part.trim().parse::<u64>().ok()?;
    let (start_s, end_s) = range_part.trim().split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = end_s.trim().parse::<u64>().ok()?;
    if start > end || end >= total {
        return None;
    }
    Some((start, end, total))
}

enum TransportStream {
    Plain(TcpStream),
    #[cfg(feature = "https")]
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            #[cfg(feature = "https")]
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            #[cfg(feature = "https")]
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            #[cfg(feature = "https")]
            Self::Tls(s) => s.flush(),
        }
    }
}

struct HttpConn {
    reader: BufReader<TransportStream>,
}

struct ResponseHead {
    status: u16,
    content_length: Option<u64>,
    content_range_total: Option<u64>,
    accept_ranges: Option<String>,
    etag: Option<String>,
    location: Option<String>,
    chunked: bool,
    keep_alive: bool,
}

impl HttpConn {
    fn connect(
        url: &ParsedUrl,
        options: &HttpRangeOptions,
        #[cfg(feature = "https")] tls_config: Option<&Arc<ClientConfig>>,
    ) -> Result<Self> {
        let addrs: Vec<SocketAddr> = (url.host.as_str(), url.port)
            .to_socket_addrs()
            .map_err(WimError::Io)?
            .collect();
        if addrs.is_empty() {
            return Err(WimError::Apply(format!(
                "DNS returned no addresses for {}:{}",
                url.host, url.port
            )));
        }

        let mut last_err = None;
        let mut connected = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, options.connect_timeout) {
                Ok(s) => {
                    connected = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let stream = match connected {
            Some(s) => s,
            None => {
                return Err(WimError::Io(last_err.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::NotConnected, "failed to connect")
                })));
            }
        };

        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(options.read_timeout))?;
        stream.set_write_timeout(Some(options.read_timeout))?;

        let transport = if url.is_https {
            #[cfg(feature = "https")]
            {
                let cfg = tls_config
                    .ok_or_else(|| WimError::Apply("missing TLS configuration".into()))?;
                let server_name = ServerName::try_from(url.host.clone()).map_err(|_| {
                    WimError::InvalidPath(format!("invalid TLS SNI host \"{}\"", url.host))
                })?;
                let conn = ClientConnection::new(Arc::clone(cfg), server_name)
                    .map_err(|e| WimError::Apply(format!("TLS handshake init failed: {e}")))?;
                let mut tls_stream = StreamOwned::new(conn, stream);
                // Complete handshake eagerly so pooled errors isolate cleanly.
                tls_stream.flush()?;
                TransportStream::Tls(Box::new(tls_stream))
            }
            #[cfg(not(feature = "https"))]
            {
                drop(stream);
                return Err(WimError::UnsupportedFeature(
                    "HTTPS requires the `https` feature".into(),
                ));
            }
        } else {
            TransportStream::Plain(stream)
        };

        Ok(Self {
            reader: BufReader::with_capacity(64 * 1024, transport),
        })
    }

    fn send_request(
        &mut self,
        method: &str,
        url: &ParsedUrl,
        range: Option<(u64, u64)>,
        headers: &[(String, String)],
        user_agent: &str,
    ) -> io::Result<()> {
        let mut req = String::with_capacity(256);
        req.push_str(method);
        req.push(' ');
        req.push_str(&url.target);
        req.push_str(" HTTP/1.1\r\nHost: ");
        req.push_str(&url.host_header);
        req.push_str("\r\nUser-Agent: ");
        req.push_str(user_agent);
        req.push_str("\r\nConnection: keep-alive\r\n");
        if let Some((start, end)) = range {
            req.push_str(&format!("Range: bytes={start}-{end}\r\n"));
        }
        for (k, v) in headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        let w = self.reader.get_mut();
        w.write_all(req.as_bytes())?;
        w.flush()
    }

    fn read_response_head(&mut self) -> io::Result<ResponseHead> {
        let mut status_line = String::new();
        let n = self.reader.read_line(&mut status_line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed before status line",
            ));
        }

        let trimmed = status_line.trim_end_matches(['\r', '\n']);
        let mut parts = trimmed.splitn(3, ' ');
        let version = parts
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP version"))?;
        let status_str = parts
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status"))?;
        let status: u16 = status_str
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;

        let mut total_bytes = status_line.len();
        let mut content_length = None;
        let mut content_range_total = None;
        let mut accept_ranges = None;
        let mut etag = None;
        let mut location = None;
        let mut chunked = false;
        let mut conn_hdr: Option<String> = None;

        loop {
            let mut line = String::new();
            let read_n = self.reader.read_line(&mut line)?;
            if read_n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF inside HTTP headers",
                ));
            }
            total_bytes += read_n;
            if total_bytes > MAX_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP response headers exceed 64 KiB",
                ));
            }
            let hline = line.trim_end_matches(['\r', '\n']);
            if hline.is_empty() {
                break;
            }
            if let Some((k, v)) = hline.split_once(':') {
                let name = k.trim();
                let val = v.trim();
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = val.parse::<u64>().ok();
                } else if name.eq_ignore_ascii_case("content-range") {
                    if let Some((_, tot_str)) = val.rsplit_once('/') {
                        if tot_str != "*" {
                            content_range_total = tot_str.parse::<u64>().ok();
                        }
                    }
                } else if name.eq_ignore_ascii_case("accept-ranges") {
                    accept_ranges = Some(val.to_string());
                } else if name.eq_ignore_ascii_case("etag") {
                    etag = Some(val.to_string());
                } else if name.eq_ignore_ascii_case("location") {
                    location = Some(val.to_string());
                } else if name.eq_ignore_ascii_case("transfer-encoding") {
                    if val.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                } else if name.eq_ignore_ascii_case("connection") {
                    conn_hdr = Some(val.to_ascii_lowercase());
                }
            }
        }

        let is_http10 = version.eq_ignore_ascii_case("HTTP/1.0");
        let keep_alive = match conn_hdr.as_deref() {
            Some(c) if c.contains("close") => false,
            Some(c) if c.contains("keep-alive") => true,
            _ => !is_http10,
        };

        Ok(ResponseHead {
            status,
            content_length,
            content_range_total,
            accept_ranges,
            etag,
            location,
            chunked,
            keep_alive,
        })
    }

    fn read_body_into(&mut self, head: &ResponseHead, dst: &mut Vec<u8>, method: &str) -> io::Result<()> {
        if method == "HEAD" {
            return Ok(());
        }
        if head.chunked {
            self.read_chunked_into(dst)?;
            return Ok(());
        }
        if let Some(cl) = head.content_length {
            let need = usize::try_from(cl)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Content-Length overflow"))?;
            let old = dst.len();
            dst.resize(old + need, 0);
            self.reader.read_exact(&mut dst[old..old + need])?;
            return Ok(());
        }
        if !head.keep_alive {
            self.reader.read_to_end(dst)?;
        }
        Ok(())
    }

    fn read_exact_body(&mut self, head: &ResponseHead, out: &mut [u8]) -> io::Result<()> {
        if head.chunked {
            let mut tmp = Vec::with_capacity(out.len());
            self.read_chunked_into(&mut tmp)?;
            if tmp.len() != out.len() {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("chunked body len {} != expected {}", tmp.len(), out.len()),
                ));
            }
            out.copy_from_slice(&tmp);
            return Ok(());
        }
        if let Some(cl) = head.content_length {
            if cl != out.len() as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Content-Length {cl} != expected range len {}", out.len()),
                ));
            }
        }
        self.reader.read_exact(out)
    }

    fn drain_discard(&mut self, head: &ResponseHead, method: &str) -> io::Result<()> {
        if method == "HEAD" {
            return Ok(());
        }
        if head.chunked {
            let mut sink = Vec::new();
            return self.read_chunked_into(&mut sink);
        }
        if let Some(mut left) = head.content_length {
            let mut buf = [0u8; 8192];
            while left > 0 {
                let take = (left as usize).min(buf.len());
                self.reader.read_exact(&mut buf[..take])?;
                left -= take as u64;
            }
            return Ok(());
        }
        Err(io::Error::new(
            io::ErrorKind::Other,
            "undetermined response length cannot stay keep-alive",
        ))
    }

    fn read_chunked_into(&mut self, dst: &mut Vec<u8>) -> io::Result<()> {
        loop {
            let mut size_line = String::new();
            if self.reader.read_line(&mut size_line)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF reading chunked size",
                ));
            }
            let hex = size_line
                .trim_end_matches(['\r', '\n'])
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_len = usize::from_str_radix(hex, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunked size"))?;
            if chunk_len == 0 {
                loop {
                    let mut trailer = String::new();
                    if self.reader.read_line(&mut trailer)? == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "EOF in chunked trailers",
                        ));
                    }
                    if trailer == "\r\n" || trailer == "\n" {
                        break;
                    }
                }
                break;
            }
            let old = dst.len();
            dst.resize(old + chunk_len, 0);
            self.reader.read_exact(&mut dst[old..old + chunk_len])?;
            let mut crlf = [0u8; 2];
            self.reader.read_exact(&mut crlf)?;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing CRLF after chunk",
                ));
            }
        }
        Ok(())
    }
}

struct BlockCacheInner {
    blocks: HashMap<u64, Arc<Vec<u8>>>,
    lru: VecDeque<u64>,
    in_flight: HashSet<u64>,
    max_blocks: usize,
}

struct BlockCache {
    inner: Mutex<BlockCacheInner>,
    cvar: Condvar,
}

struct InFlightGuard<'a> {
    cache: &'a BlockCache,
    block_idx: u64,
    active: bool,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut g = self
                .cache
                .inner
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            g.in_flight.remove(&self.block_idx);
            self.cache.cvar.notify_all();
        }
    }
}

impl BlockCache {
    fn new(max_blocks: usize) -> Self {
        Self {
            inner: Mutex::new(BlockCacheInner {
                blocks: HashMap::new(),
                lru: VecDeque::new(),
                in_flight: HashSet::new(),
                max_blocks,
            }),
            cvar: Condvar::new(),
        }
    }

    fn get_or_fetch(
        &self,
        block_idx: u64,
        hits: &AtomicU64,
        misses: &AtomicU64,
        fetch: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<Arc<Vec<u8>>> {
        loop {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(arc) = g.blocks.get(&block_idx).cloned() {
                if let Some(pos) = g.lru.iter().position(|&b| b == block_idx) {
                    g.lru.remove(pos);
                }
                g.lru.push_back(block_idx);
                hits.fetch_add(1, Ordering::Relaxed);
                return Ok(arc);
            }
            if g.in_flight.contains(&block_idx) {
                g = self.cvar.wait(g).unwrap_or_else(|p| p.into_inner());
                continue;
            }
            g.in_flight.insert(block_idx);
            drop(g);

            misses.fetch_add(1, Ordering::Relaxed);
            let mut guard = InFlightGuard {
                cache: self,
                block_idx,
                active: true,
            };

            let data = fetch()?;
            let arc = Arc::new(data);

            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.in_flight.remove(&block_idx);
            guard.active = false;
            g.blocks.insert(block_idx, Arc::clone(&arc));
            if let Some(pos) = g.lru.iter().position(|&b| b == block_idx) {
                g.lru.remove(pos);
            }
            g.lru.push_back(block_idx);
            while g.blocks.len() > g.max_blocks {
                if let Some(evict) = g.lru.pop_front() {
                    g.blocks.remove(&evict);
                }
            }
            self.cvar.notify_all();
            return Ok(arc);
        }
    }
}

/// Random-access `ReadAt` implementation backed by pooled HTTP/1.1 / HTTPS `Range` requests
/// and an optional single-flight LRU block cache.
pub struct HttpRangeSource {
    initial_url: ParsedUrl,
    resolved_url: Mutex<ParsedUrl>,
    len: u64,
    etag: Mutex<Option<String>>,
    options: HttpRangeOptions,
    pool: Mutex<(Option<ParsedUrl>, Vec<HttpConn>)>,
    #[cfg(feature = "https")]
    tls_config: OnceLock<Arc<ClientConfig>>,
    cache: BlockCache,
    http_requests: AtomicU64,
    http_bytes_fetched: AtomicU64,
    cache_hits: AtomicU64,
    cache_misses: AtomicU64,
    retries: AtomicU64,
}

impl HttpRangeSource {
    /// Opens an HTTP/HTTPS Range source with default options.
    pub fn open(url: &str) -> Result<Self> {
        Self::open_with(url, HttpRangeOptions::default())
    }

    /// Opens an HTTP/HTTPS Range source with custom options, validating server Range support.
    pub fn open_with(url: &str, options: HttpRangeOptions) -> Result<Self> {
        if options.block_size == 0 {
            return Err(WimError::Apply("http block_size must be > 0".into()));
        }
        for (k, v) in &options.headers {
            if k.contains(['\r', '\n', '\0']) || v.contains(['\r', '\n', '\0']) {
                return Err(WimError::InvalidPath("control char in HTTP header".into()));
            }
        }
        if options.user_agent.contains(['\r', '\n', '\0']) {
            return Err(WimError::InvalidPath("control char in User-Agent".into()));
        }

        let initial_url = ParsedUrl::parse(url)?;

        let src = Self {
            initial_url: initial_url.clone(),
            resolved_url: Mutex::new(initial_url),
            len: 0,
            etag: Mutex::new(None),
            cache: BlockCache::new(options.max_cached_blocks),
            options,
            pool: Mutex::new((None, Vec::new())),
            #[cfg(feature = "https")]
            tls_config: OnceLock::new(),
            http_requests: AtomicU64::new(0),
            http_bytes_fetched: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            cache_misses: AtomicU64::new(0),
            retries: AtomicU64::new(0),
        };

        let (resolved, len, etag) = src.probe_endpoint()?;
        *src.resolved_url.lock().unwrap_or_else(|p| p.into_inner()) = resolved;
        *src.etag.lock().unwrap_or_else(|p| p.into_inner()) = etag;
        Ok(Self { len, ..src })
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

    fn effective_headers(&self, url: &ParsedUrl) -> Vec<(String, String)> {
        if self.initial_url.same_origin(url) {
            return self.options.headers.clone();
        }
        self.options
            .headers
            .iter()
            .filter(|(k, _)| !k.eq_ignore_ascii_case("authorization"))
            .cloned()
            .collect()
    }

    fn pop_conn(&self, origin: &ParsedUrl) -> Option<HttpConn> {
        let mut g = self.pool.lock().unwrap_or_else(|p| p.into_inner());
        let matches = g.0.as_ref().is_some_and(|o| o.same_origin(origin));
        if !matches {
            g.0 = Some(origin.clone());
            g.1.clear();
            return None;
        }
        g.1.pop()
    }

    fn push_conn(&self, origin: &ParsedUrl, conn: HttpConn) {
        if self.options.max_idle_conns == 0 {
            return;
        }
        let mut g = self.pool.lock().unwrap_or_else(|p| p.into_inner());
        match &g.0 {
            Some(cur) if cur.same_origin(origin) => {
                if g.1.len() < self.options.max_idle_conns {
                    g.1.push(conn);
                }
            }
            _ => {
                g.0 = Some(origin.clone());
                g.1.clear();
                g.1.push(conn);
            }
        }
    }

    #[cfg(feature = "https")]
    fn get_tls_config(&self) -> Result<&Arc<ClientConfig>> {
        if let Some(cfg) = self.tls_config.get() {
            return Ok(cfg);
        }
        let cfg = build_tls_config(self.options.insecure_skip_verify)?;
        let _ = self.tls_config.set(cfg);
        Ok(self.tls_config.get().expect("initialized tls_config"))
    }

    fn new_conn(&self, url: &ParsedUrl) -> Result<HttpConn> {
        #[cfg(feature = "https")]
        let tls_config = if url.is_https {
            Some(self.get_tls_config()?)
        } else {
            None
        };
        HttpConn::connect(
            url,
            &self.options,
            #[cfg(feature = "https")]
            tls_config,
        )
    }

    fn probe_endpoint(&self) -> Result<(ParsedUrl, u64, Option<String>)> {
        let mut cur = self.initial_url.clone();
        let (head, cur_after_head) = self.request_with_redirects("HEAD", &mut cur, None)?;
        cur = cur_after_head;

        let accept_bytes = head
            .accept_ranges
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("bytes"));
        let accept_none = head
            .accept_ranges
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("none"));

        if (200..=299).contains(&head.status) && !accept_none && accept_bytes {
            if let Some(len) = head.content_length {
                return Ok((cur, len, head.etag));
            }
        }

        // Fallback probe when HEAD returns 405/501, omits Content-Length, or omits Accept-Ranges.
        if head.status == 405
            || head.status == 501
            || (200..=299).contains(&head.status)
        {
            if accept_none {
                return Err(WimError::UnsupportedFeature(
                    "HTTP server returned Accept-Ranges: none".into(),
                ));
            }
            let (get_head, final_url) =
                self.request_with_redirects("GET", &mut cur, Some((0, 0)))?;
            if get_head.status != 206 {
                return Err(WimError::UnsupportedFeature(format!(
                    "HTTP server does not support Range requests (probe status {})",
                    get_head.status
                )));
            }
            let len = get_head.content_range_total.ok_or_else(|| {
                WimError::Apply("HTTP 206 probe missing total size in Content-Range".into())
            })?;
            return Ok((final_url, len, get_head.etag.or(head.etag)));
        }

        Err(WimError::Apply(format!(
            "HTTP HEAD failed with status {}",
            head.status
        )))
    }

    fn request_with_redirects(
        &self,
        method: &str,
        url: &mut ParsedUrl,
        range: Option<(u64, u64)>,
    ) -> Result<(ResponseHead, ParsedUrl)> {
        for _hop in 0..=MAX_REDIRECTS {
            let hdrs = self.effective_headers(url);
            let mut conn = match self.pop_conn(url) {
                Some(c) => c,
                None => self.new_conn(url)?,
            };

            let send_res = conn.send_request(method, url, range, &hdrs, &self.options.user_agent);
            let head = match send_res.and_then(|()| conn.read_response_head()) {
                Ok(h) => {
                    self.http_requests.fetch_add(1, Ordering::Relaxed);
                    h
                }
                Err(_) => {
                    let mut fresh = self.new_conn(url)?;
                    fresh.send_request(method, url, range, &hdrs, &self.options.user_agent)?;
                    let h = fresh.read_response_head()?;
                    self.http_requests.fetch_add(1, Ordering::Relaxed);
                    conn = fresh;
                    h
                }
            };

            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                let Some(loc) = head.location.as_deref() else {
                    return Err(WimError::Apply(format!(
                        "HTTP {} redirect missing Location header",
                        head.status
                    )));
                };
                if head.keep_alive && conn.drain_discard(&head, method).is_ok() {
                    self.push_conn(url, conn);
                }
                *url = url.resolve_location(loc)?;
                continue;
            }

            let mut probe_body = Vec::new();
            if method == "GET" && range == Some((0, 0)) && head.status == 206 {
                conn.read_body_into(&head, &mut probe_body, method)?;
                self.http_bytes_fetched
                    .fetch_add(probe_body.len() as u64, Ordering::Relaxed);
                if head.keep_alive {
                    self.push_conn(url, conn);
                }
            } else if head.keep_alive && conn.drain_discard(&head, method).is_ok() {
                self.push_conn(url, conn);
            }
            return Ok((head, url.clone()));
        }

        Err(WimError::Apply("exceeded maximum HTTP redirects (10)".into()))
    }

    fn fetch_range(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        if out.is_empty() {
            return Ok(());
        }
        let end = offset + out.len() as u64 - 1;
        let expected_etag = self.etag.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let base_url = self
            .resolved_url
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();

        let mut attempt = 0usize;
        let mut stale_retry_used = false;
        let mut redirects = 0usize;
        let mut cur_url = base_url;

        loop {
            let mut conn_opt = self.pop_conn(&cur_url);
            let from_pool = conn_opt.is_some();
            let mut conn = match conn_opt.take() {
                Some(c) => c,
                None => self.new_conn(&cur_url)?,
            };

            let hdrs = self.effective_headers(&cur_url);
            let io_res = (|| -> std::result::Result<ResponseHead, io::Error> {
                conn.send_request(
                    "GET",
                    &cur_url,
                    Some((offset, end)),
                    &hdrs,
                    &self.options.user_agent,
                )?;
                conn.read_response_head()
            })();

            let head = match io_res {
                Ok(h) => h,
                Err(err) => {
                    if from_pool && !stale_retry_used {
                        stale_retry_used = true;
                        continue;
                    }
                    if attempt < self.options.max_retries {
                        self.retries.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(Duration::from_millis(100u64 << attempt.min(5)));
                        attempt += 1;
                        continue;
                    }
                    return Err(WimError::Io(err));
                }
            };

            self.http_requests.fetch_add(1, Ordering::Relaxed);

            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                if redirects >= MAX_REDIRECTS {
                    return Err(WimError::Apply("exceeded maximum HTTP redirects (10)".into()));
                }
                redirects += 1;
                let Some(loc) = head.location.as_deref() else {
                    return Err(WimError::Apply(format!(
                        "HTTP {} redirect missing Location",
                        head.status
                    )));
                };
                if head.keep_alive && conn.drain_discard(&head, "GET").is_ok() {
                    self.push_conn(&cur_url, conn);
                }
                cur_url = cur_url.resolve_location(loc)?;
                *self
                    .resolved_url
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = cur_url.clone();
                continue;
            }

            if matches!(head.status, 429 | 500 | 502 | 503 | 504) && attempt < self.options.max_retries {
                if head.keep_alive && conn.drain_discard(&head, "GET").is_ok() {
                    self.push_conn(&cur_url, conn);
                }
                self.retries.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(100u64 << attempt.min(5)));
                attempt += 1;
                continue;
            }

            if head.status == 200 {
                return Err(WimError::UnsupportedFeature(
                    "HTTP server returned 200 OK instead of 206 Partial Content for Range read"
                        .into(),
                ));
            }
            if head.status != 206 {
                return Err(WimError::Apply(format!(
                    "HTTP Range request bytes={offset}-{end} failed with status {}",
                    head.status
                )));
            }

            if let (Some(exp), Some(actual)) = (&expected_etag, &head.etag) {
                if exp != actual {
                    return Err(WimError::Apply(format!(
                        "remote WIM ETag changed mid-stream ({exp} -> {actual})"
                    )));
                }
            }

            match conn.read_exact_body(&head, out) {
                Ok(()) => {
                    self.http_bytes_fetched
                        .fetch_add(out.len() as u64, Ordering::Relaxed);
                    if head.keep_alive {
                        self.push_conn(&cur_url, conn);
                    }
                    return Ok(());
                }
                Err(err) => {
                    if attempt < self.options.max_retries {
                        self.retries.fetch_add(1, Ordering::Relaxed);
                        std::thread::sleep(Duration::from_millis(100u64 << attempt.min(5)));
                        attempt += 1;
                        continue;
                    }
                    return Err(WimError::Io(err));
                }
            }
        }
    }
}

impl ReadAt for HttpRangeSource {
    fn read_exact_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        if buf.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(WimError::UnexpectedEof)?;
        if end > self.len {
            return Err(WimError::UnexpectedEof);
        }

        if self.options.max_cached_blocks == 0 || buf.len() >= self.options.direct_read_threshold {
            return self.fetch_range(offset, buf);
        }

        let bs = self.options.block_size as u64;
        let mut pos = offset;
        while !buf.is_empty() {
            let block_idx = pos / bs;
            let block_start = block_idx * bs;
            let block_end = (block_start + bs).min(self.len);
            let block_len = (block_end - block_start) as usize;

            let block = self.cache.get_or_fetch(
                block_idx,
                &self.cache_hits,
                &self.cache_misses,
                || {
                    let mut fetched = vec![0u8; block_len];
                    self.fetch_range(block_start, &mut fetched)?;
                    Ok(fetched)
                },
            )?;

            let in_block_off = (pos - block_start) as usize;
            let copy_len = buf.len().min(block.len() - in_block_off);
            buf[..copy_len].copy_from_slice(&block[in_block_off..in_block_off + copy_len]);
            pos += copy_len as u64;
            buf = &mut buf[copy_len..];
        }
        Ok(())
    }

    fn len(&self) -> u64 {
        self.len
    }
}
