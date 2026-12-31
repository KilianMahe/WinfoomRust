// HTTP proxy server
use crate::config::Config;
use crate::config::ProxyType;
use crate::auth::AuthHandler;
use crate::bypass;
use crate::pac::PacResolver;
use crate::wsl::{self, WslNetwork};
use anyhow::Result;
use crate::relay::{self, Activity, Conn, CopyError, Head};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio_socks::tcp::{Socks4Stream, Socks5Stream};

const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(15);
/// Time left to a client to send its request head.
const CLIENT_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// An HTTP exchange is dropped when no byte has moved for this long. A registry
/// may need minutes to check a large layer before it answers.
const EXCHANGE_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// Same, for a tunnel that one side has already finished with.
const HALF_CLOSED_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Pause after a failed accept, so that a lasting error does not use a whole core.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(200);

pub struct ProxyServer {
    config: Arc<Mutex<Config>>,
    auth_handler: Arc<AuthHandler>,
    pac_resolver: Option<Arc<PacResolver>>,
    dns_negative_cache: Arc<StdMutex<HashMap<String, Instant>>>,
    listener: Option<TcpListener>,
    server_handle: Option<tokio::task::JoinHandle<()>>,
    pac_handle: Option<tokio::task::JoinHandle<()>>,
    wsl_handle: Option<tokio::task::JoinHandle<()>>,
    wsl_listener: Arc<WslListener>,
    /// Dropped on stop, which closes the open connections
    running: Option<watch::Sender<()>>,
}

impl ProxyServer {
    pub fn new(config: Config) -> Self {
        ProxyServer {
            config: Arc::new(Mutex::new(config.clone())),
            auth_handler: Arc::new(AuthHandler::new(config)),
            pac_resolver: None,
            dns_negative_cache: Arc::new(StdMutex::new(HashMap::new())),
            listener: None,
            server_handle: None,
            pac_handle: None,
            wsl_handle: None,
            wsl_listener: Arc::default(),
            running: None,
        }
    }

    pub async fn start(&mut self) -> Result<()> {
        // Stop previous server if it exists
        if self.server_handle.is_some() {
            self.stop().await?;
        }
        
        let config = self.config.lock().await;
        let startup_config = config.clone();
        let addr = SocketAddr::from(([127, 0, 0, 1], config.local_port));
        drop(config);

        if matches!(startup_config.proxy_type, ProxyType::PAC) {
            if startup_config.proxy_pac_file_location.trim().is_empty() {
                anyhow::bail!("PAC file URL is empty");
            }
            let resolver = Arc::new(PacResolver::new(
                &startup_config.proxy_pac_file_location,
                startup_config.pac_cache_ttl_seconds,
                startup_config.pac_stale_ttl_seconds,
            ));
            // The network may not be ready yet: a failure is tried again below
            resolver.reload().await;
            self.pac_resolver = Some(resolver);
        } else {
            self.pac_resolver = None;
        }

        tracing::info!("Starting proxy server on {}", addr);

        let listener = TcpListener::bind(addr).await?;
        
        let auth_handler = Arc::clone(&self.auth_handler);
        let pac_resolver = self.pac_resolver.clone();
        let dns_negative_cache = Arc::clone(&self.dns_negative_cache);

        if let Some(resolver) = self.pac_resolver.clone() {
            let mut warmup_urls = Vec::new();
            if !startup_config.proxy_test_url.trim().is_empty() {
                warmup_urls.push(startup_config.proxy_test_url.clone());
            }
            warmup_urls.push("https://example.com/".to_string());

            let refresh_seconds = startup_config.pac_refresh_seconds;
            self.pac_handle = Some(tokio::spawn(async move {
                resolver.prewarm(&warmup_urls).await;
                resolver.keep_loaded(refresh_seconds).await;
            }));
        }
        
        let (running, stopped) = watch::channel(());
        self.running = Some(running);
        let context = Arc::new(ClientContext {
            stopped,
            config: startup_config.clone(),
            auth_handler,
            pac_resolver,
            dns_negative_cache,
            failed_proxies: FailedProxies::new(startup_config.blacklist_timeout),
        });

        // Launch the server in a separate task
        self.wsl_listener.set_enabled(startup_config.listen_wsl);
        self.wsl_handle = Some(tokio::spawn(serve_wsl(
            startup_config.local_port,
            Arc::clone(&context),
            Arc::clone(&self.wsl_listener),
        )));
        let handle = tokio::spawn(async move {
            loop {
                // One failed connection must not stop the proxy
                accept_loop(&listener, &context).await;
                tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
            }
        });

        self.server_handle = Some(handle);
        Ok(())
    }

    pub fn wsl_listener(&self) -> Arc<WslListener> {
        Arc::clone(&self.wsl_listener)
    }

    pub fn pac_resolver(&self) -> Option<Arc<PacResolver>> {
        self.pac_resolver.clone()
    }

    pub async fn stop(&mut self) -> Result<()> {
        tracing::info!("Stopping proxy server");
        
        // Cancel the server task
        if let Some(handle) = self.server_handle.take() {
            handle.abort();
            tracing::debug!("Server task cancelled");
        }
        
        if let Some(handle) = self.wsl_handle.take() {
            handle.abort();
        }
        if let Some(handle) = self.pac_handle.take() {
            handle.abort();
        }
        self.wsl_listener.set_status(WslStatus::default());
        self.running = None;

        // Close the listener
        if let Some(listener) = self.listener.take() {
            drop(listener);
            tracing::debug!("Listener closed");
        }
        
        // Wait a bit for the port to be released
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        self.pac_resolver = None;
        
        tracing::info!("Proxy server stopped");
        Ok(())
    }

}

/// State of the listener that WSL uses when it has its own network.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum WslStatus {
    /// No WSL network yet: the listener opens as soon as WSL starts
    #[default]
    Waiting,
    Listening(SocketAddr),
    Failed(String),
}

/// Lets the interface follow the WSL listener, and turn it on or off while the
/// proxy is running.
#[derive(Default)]
pub struct WslListener {
    enabled: AtomicBool,
    status: StdMutex<WslStatus>,
}

impl WslListener {
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
    }

    pub fn status(&self) -> WslStatus {
        self.status.lock().unwrap().clone()
    }

    fn set_status(&self, status: WslStatus) {
        *self.status.lock().unwrap() = status;
    }

    /// Address to listen on now, if any.
    fn address(&self) -> Option<Ipv4Addr> {
        if !self.enabled.load(Ordering::Relaxed) {
            return None;
        }
        match wsl::detect() {
            WslNetwork::Nat(address) => Some(address),
            _ => None,
        }
    }
}

/// Accepts connections until an error occurs.
async fn accept_loop(listener: &TcpListener, context: &Arc<ClientContext>) {
    loop {
        match listener.accept().await {
            Ok((stream, client_addr)) => {
                tracing::debug!("New connection from {}", client_addr);
                let context = Arc::clone(context);
                tokio::spawn(async move {
                    let mut stopped = context.stopped.clone();
                    tokio::select! {
                        _ = context.handle(stream, client_addr) => {}
                        // Ends when the proxy stops, as nothing is ever sent
                        _ = stopped.changed() => {}
                    }
                });
            }
            Err(e) => {
                tracing::error!("Accept error: {}", e);
                return;
            }
        }
    }
}

/// Listens on the WSL adapter only, so that the proxy and its credentials stay
/// out of reach of the local network. The adapter appears when WSL starts, and
/// its address changes when Windows restarts.
async fn serve_wsl(port: u16, context: Arc<ClientContext>, wsl_listener: Arc<WslListener>) {
    const CHECK_INTERVAL: Duration = Duration::from_secs(1);

    loop {
        let Some(ip) = wsl_listener.address() else {
            wsl_listener.set_status(WslStatus::Waiting);
            tokio::time::sleep(CHECK_INTERVAL).await;
            continue;
        };

        let address = SocketAddr::from((ip, port));
        match TcpListener::bind(address).await {
            Ok(listener) => {
                tracing::info!("Listening for WSL on {}", address);
                wsl_listener.set_status(WslStatus::Listening(address));
                let network_change = async {
                    while wsl_listener.address() == Some(ip) {
                        tokio::time::sleep(CHECK_INTERVAL).await;
                    }
                };
                tokio::select! {
                    _ = accept_loop(&listener, &context) => {
                        tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                    }
                    _ = network_change => {}
                }
                // Read the address again at once
                continue;
            }
            Err(e) => {
                let failed = WslStatus::Failed(format!("{}: {}", address, e));
                if wsl_listener.status() != failed {
                    tracing::warn!("Unable to listen for WSL on {}: {}", address, e);
                    wsl_listener.set_status(failed);
                }
            }
        }
        tokio::time::sleep(CHECK_INTERVAL).await;
    }
}

/// What every client connection needs.
struct ClientContext {
    stopped: watch::Receiver<()>,
    config: Config,
    auth_handler: Arc<AuthHandler>,
    pac_resolver: Option<Arc<PacResolver>>,
    dns_negative_cache: Arc<StdMutex<HashMap<String, Instant>>>,
    failed_proxies: FailedProxies,
}

/// The connection to the proxy itself failed, whatever the destination.
#[derive(Debug, thiserror::Error)]
#[error("The proxy {0} cannot be reached: {1}")]
pub struct ProxyUnreachable(String, String);

impl ProxyUnreachable {
    pub fn wrap(proxy: &str, error: anyhow::Error) -> anyhow::Error {
        let reason = ProxyUnreachable(proxy.to_string(), error.to_string());
        error.context(reason)
    }
}

/// Proxies that could not be reached lately. They are tried after the others, and
/// not left out: with a single proxy, nothing changes.
struct FailedProxies {
    timeout: Duration,
    failed_at: StdMutex<HashMap<String, Instant>>,
}

impl FailedProxies {
    fn new(timeout_seconds: u64) -> Self {
        FailedProxies {
            timeout: Duration::from_secs(timeout_seconds),
            failed_at: StdMutex::default(),
        }
    }

    fn sort(&self, candidates: Vec<Option<String>>) -> Vec<Option<String>> {
        let mut failed_at = self.failed_at.lock().unwrap();
        failed_at.retain(|_, at| at.elapsed() < self.timeout);
        let (failed, mut sorted): (Vec<_>, Vec<_>) = candidates
            .into_iter()
            .partition(|candidate| candidate.as_ref().is_some_and(|proxy| failed_at.contains_key(proxy)));
        sorted.extend(failed);
        sorted
    }

    fn record<T>(&self, candidate: Option<&str>, attempt: &Result<T>) {
        let Some(proxy) = candidate else {
            return;
        };
        let mut failed_at = self.failed_at.lock().unwrap();
        match attempt {
            Ok(_) => {
                failed_at.remove(proxy);
            }
            Err(e) if e.is::<ProxyUnreachable>() => {
                failed_at.insert(proxy.to_string(), Instant::now());
            }
            // The proxy answered: the destination is the problem
            Err(_) => {}
        }
    }
}

impl ClientContext {
    async fn handle(&self, stream: TcpStream, client_addr: SocketAddr) {
        let mut client = Conn::new(stream);

        let head = match tokio::time::timeout(
            CLIENT_HEAD_TIMEOUT,
            relay::read_head(&mut client.reader),
        )
        .await
        {
            Ok(Ok(Some(head))) => head,
            Ok(Ok(None)) => {
                tracing::debug!("Connection closed immediately by {}", client_addr);
                return;
            }
            Ok(Err(e)) => {
                tracing::error!("Invalid HTTP request from {}: {}", client_addr, e);
                let body = format!("Invalid HTTP request: {}", e);
                send_error(&mut client, "400 Bad Request", &body).await;
                return;
            }
            Err(_) => {
                tracing::warn!("Read timeout from {}", client_addr);
                return;
            }
        };

        if let Some(target) = extract_connect_host(&head.start_line) {
            self.handle_connect(client, target).await;
        } else {
            self.handle_http(client, head).await;
        }
    }

    async fn handle_connect(&self, mut client: Conn, target: &str) {
        if is_dns_negative_cached(&self.dns_negative_cache, target) {
            let body = "CONNECT temporarily blocked after recent DNS error";
            send_error(&mut client, "502 Bad Gateway", body).await;
            return;
        }

        let mut upstream = match self.establish_connect_tunnel(target).await {
            Ok(upstream) => upstream,
            Err(e) => {
                if is_dns_resolution_error(&e) {
                    remember_dns_negative_failure(&self.dns_negative_cache, target);
                }
                tracing::error!("CONNECT tunnel error via upstream: {}", e);
                let body = format!("CONNECT upstream error: {}", e);
                send_error(&mut client, "502 Bad Gateway", &body).await;
                return;
            }
        };

        // Send "200 Connection Established" only when tunnel is ready
        let response = b"HTTP/1.1 200 Connection Established\r\n\r\n";
        if let Err(e) = client.writer.write_all(response).await {
            tracing::error!("Error sending CONNECT response: {}", e);
            return;
        }

        tracing::info!("Establishing CONNECT tunnel to: {}", target);

        let activity = Activity::new();
        let send = relay::pump(&mut client.reader, &mut upstream.writer, &activity);
        let receive = relay::pump(&mut upstream.reader, &mut client.writer, &activity);
        tokio::pin!(send, receive);

        // One side may finish sending while it still waits for the other
        let result = tokio::select! {
            sent = &mut send => match sent {
                Ok(()) => tokio::select! {
                    received = &mut receive => received,
                    _ = activity.idle_for(HALF_CLOSED_IDLE_TIMEOUT) => Ok(()),
                },
                Err(e) => Err(e),
            },
            received = &mut receive => match received {
                Ok(()) => tokio::select! {
                    sent = &mut send => sent,
                    _ = activity.idle_for(HALF_CLOSED_IDLE_TIMEOUT) => Ok(()),
                },
                Err(e) => Err(e),
            },
        };

        match result {
            Ok(()) => tracing::debug!("CONNECT tunnel to {} closed", target),
            Err(e) => tracing::debug!("CONNECT tunnel to {} interrupted: {}", target, e),
        }
    }

    async fn handle_http(&self, mut client: Conn, mut head: Head) {
        let prepared = HttpTarget::from_request(&head)
            .and_then(|target| Ok((target, head.request_framing()?)));
        let (target, framing) = match prepared {
            Ok(prepared) => prepared,
            Err(e) => {
                tracing::error!("Invalid HTTP request: {}", e);
                let body = format!("Invalid HTTP request: {}", e);
                send_error(&mut client, "400 Bad Request", &body).await;
                return;
            }
        };
        tracing::debug!("HTTP request: {} {}", target.method, target.url());

        let (mut upstream, via_http_proxy, proxy_authorization) =
            match self.connect_for_http(&target).await {
                Ok(connected) => connected,
                Err(e) => {
                    tracing::error!("HTTP upstream error: {}", e);
                    let body = format!("HTTP upstream error: {}", e);
                    send_error(&mut client, "502 Bad Gateway", &body).await;
                    return;
                }
            };

        head.strip_hop_by_hop();
        if head.is_chunked() {
            // Chunked framing wins over a conflicting length
            head.headers
                .retain(|(key, _)| !key.eq_ignore_ascii_case("content-length"));
        }
        if head.get("host").is_none() {
            head.headers.push(("Host".into(), target.authority.clone()));
        }
        head.headers.push(("Connection".into(), "close".into()));
        if let Some(value) = proxy_authorization {
            head.headers.push(("Proxy-Authorization".into(), value));
        }
        let uri = if via_http_proxy { target.url() } else { target.path.clone() };
        head.start_line = format!("{} {} {}", target.method, uri, target.version);

        let head_request = target.method == "HEAD";
        let activity = Activity::new();
        let mut started = false;
        let mut fully_sent = true;
        let result = {
            let send = async {
                upstream
                    .writer
                    .write_all(&head.encode())
                    .await
                    .map_err(CopyError::Write)?;
                relay::copy_body(&mut client.reader, &mut upstream.writer, framing, &activity).await
            };
            let receive = relay_response(
                &mut upstream.reader,
                &mut client.writer,
                head_request,
                &activity,
                &mut started,
            );
            tokio::pin!(send, receive);

            tokio::select! {
                // The server may answer before it has read the whole body
                received = &mut receive => {
                    fully_sent = false;
                    received
                }
                sent = &mut send => match sent {
                    Err(CopyError::Read(e)) => Err(anyhow::anyhow!("client upload interrupted: {}", e)),
                    // On a write error the server may still have explained why
                    _ => tokio::select! {
                        received = &mut receive => received,
                        _ = activity.idle_for(EXCHANGE_IDLE_TIMEOUT) => {
                            Err(anyhow::anyhow!("no answer from the server"))
                        }
                    },
                },
                _ = activity.idle_for(EXCHANGE_IDLE_TIMEOUT) => {
                    Err(anyhow::anyhow!("transfer stalled"))
                }
            }
        };

        if let Err(e) = result {
            tracing::warn!("HTTP exchange failed for {}: {}", target.url(), e);
            if !started {
                let body = format!("HTTP upstream error: {}", e);
                send_error(&mut client, "502 Bad Gateway", &body).await;
            }
            return;
        }

        let _ = client.writer.shutdown().await;
        if !fully_sent {
            discard_input(&mut client).await;
        }
    }

    /// Returns the connection, whether it goes to an HTTP proxy, and the
    /// Proxy-Authorization value to send on it.
    async fn connect_for_http(&self, target: &HttpTarget) -> Result<(Conn, bool, Option<String>)> {
        let mut last_error = None;

        for candidate in self.upstream_candidates(&target.url()).await? {
            let label = candidate.as_deref().unwrap_or("DIRECT");
            let attempt = async {
                let (scheme, address) = split_upstream(candidate.as_deref());
                if matches!(scheme, "http" | "https") {
                    let (conn, authorization) = self
                        .auth_handler
                        .connect_for_request(address, scheme == "https", &target.url(), &target.authority)
                        .await?;
                    return Ok((conn, true, authorization));
                }

                let stream = self.open_stream(scheme, address, &target.host_port()?).await?;
                let conn = if target.tls {
                    let host = parse_host_port(&target.host_port()?)?.0;
                    Conn::new(tls_connect(stream, &host).await?)
                } else {
                    Conn::new(stream)
                };
                Ok::<_, anyhow::Error>((conn, false, None))
            }
            .await;
            self.failed_proxies.record(candidate.as_deref(), &attempt);

            match attempt {
                Ok(connected) => return Ok(connected),
                Err(e) => {
                    tracing::warn!("HTTP request failed via {}: {}", label, e);
                    last_error = Some(e);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("No proxy attempt succeeded")))
    }

    async fn upstream_candidates(&self, url: &str) -> Result<Vec<Option<String>>> {
        let candidates =
            build_upstream_proxy_candidates(&self.config, self.pac_resolver.clone(), url).await?;
        Ok(self.failed_proxies.sort(candidates))
    }

    /// Opens a raw stream to the target, directly or through a SOCKS proxy.
    async fn open_stream(&self, scheme: &str, upstream: &str, target: &str) -> Result<TcpStream> {
        match scheme {
            "direct" => tcp_connect(&self.config, target).await,
            "socks4" | "socks5" | "socks5h" | "socks" => {
                connect_via_socks_upstream(&self.config, scheme, upstream, target).await
            }
            _ => anyhow::bail!("Unsupported upstream proxy scheme: {}", scheme),
        }
    }

    async fn establish_connect_tunnel(&self, target: &str) -> Result<Conn> {
        let candidates = self.upstream_candidates(&format!("https://{}/", target)).await?;
        let total = candidates.len();
        let mut last_error = None;

        for (index, candidate) in candidates.into_iter().enumerate() {
            let label = candidate.as_deref().unwrap_or("DIRECT");
            let (scheme, address) = split_upstream(candidate.as_deref());
            tracing::debug!("CONNECT attempt {}/{} to {} via {}", index + 1, total, target, label);

            let attempt = if matches!(scheme, "http" | "https") {
                self.auth_handler
                    .connect_tunnel(address, scheme == "https", target)
                    .await
            } else {
                self.open_stream(scheme, address, target).await.map(Conn::new)
            };
            self.failed_proxies.record(candidate.as_deref(), &attempt);

            match attempt {
                Ok(conn) => return Ok(conn),
                Err(e) => {
                    tracing::warn!(
                        "CONNECT failed via {} (attempt {}/{}): {}",
                        label,
                        index + 1,
                        total,
                        e
                    );
                    last_error = Some(e);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("No CONNECT attempt succeeded")))
    }
}

/// Where a plain HTTP request goes.
struct HttpTarget {
    method: String,
    version: String,
    tls: bool,
    authority: String,
    path: String,
}

impl HttpTarget {
    fn from_request(head: &Head) -> Result<Self> {
        let mut parts = head.start_line.split_whitespace();
        let (Some(method), Some(uri), Some(version)) = (parts.next(), parts.next(), parts.next())
        else {
            anyhow::bail!("Invalid request line");
        };

        let lower = uri.to_ascii_lowercase();
        let (tls, rest) = if lower.starts_with("http://") {
            (false, &uri[7..])
        } else if lower.starts_with("https://") {
            (true, &uri[8..])
        } else {
            (false, "")
        };

        let (authority, path) = if rest.is_empty() {
            let host = head.get("host").ok_or_else(|| {
                anyhow::anyhow!("Cannot build target URL: missing absolute URI and Host header")
            })?;
            (host, uri)
        } else {
            rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()))
        };
        // Credentials in the URL are not part of the address
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        if authority.is_empty() {
            anyhow::bail!("Missing host in the request");
        }

        Ok(HttpTarget {
            method: method.to_string(),
            version: version.to_string(),
            tls,
            authority: authority.to_string(),
            path: if path.starts_with('/') { path.to_string() } else { format!("/{}", path) },
        })
    }

    fn url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{}://{}{}", scheme, self.authority, self.path)
    }

    fn host_port(&self) -> Result<String> {
        let after_ipv6 = self.authority.rsplit(']').next().unwrap_or("");
        if after_ipv6.contains(':') {
            return Ok(self.authority.clone());
        }
        Ok(format!("{}:{}", self.authority, if self.tls { 443 } else { 80 }))
    }
}

/// Relays the interim responses and the final one. `started` tells whether the
/// client has received part of the final response.
async fn relay_response<R, W>(
    reader: &mut R,
    writer: &mut W,
    head_request: bool,
    activity: &Activity,
    started: &mut bool,
) -> Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    loop {
        let mut head = relay::read_head(reader)
            .await?
            .ok_or_else(|| anyhow::anyhow!("the server closed the connection without answering"))?;
        let status = head
            .status()
            .ok_or_else(|| anyhow::anyhow!("invalid response: {}", head.start_line))?;
        let interim = (100..200).contains(&status);

        let framing = head.response_framing(head_request)?;
        head.strip_hop_by_hop();
        if !interim {
            head.headers.push(("Connection".into(), "close".into()));
            *started = true;
        }
        writer.write_all(&head.encode()).await?;
        writer.flush().await?;
        if !interim {
            relay::copy_body(reader, writer, framing, activity).await?;
            return Ok(());
        }
    }
}

async fn send_error(client: &mut Conn, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    let _ = client.writer.write_all(response.as_bytes()).await;
    let _ = client.writer.shutdown().await;
    discard_input(client).await;
}

/// Closing a socket with unread input resets it, and the client could lose the
/// response. Read what is still coming, for a short time.
async fn discard_input(client: &mut Conn) {
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Ok(bytes) = client.reader.fill_buf().await {
            let used = bytes.len();
            if used == 0 {
                break;
            }
            client.reader.consume(used);
        }
    })
    .await;
}

pub async fn tcp_connect(config: &Config, address: &str) -> Result<TcpStream> {
    let limit = Duration::from_secs(config.connect_timeout.max(1));
    let stream = tokio::time::timeout(limit, TcpStream::connect(address))
        .await
        .map_err(|_| anyhow::anyhow!("Connection to {} timed out", address))??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

pub async fn proxy_connect(config: &Config, proxy: &str) -> Result<TcpStream> {
    tcp_connect(config, proxy)
        .await
        .map_err(|e| ProxyUnreachable::wrap(proxy, e))
}

pub async fn tls_connect(
    stream: TcpStream,
    host: &str,
) -> Result<tokio_native_tls::TlsStream<TcpStream>> {
    let connector = tokio_native_tls::TlsConnector::from(native_tls::TlsConnector::new()?);
    Ok(connector.connect(host, stream).await?)
}

/// Splits "scheme://host:port"; no upstream proxy gives the "direct" scheme.
fn split_upstream(candidate: Option<&str>) -> (&str, &str) {
    match candidate {
        None => ("direct", ""),
        Some(url) => {
            let (scheme, address) = url.split_once("://").unwrap_or(("http", url));
            (scheme, address.trim_end_matches('/'))
        }
    }
}

async fn build_upstream_proxy_candidates(
    config: &Config,
    pac_resolver: Option<Arc<PacResolver>>,
    request_url: &str,
) -> Result<Vec<Option<String>>> {
    match config.proxy_type {
        ProxyType::DIRECT => {
            tracing::debug!(
                "DIRECT mode for URL {} -> no upstream proxy",
                request_url
            );
            Ok(vec![None])
        }
        ProxyType::PAC => {
            let resolver = pac_resolver
                .ok_or_else(|| anyhow::anyhow!("PAC enabled but PacResolver not initialized"))?;
            let proxies = resolver.resolve(request_url).await?;
            let mut candidates: Vec<Option<String>> = Vec::new();

            for pac_entry in proxies {
                if let Some(proxy_url) = map_pac_entry_to_proxy_url(&pac_entry) {
                    tracing::debug!(
                        "PAC selection for URL {} -> entry '{}' -> upstream {}",
                        request_url,
                        pac_entry,
                        proxy_url
                    );
                    candidates.push(Some(proxy_url));
                    continue;
                }

                if pac_entry.trim().eq_ignore_ascii_case("DIRECT")
                    || pac_entry.trim().eq_ignore_ascii_case("direct://")
                {
                    tracing::debug!(
                        "PAC selection for URL {} -> entry 'DIRECT'",
                        request_url
                    );
                    candidates.push(None);
                } else {
                    tracing::debug!(
                        "PAC entry ignored for URL {}: '{}'",
                        request_url,
                        pac_entry
                    );
                }
            }

            if candidates.is_empty() {
                tracing::debug!(
                    "PAC returns no usable proxy for URL {} -> DIRECT",
                    request_url
                );
                return Ok(vec![None]);
            }

            Ok(candidates)
        }
        ProxyType::HTTP | ProxyType::SOCKS4 | ProxyType::SOCKS5 => {
            if bypass::matches(&config.proxy_bypass, request_url) {
                tracing::debug!("URL {} is reached without the proxy", request_url);
                return Ok(vec![None]);
            }
            if config.proxy_host.trim().is_empty() {
                return Err(anyhow::anyhow!("proxy_host est vide"));
            }

            let scheme = match config.proxy_type {
                ProxyType::HTTP => "http",
                ProxyType::SOCKS4 => "socks4",
                ProxyType::SOCKS5 => "socks5h",
                _ => unreachable!(),
            };

            let upstream = format!("{}://{}:{}", scheme, config.proxy_host, config.proxy_port);
            tracing::debug!(
                "Static proxy selected for URL {} -> {}",
                request_url,
                upstream
            );
            Ok(vec![Some(upstream)])
        }
    }
}

fn map_pac_entry_to_proxy_url(entry: &str) -> Option<String> {
    let trimmed = entry.trim();
    if trimmed.eq_ignore_ascii_case("DIRECT") || trimmed.eq_ignore_ascii_case("direct://") {
        return None;
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("socks://")
        || lower.starts_with("socks4://")
        || lower.starts_with("socks5://")
        || lower.starts_with("socks5h://")
    {
        return Some(trimmed.to_string());
    }

    let mut parts = trimmed.split_whitespace();
    let kind = parts.next()?.to_ascii_uppercase();
    let endpoint = parts.next()?;

    if parts.next().is_some() {
        return None;
    }

    let scheme = match kind.as_str() {
        "PROXY" | "HTTP" => "http",
        "SOCKS" => "socks5h",
        "SOCKS4" => "socks4",
        "SOCKS5" => "socks5h",
        _ => return None,
    };

    Some(format!("{}://{}", scheme, endpoint))
}

async fn connect_via_socks_upstream(
    config: &Config,
    socks_scheme: &str,
    upstream_host_port: &str,
    target_host_port: &str,
) -> Result<TcpStream> {
    let (host, port) = parse_host_port(target_host_port)?;
    let target = (host.as_str(), port);
    let (user, password) = (config.proxy_username.as_str(), config.proxy_password.as_str());
    let socket = proxy_connect(config, upstream_host_port).await?;

    let handshake = async {
        Ok::<_, tokio_socks::Error>(match (socks_scheme, user.is_empty()) {
            ("socks4", true) => Socks4Stream::connect_with_socket(socket, target).await?.into_inner(),
            ("socks4", false) => {
                Socks4Stream::connect_with_userid_and_socket(socket, target, user).await?.into_inner()
            }
            (_, true) => Socks5Stream::connect_with_socket(socket, target).await?.into_inner(),
            (_, false) => {
                Socks5Stream::connect_with_password_and_socket(socket, target, user, password)
                    .await?
                    .into_inner()
            }
        })
    };
    Ok(tokio::time::timeout(handshake_timeout(config), handshake)
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS handshake timed out"))??)
}

/// A proxy opens its own connection before it answers, so leave it some time
/// even when the configured socket timeout is short.
pub fn handshake_timeout(config: &Config) -> Duration {
    Duration::from_secs(config.socket_timeout.max(30))
}

pub fn parse_host_port(value: &str) -> Result<(String, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        if let Some(end_bracket) = rest.find(']') {
            let host = &rest[..end_bracket];
            let port_part = rest[end_bracket + 1..]
                .strip_prefix(':')
                .ok_or_else(|| anyhow::anyhow!("Missing port in {}", value))?;
            let port: u16 = port_part
                .parse()
                .map_err(|_| anyhow::anyhow!("Invalid port in {}", value))?;
            return Ok((host.to_string(), port));
        }
    }

    let (host, port_part) = value
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("Invalid host:port format: {}", value))?;

    let port: u16 = port_part
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid port in {}", value))?;

    Ok((host.to_string(), port))
}

fn is_dns_negative_cached(cache: &StdMutex<HashMap<String, Instant>>, host_port: &str) -> bool {
    if let Ok(mut guard) = cache.lock() {
        if let Some(stored_at) = guard.get(host_port) {
            if stored_at.elapsed() <= DNS_NEGATIVE_TTL {
                return true;
            }
            guard.remove(host_port);
        }
    }

    false
}

fn remember_dns_negative_failure(cache: &StdMutex<HashMap<String, Instant>>, host_port: &str) {
    if let Ok(mut guard) = cache.lock() {
        guard.insert(host_port.to_string(), Instant::now());
    }
}

fn is_dns_resolution_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .and_then(|io| io.raw_os_error())
            == Some(11004)
    })
}

// Extract host:port from CONNECT line
fn extract_connect_host(request_line: &str) -> Option<&str> {
    // Format: "CONNECT host:port HTTP/1.1"
    let mut parts = request_line.split_whitespace();
    if parts.next()? == "CONNECT" {
        return parts.next();
    }
    None
}
