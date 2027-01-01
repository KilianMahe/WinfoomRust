// End-to-end tests: a client talks to ProxyServer, which talks to a fake
// registry or a fake corporate proxy. They mimic what `docker push` sends.
use crate::config::{Config, HttpAuthProtocol, ProxyType};
use crate::proxy::ProxyServer;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

const LAYER: usize = 20 * 1024 * 1024;

struct Recorded {
    head: String,
    body_len: usize,
}

type Log = Arc<Mutex<Vec<Recorded>>>;

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read_u8().await {
            Ok(byte) => head.push(byte),
            Err(_) => return None,
        }
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim().to_string())
    })
}

async fn read_body(stream: &mut TcpStream, head: &str) -> usize {
    if header(head, "transfer-encoding").is_some() {
        let mut total = 0;
        loop {
            let mut line = Vec::new();
            while !line.ends_with(b"\r\n") {
                line.push(stream.read_u8().await.unwrap());
            }
            let size = std::str::from_utf8(&line).unwrap().trim();
            let size = usize::from_str_radix(size, 16).unwrap();
            stream.read_exact(&mut vec![0; size + 2]).await.unwrap();
            if size == 0 {
                return total;
            }
            total += size;
        }
    }

    let length = header(head, "content-length").map_or(0, |v| v.parse().unwrap());
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    length
}

/// Answers every request with the same raw response and never closes first.
async fn fake_http_server(response: &'static str) -> (u16, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let shared = log.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let log = shared.clone();
            tokio::spawn(async move {
                while let Some(head) = read_head(&mut stream).await {
                    if header(&head, "expect").is_some() {
                        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
                    }
                    let body_len = read_body(&mut stream, &head).await;
                    log.lock().unwrap().push(Recorded { head, body_len });
                    stream.write_all(response.as_bytes()).await.unwrap();
                }
            });
        }
    });
    (port, log)
}

async fn start_proxy(change: impl FnOnce(&mut Config)) -> (ProxyServer, u16) {
    let mut config = Config {
        proxy_type: ProxyType::DIRECT,
        http_auth_enabled: false,
        socket_timeout: 1,
        ..Config::default()
    };
    change(&mut config);
    // Another test may take the free port before the proxy opens it
    for _ in 0..20 {
        let port = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        config.local_port = port;
        let mut server = ProxyServer::new(config.clone());
        match server.start().await {
            Ok(()) => return (server, port),
            Err(e) if port_is_taken(&e) => {}
            Err(e) => panic!("{e}"),
        }
    }
    panic!("no free port");
}

fn port_is_taken(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
}

fn through_basic_proxy(config: &mut Config, port: u16) {
    config.proxy_type = ProxyType::HTTP;
    config.proxy_host = "127.0.0.1".into();
    config.proxy_port = port;
    config.http_auth_enabled = true;
    config.use_current_credentials = false;
    config.http_auth_protocol = HttpAuthProtocol::BASIC;
    config.proxy_username = "user".into();
    config.proxy_password = "secret".into();
    config.allow_insecure_basic = true;
}

/// Reads until the proxy closes the connection.
async fn response(client: &mut TcpStream) -> String {
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut out))
        .await
        .expect("the proxy did not finish the response")
        .ok();
    String::from_utf8_lossy(&out).into_owned()
}

const CREATED: &str = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn uploads_a_layer_larger_than_8_mib() {
    let (registry, log) = fake_http_server(CREATED).await;
    let (_server, port) = start_proxy(|c| through_basic_proxy(c, registry)).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!("PUT http://registry.test/v2/app/blobs/uploads/1 HTTP/1.1\r\nHost: registry.test\r\nContent-Length: {LAYER}\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    let _ = client.write_all(&vec![7; LAYER]).await;

    let answer = response(&mut client).await;
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    let log = log.lock().unwrap();
    assert_eq!(log[0].body_len, LAYER);
    assert!(log[0].head.starts_with("PUT http://registry.test/v2/"), "{}", log[0].head);
    assert_eq!(header(&log[0].head, "proxy-authorization").unwrap(), "Basic dXNlcjpzZWNyZXQ=");
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_a_slow_chunked_layer() {
    let (registry, log) = fake_http_server(CREATED).await;
    let (_server, port) = start_proxy(|_| {}).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!("PATCH http://127.0.0.1:{registry}/v2/app/blobs/uploads/1 HTTP/1.1\r\nHost: 127.0.0.1:{registry}\r\nTransfer-Encoding: chunked\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    let mut chunk = b"100000\r\n".to_vec();
    chunk.extend(vec![7; 1024 * 1024]);
    chunk.extend(b"\r\n");
    for _ in 0..20 {
        if client.write_all(&chunk).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    let _ = client.write_all(b"0\r\n\r\n").await;

    let answer = response(&mut client).await;
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    let log = log.lock().unwrap();
    assert_eq!(log[0].body_len, LAYER);
    assert!(log[0].head.starts_with("PATCH /v2/"), "{}", log[0].head);
}

#[tokio::test(flavor = "multi_thread")]
async fn waits_for_a_registry_slower_than_the_socket_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let registry = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_head(&mut stream).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        stream.write_all(CREATED.as_bytes()).await.unwrap();
    });
    let (_server, port) = start_proxy(|_| {}).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!("PUT http://127.0.0.1:{registry}/v2/app/blobs/uploads/1?digest=x HTTP/1.1\r\nHost: r\r\nContent-Length: 0\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    let answer = response(&mut client).await;
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn head_keeps_the_blob_size() {
    let (registry, _log) =
        fake_http_server("HTTP/1.1 200 OK\r\nContent-Length: 12345\r\nDocker-Content-Digest: sha256:abc\r\n\r\n").await;
    let (_server, port) = start_proxy(|_| {}).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!("HEAD http://127.0.0.1:{registry}/v2/app/blobs/sha256:abc HTTP/1.1\r\nHost: r\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    let answer = response(&mut client).await;
    assert_eq!(header(&answer, "content-length").as_deref(), Some("12345"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_returned_to_the_client() {
    let (registry, log) = fake_http_server(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    let (_server, port) = start_proxy(|_| {}).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!("GET http://127.0.0.1:{registry}/v2/app/blobs/x HTTP/1.1\r\nHost: r\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    let answer = response(&mut client).await;
    assert!(answer.starts_with("HTTP/1.1 307"), "{answer}");
    assert_eq!(log.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn expect_100_continue_is_relayed() {
    let (registry, log) = fake_http_server(CREATED).await;
    let (_server, port) = start_proxy(|_| {}).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!("PUT http://127.0.0.1:{registry}/v2/x HTTP/1.1\r\nHost: r\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    let interim = tokio::time::timeout(Duration::from_secs(5), read_head(&mut client)).await;
    assert!(interim.expect("no 100 Continue").unwrap().starts_with("HTTP/1.1 100"));
    client.write_all(b"hello").await.unwrap();
    let answer = response(&mut client).await;
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    assert_eq!(log.lock().unwrap()[0].body_len, 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn listed_addresses_do_not_use_the_proxy() {
    let (proxy, proxy_log) = fake_http_server(CREATED).await;
    let (registry, registry_log) = fake_http_server(CREATED).await;
    let (_server, port) = start_proxy(|c| {
        through_basic_proxy(c, proxy);
        c.proxy_bypass = "other.test, 127.0.0.0/8".into();
    })
    .await;

    for host in [format!("127.0.0.1:{registry}"), "registry.test".to_string()] {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let head = format!("PUT http://{host}/v2/x HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        assert!(response(&mut client).await.starts_with("HTTP/1.1 201"));
    }
    // The company password must not leave with a direct request
    let direct = registry_log.lock().unwrap();
    assert_eq!(direct.len(), 1);
    assert!(direct[0].head.starts_with("PUT /v2/x "), "{}", direct[0].head);
    assert_eq!(header(&direct[0].head, "proxy-authorization"), None);
    assert_eq!(proxy_log.lock().unwrap().len(), 1);

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(format!("CONNECT 127.0.0.1:{registry} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    assert!(read_head(&mut client).await.unwrap().starts_with("HTTP/1.1 200"));
    assert_eq!(proxy_log.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_proxy_is_tried_last_for_a_while() {
    let (healthy, log) = fake_http_server(CREATED).await;
    // Reserved, but nobody listens yet: the connections are refused
    let reserved = TcpSocket::new_v4().unwrap();
    reserved.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let down = reserved.local_addr().unwrap().port();
    let path = std::env::temp_dir().join(format!("winfoomrust-down-{}.pac", std::process::id()));
    let pac = format!("function FindProxyForURL(url, host) {{ return 'PROXY 127.0.0.1:{down}; PROXY 127.0.0.1:{healthy}'; }}");
    std::fs::write(&path, pac).unwrap();
    let (_server, port) = start_proxy(|c| {
        c.proxy_type = ProxyType::PAC;
        c.proxy_pac_file_location = path.to_str().unwrap().into();
        c.blacklist_timeout = 3;
    })
    .await;
    std::fs::remove_file(&path).unwrap();

    let send = || async {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(b"GET http://registry.test/ HTTP/1.1\r\nHost: registry.test\r\n\r\n").await.unwrap();
        response(&mut client).await
    };
    assert!(send().await.starts_with("HTTP/1.1 201"));

    // It comes back, but is not used before the delay
    let listener = reserved.listen(8).unwrap();
    assert!(send().await.starts_with("HTTP/1.1 201"));
    assert_eq!(log.lock().unwrap().len(), 2);
    let early = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(early.is_err(), "the failed proxy was used too early");

    tokio::time::sleep(Duration::from_secs(3)).await;
    let (answer, ()) = tokio::join!(send(), async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_head(&mut stream).await.unwrap();
        stream.write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    });
    assert!(answer.starts_with("HTTP/1.1 202"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pac_file_that_fails_never_leads_to_a_direct_connection() {
    let (origin, log) = fake_http_server(CREATED).await;
    // A proxy reached with TLS: the first byte tells that the handshake started
    let tls_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_port = tls_proxy.local_addr().unwrap().port();
    let first_byte = tokio::spawn(async move { tls_proxy.accept().await.unwrap().0.read_u8().await.unwrap() });

    for (name, answer, reached) in [
        ("error", "missing.value".to_string(), false),
        ("unknown", "'QUIC 127.0.0.1:1'".to_string(), false),
        ("https", format!("'HTTPS 127.0.0.1:{tls_port}'"), false),
        ("null", "null".to_string(), true),
        ("direct", "'DIRECT'".to_string(), true),
    ] {
        log.lock().unwrap().clear();
        let path = std::env::temp_dir().join(format!("winfoomrust-{name}-{}.pac", std::process::id()));
        std::fs::write(&path, format!("function FindProxyForURL(url, host) {{ return {answer}; }}")).unwrap();
        let (_server, port) = start_proxy(|c| {
            c.proxy_type = ProxyType::PAC;
            c.proxy_pac_file_location = path.to_str().unwrap().into();
        })
        .await;
        std::fs::remove_file(&path).unwrap();

        // Twice, so that the second answer comes from the cache
        for _ in 0..2 {
            let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let request = format!("GET http://127.0.0.1:{origin}/ HTTP/1.1\r\nHost: r\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            let expected = if reached { "HTTP/1.1 201" } else { "HTTP/1.1 502" };
            let received = response(&mut client).await;
            assert!(received.starts_with(expected), "{name}: {received}");
        }
        assert_eq!(log.lock().unwrap().len(), if reached { 2 } else { 0 }, "{name}");
    }
    assert_eq!(first_byte.await.unwrap(), 0x16);
}

#[tokio::test(flavor = "multi_thread")]
async fn socks5_uses_the_saved_credentials() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = listener.local_addr().unwrap().port();
    let seen = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await.unwrap();
        stream.read_exact(&mut vec![0; greeting[1] as usize]).await.unwrap();
        stream.write_all(&[5, 2]).await.unwrap(); // username and password required
        let mut credentials = [0; 14];
        stream.read_exact(&mut credentials).await.unwrap();
        stream.write_all(&[1, 0]).await.unwrap();
        let mut request = [0; 5];
        stream.read_exact(&mut request).await.unwrap();
        stream.read_exact(&mut vec![0; request[4] as usize + 2]).await.unwrap();
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        credentials
    });
    let (_server, port) = start_proxy(|c| {
        c.proxy_type = ProxyType::SOCKS5;
        c.proxy_host = "127.0.0.1".into();
        c.proxy_port = socks;
        c.proxy_username = "user".into();
        c.proxy_password = "secret!".into();
    })
    .await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(b"CONNECT registry.test:443 HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(read_head(&mut client).await.unwrap().starts_with("HTTP/1.1 200"));
    assert_eq!(&seen.await.unwrap(), b"\x01\x04user\x07secret!");
}

#[tokio::test(flavor = "multi_thread")]
async fn starts_before_the_pac_file_is_reachable() {
    let (registry, _log) = fake_http_server(CREATED).await;
    let path = std::env::temp_dir().join(format!("winfoomrust-late-{}.pac", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let (_server, port) = start_proxy(|c| {
        c.proxy_type = ProxyType::PAC;
        c.proxy_pac_file_location = path.to_str().unwrap().into();
    })
    .await;
    let request = format!("GET http://127.0.0.1:{registry}/ HTTP/1.1\r\nHost: r\r\n\r\n");

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(request.as_bytes()).await.unwrap();
    let answer = response(&mut client).await;
    assert!(answer.starts_with("HTTP/1.1 502") && answer.contains("PAC file"), "{answer}");

    std::fs::write(&path, "function FindProxyForURL(url, host) { return 'DIRECT'; }").unwrap();
    let mut answer = String::new();
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        answer = response(&mut client).await;
        if answer.starts_with("HTTP/1.1 201") {
            break;
        }
    }
    std::fs::remove_file(&path).unwrap();
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_tunnel_carries_a_large_push() {
    // Fake corporate proxy: checks BASIC, then plays the registry in the tunnel.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let head = read_head(&mut stream).await.unwrap();
        assert_eq!(header(&head, "proxy-authorization").unwrap(), "Basic dXNlcjpzZWNyZXQ=");
        // The first tunnel bytes arrive glued to the proxy's own response.
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nHELLO").await.unwrap();
        // Answer only once the client has finished sending (half-closed).
        let mut body = Vec::new();
        stream.read_to_end(&mut body).await.unwrap();
        stream.write_all(format!("GOT {}", body.len()).as_bytes()).await.unwrap();
    });
    let (_server, port) = start_proxy(|c| through_basic_proxy(c, upstream)).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // The CONNECT head arrives in two packets, the second with early data.
    client.write_all(b"CONNECT registry.test:443 HTTP/1.1\r\nHost: regis").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    client.write_all(b"try.test:443\r\n\r\nearly").await.unwrap();
    assert!(read_head(&mut client).await.unwrap().starts_with("HTTP/1.1 200"));
    client.write_all(&vec![7; LAYER]).await.unwrap();
    client.shutdown().await.unwrap();
    assert_eq!(response(&mut client).await, format!("HELLOGOT {}", LAYER + 5));
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_tunnel_carries_an_ordinary_push() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_head(&mut stream).await.unwrap();
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        stream.read_exact(&mut vec![0; LAYER]).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        stream.write_all(b"created").await.unwrap();
    });
    let (_server, port) = start_proxy(|c| through_basic_proxy(c, upstream)).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(b"CONNECT registry.test:443 HTTP/1.1\r\n\r\n").await.unwrap();
    assert!(read_head(&mut client).await.unwrap().starts_with("HTTP/1.1 200"));
    client.write_all(&vec![7; LAYER]).await.unwrap();
    assert_eq!(response(&mut client).await, "created");
}

/// A minimal NTLM type 2 message, enough for Windows to compute a type 3.
#[cfg(windows)]
fn ntlm_challenge() -> String {
    use base64::Engine;
    let target_info: &[u8] = &[2, 0, 2, 0, b'D', 0, 1, 0, 2, 0, b'S', 0, 0, 0, 0, 0];
    let mut message = b"NTLMSSP\0\x02\0\0\0".to_vec();
    message.extend([2, 0, 2, 0, 56, 0, 0, 0]); // target name
    message.extend(0xE28A_8235u32.to_le_bytes()); // flags
    message.extend([1, 2, 3, 4, 5, 6, 7, 8]); // server challenge
    message.extend([0; 8]);
    message.extend([target_info.len() as u8, 0, target_info.len() as u8, 0, 58, 0, 0, 0]);
    message.extend([10, 0, 0, 0, 0, 0, 0, 15]); // version
    message.extend([b'D', 0]);
    message.extend(target_info);
    base64::engine::general_purpose::STANDARD.encode(message)
}

/// Fake NTLM proxy. The first 407 carries a body and closes the connection,
/// which many corporate proxies do; the challenge keeps it open.
#[cfg(windows)]
async fn fake_ntlm_proxy() -> (u16, Log) {
    use base64::Engine;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let shared = log.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let log = shared.clone();
            tokio::spawn(async move {
                while let Some(head) = read_head(&mut stream).await {
                    let connect = head.starts_with("CONNECT ");
                    let head_request = head.starts_with("HEAD ");
                    let body_len = read_body(&mut stream, &head).await;
                    let token = header(&head, "proxy-authorization")
                        .and_then(|v| v.strip_prefix("NTLM ").map(str::to_string))
                        .map(|v| base64::engine::general_purpose::STANDARD.decode(v).unwrap());
                    log.lock().unwrap().push(Recorded { head, body_len });
                    let page = "denied ".repeat(500);
                    let sent_page = if head_request { "" } else { page.as_str() };
                    match token.map(|t| t[8]) {
                        None => {
                            let answer = format!("HTTP/1.1 407 Auth\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: NTLM\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{sent_page}", page.len());
                            stream.write_all(answer.as_bytes()).await.unwrap();
                            return;
                        }
                        Some(1) => {
                            let answer = format!("HTTP/1.1 407 Auth\r\nProxy-Authenticate: NTLM {}\r\nContent-Length: {}\r\n\r\n", ntlm_challenge(), page.len());
                            stream.write_all(answer.as_bytes()).await.unwrap();
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            stream.write_all(sent_page.as_bytes()).await.unwrap();
                        }
                        Some(_) if connect => {
                            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\nTUNNEL").await.unwrap();
                            return;
                        }
                        Some(_) => stream.write_all(CREATED.as_bytes()).await.unwrap(),
                    }
                }
            });
        }
    });
    (port, log)
}

#[cfg(windows)]
fn through_ntlm_proxy(config: &mut Config, port: u16) {
    config.proxy_type = ProxyType::HTTP;
    config.proxy_host = "127.0.0.1".into();
    config.proxy_port = port;
    config.http_auth_enabled = true;
    config.use_current_credentials = true;
    config.http_auth_protocol = HttpAuthProtocol::NTLM;
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn ntlm_connect_opens_a_tunnel() {
    let (upstream, _log) = fake_ntlm_proxy().await;
    let (_server, port) = start_proxy(|c| through_ntlm_proxy(c, upstream)).await;
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(b"CONNECT registry.test:443 HTTP/1.1\r\n\r\n").await.unwrap();
    let answer = response(&mut client).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("TUNNEL"), "{answer}");
}

#[cfg(windows)]
#[tokio::test(flavor = "multi_thread")]
async fn ntlm_upload_sends_the_body_once() {
    let (upstream, log) = fake_ntlm_proxy().await;
    let (_server, port) = start_proxy(|c| through_ntlm_proxy(c, upstream)).await;
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!("PUT http://registry.test/v2/x HTTP/1.1\r\nHost: registry.test\r\nContent-Length: {LAYER}\r\n\r\n");
    client.write_all(head.as_bytes()).await.unwrap();
    let _ = client.write_all(&vec![7; LAYER]).await;
    let answer = response(&mut client).await;
    assert!(answer.starts_with("HTTP/1.1 201"), "{answer}");
    let log = log.lock().unwrap();
    let uploads: Vec<_> = log.iter().filter(|r| r.head.starts_with("PUT ")).map(|r| r.body_len).collect();
    assert_eq!(uploads, [LAYER]);
}

#[tokio::test(flavor = "multi_thread")]
async fn stop_closes_the_open_tunnels() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (mut server, port) = start_proxy(|_| {}).await;

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client.write_all(format!("CONNECT {target} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    let (mut remote, _) = listener.accept().await.unwrap();
    assert!(read_head(&mut client).await.unwrap().starts_with("HTTP/1.1 200"));
    client.write_all(b"ping").await.unwrap();
    remote.read_exact(&mut [0; 4]).await.unwrap();

    server.stop().await.unwrap();
    // A close or a reset both end the connection
    for stream in [&mut client, &mut remote] {
        let read = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut [0; 1])).await;
        assert!(matches!(read.expect("the tunnel is still open"), Ok(0) | Err(_)));
    }

    // The same port can be used again, once no other test holds it
    let mut restarted = server.start().await;
    for _ in 0..20 {
        if !restarted.as_ref().is_err_and(port_is_taken) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        restarted = server.start().await;
    }
    restarted.unwrap();
    TcpStream::connect(("127.0.0.1", port)).await.unwrap();
}
