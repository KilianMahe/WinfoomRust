// Authentication management
use crate::config::Config;
use crate::config::HttpAuthProtocol;
use crate::proxy::{handshake_timeout, parse_host_port, proxy_connect, tls_connect, ProxyUnreachable};
use crate::relay::{self, Activity, Conn, Head};
use anyhow::Result;
use base64::Engine;
use tokio::io::AsyncWriteExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAuthMode {
    None,
    ManualBasic,
    WindowsCurrentCredentials,
    UnsupportedNtlmSspi,
}

pub struct AuthHandler {
    config: Config,
}

impl AuthHandler {
    pub fn new(config: Config) -> Self {
        AuthHandler { config }
    }

    /// Opens a connection to an HTTP proxy that is ready to receive a request,
    /// with the Proxy-Authorization value to add to it.
    pub async fn connect_for_request(
        &self,
        upstream: &str,
        tls: bool,
        url: &str,
        authority: &str,
    ) -> Result<(Conn, Option<String>)> {
        match self.authorization(tls)? {
            Authorization::Header(header) => Ok((self.open(upstream, tls).await?, header)),
            #[cfg(windows)]
            Authorization::Sspi => {
                let mut sspi = self.sspi_context(upstream)?;
                let mut conn = self.open(upstream, tls).await?;
                let (token, complete) = sspi.next_token(None)?;
                let header = sspi.header(&token);
                if complete {
                    return Ok((conn, Some(header)));
                }

                // NTLM authenticates the connection in two steps. The first one uses
                // an empty HEAD request: a streamed body can only be sent once.
                let head = self
                    .exchange(&mut conn, "HEAD", url, authority, Some(&header))
                    .await?;
                if head.status() != Some(407) {
                    // The proxy does not ask for authentication here
                    return Ok((self.open(upstream, tls).await?, None));
                }
                let (token, _) = sspi.next_token(Some(&sspi.challenge(&head)?))?;
                Ok((conn, Some(sspi.header(&token))))
            }
        }
    }

    /// Opens a CONNECT tunnel through an HTTP proxy.
    pub async fn connect_tunnel(&self, upstream: &str, tls: bool, target: &str) -> Result<Conn> {
        match self.authorization(tls)? {
            Authorization::Header(header) => {
                let mut conn = self.open(upstream, tls).await?;
                let head = self
                    .exchange(&mut conn, "CONNECT", target, target, header.as_deref())
                    .await?;
                accept_tunnel(conn, &head)
            }
            #[cfg(windows)]
            Authorization::Sspi => {
                let mut sspi = self.sspi_context(upstream)?;
                let mut conn = self.open(upstream, tls).await?;
                let (mut token, mut complete) = sspi.next_token(None)?;
                loop {
                    let header = sspi.header(&token);
                    let head = self
                        .exchange(&mut conn, "CONNECT", target, target, Some(&header))
                        .await?;
                    if complete || head.status() != Some(407) {
                        return accept_tunnel(conn, &head);
                    }
                    (token, complete) = sspi.next_token(Some(&sspi.challenge(&head)?))?;
                }
            }
        }
    }

    async fn open(&self, upstream: &str, tls: bool) -> Result<Conn> {
        let stream = proxy_connect(&self.config, upstream).await?;
        if !tls {
            return Ok(Conn::new(stream));
        }
        let (host, _) = parse_host_port(upstream)?;
        let stream = tls_connect(stream, &host)
            .await
            .map_err(|e| ProxyUnreachable::wrap(upstream, e))?;
        Ok(Conn::new(stream))
    }

    /// Sends a request without body and reads the response. The body of a refusal
    /// is consumed, so that the connection can carry the next request.
    async fn exchange(
        &self,
        conn: &mut Conn,
        method: &str,
        uri: &str,
        host: &str,
        authorization: Option<&str>,
    ) -> Result<Head> {
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: Keep-Alive\r\nConnection: Keep-Alive\r\n",
            method, uri, host
        );
        if let Some(value) = authorization {
            request.push_str(&format!("Proxy-Authorization: {}\r\n", value));
        }
        request.push_str("\r\n");

        let exchange = async {
            conn.writer.write_all(request.as_bytes()).await?;
            conn.writer.flush().await?;
            let head = relay::read_head(&mut conn.reader).await?.ok_or_else(|| {
                anyhow::anyhow!("Connection closed by upstream proxy while waiting for response")
            })?;
            if head.status() == Some(407) {
                let framing = head.response_framing(method == "HEAD")?;
                relay::copy_body(&mut conn.reader, &mut tokio::io::sink(), framing, &Activity::new())
                    .await?;
            }
            Ok(head)
        };
        tokio::time::timeout(handshake_timeout(&self.config), exchange)
            .await
            .map_err(|_| anyhow::anyhow!("The upstream proxy did not answer in time"))?
    }

    fn authorization(&self, tls: bool) -> Result<Authorization> {
        self.validate_auth_config(tls)?;
        match self.auth_mode() {
            ProxyAuthMode::None => Ok(Authorization::Header(None)),
            ProxyAuthMode::ManualBasic => {
                let token = base64::engine::general_purpose::STANDARD.encode(format!(
                    "{}:{}",
                    self.config.proxy_username, self.config.proxy_password
                ));
                Ok(Authorization::Header(Some(format!("Basic {}", token))))
            }
            #[cfg(windows)]
            ProxyAuthMode::WindowsCurrentCredentials => Ok(Authorization::Sspi),
            #[cfg(not(windows))]
            ProxyAuthMode::WindowsCurrentCredentials => {
                anyhow::bail!("SSPI handshake not available outside Windows")
            }
            ProxyAuthMode::UnsupportedNtlmSspi => anyhow::bail!(
                "Manual NTLM/Kerberos credentials are not supported. Use Windows current credentials."
            ),
        }
    }

    #[cfg(windows)]
    fn sspi_context(&self, upstream: &str) -> Result<WindowsSspiContext> {
        let (host, _) = parse_host_port(upstream)?;
        WindowsSspiContext::new(self.config.http_auth_protocol.clone(), &host)
    }

    pub fn auth_mode(&self) -> ProxyAuthMode {
        if !self.config.http_auth_enabled {
            return ProxyAuthMode::None;
        }

        if self.config.use_current_credentials
            && matches!(
                self.config.http_auth_protocol,
                HttpAuthProtocol::NTLM | HttpAuthProtocol::KERBEROS
            )
        {
            return ProxyAuthMode::WindowsCurrentCredentials;
        }

        let auth_requested = self.config.use_current_credentials
            || !self.config.proxy_username.is_empty()
            || !self.config.proxy_password.is_empty();

        if auth_requested
            && matches!(
                self.config.http_auth_protocol,
                HttpAuthProtocol::NTLM | HttpAuthProtocol::KERBEROS
            )
        {
            return ProxyAuthMode::UnsupportedNtlmSspi;
        }

        if self.config.use_current_credentials {
            ProxyAuthMode::WindowsCurrentCredentials
        } else if !self.config.proxy_username.is_empty() {
            ProxyAuthMode::ManualBasic
        } else {
            ProxyAuthMode::None
        }
    }

    fn validate_auth_config(&self, tls: bool) -> Result<()> {
        if !self.config.http_auth_enabled {
            return Ok(());
        }

        if self.config.use_current_credentials
            && matches!(self.config.http_auth_protocol, HttpAuthProtocol::BASIC)
        {
            anyhow::bail!(
                "Current credentials with BASIC is not supported. Use NTLM/Kerberos or manual BASIC credentials."
            );
        }

        if !self.config.use_current_credentials
            && matches!(
                self.config.http_auth_protocol,
                HttpAuthProtocol::NTLM | HttpAuthProtocol::KERBEROS
            )
        {
            anyhow::bail!(
                "Manual NTLM/Kerberos credentials are not supported. Use Windows current credentials."
            );
        }

        if matches!(self.config.http_auth_protocol, HttpAuthProtocol::BASIC) {
            if self.config.proxy_username.trim().is_empty() {
                anyhow::bail!("proxy_username is required for BASIC authentication");
            }

            if self.config.proxy_password.is_empty() {
                anyhow::bail!("proxy_password is required for BASIC authentication");
            }

            if !self.config.allow_insecure_basic && !tls {
                anyhow::bail!(
                    "BASIC auth over an unencrypted proxy is blocked. Use an https proxy URL or set allow_insecure_basic=true."
                );
            }
        }

        Ok(())
    }
}

/// How to authenticate to the upstream proxy.
enum Authorization {
    /// A fixed header value, or none
    Header(Option<String>),
    /// A handshake with the credentials of the Windows session
    #[cfg(windows)]
    Sspi,
}

fn accept_tunnel(conn: Conn, head: &Head) -> Result<Conn> {
    match head.status() {
        Some(200..=299) => Ok(conn),
        _ => anyhow::bail!("CONNECT refused by upstream: {}", head.start_line),
    }
}

#[cfg(windows)]
struct WindowsSspiContext {
    credential: windows_sys::Win32::Security::Credentials::SecHandle,
    context: Option<windows_sys::Win32::Security::Credentials::SecHandle>,
    target_name: Vec<u16>,
    scheme: &'static str,
}

#[cfg(windows)]
impl WindowsSspiContext {
    fn new(protocol: HttpAuthProtocol, proxy_host: &str) -> Result<Self> {
        let (package, scheme) = match protocol {
            HttpAuthProtocol::NTLM => ("NTLM", "NTLM"),
            HttpAuthProtocol::KERBEROS => ("Negotiate", "Negotiate"),
            HttpAuthProtocol::BASIC => anyhow::bail!("SSPI not required for BASIC"),
        };

        if proxy_host.trim().is_empty() {
            anyhow::bail!("proxy_host is empty for SSPI handshake");
        }

        let target_spn = format!("HTTP/{}", proxy_host);
        let mut target_name: Vec<u16> = target_spn.encode_utf16().collect();
        target_name.push(0);

        let mut package_name: Vec<u16> = package.encode_utf16().collect();
        package_name.push(0);

        let mut credential = windows_sys::Win32::Security::Credentials::SecHandle {
            dwLower: 0,
            dwUpper: 0,
        };
        let mut expiry: i64 = 0;

        let status = unsafe {
            windows_sys::Win32::Security::Authentication::Identity::AcquireCredentialsHandleW(
                std::ptr::null_mut(),
                package_name.as_mut_ptr(),
                windows_sys::Win32::Security::Authentication::Identity::SECPKG_CRED_OUTBOUND,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                None,
                std::ptr::null_mut(),
                &mut credential,
                &mut expiry,
            )
        };

        if status != 0 {
            anyhow::bail!("AcquireCredentialsHandleW failed: 0x{:08X}", status as u32);
        }

        Ok(Self {
            credential,
            context: None,
            target_name,
            scheme,
        })
    }

    fn header(&self, token: &[u8]) -> String {
        format!(
            "{} {}",
            self.scheme,
            base64::engine::general_purpose::STANDARD.encode(token)
        )
    }

    /// Finds the token sent by the proxy to continue the handshake.
    fn challenge(&self, head: &Head) -> Result<Vec<u8>> {
        head.get_all("proxy-authenticate")
            .flat_map(|value| value.split(','))
            .filter_map(|part| part.trim().split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(self.scheme))
            .find_map(|(_, token)| {
                base64::engine::general_purpose::STANDARD.decode(token.trim()).ok()
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "The proxy refused {} authentication (Proxy-Authenticate: {})",
                    self.scheme,
                    head.get_all("proxy-authenticate").collect::<Vec<_>>().join(", ")
                )
            })
    }

    /// Returns the next token to send, and whether it is the last one.
    fn next_token(&mut self, challenge: Option<&[u8]>) -> Result<(Vec<u8>, bool)> {
        let mut output_buffer = windows_sys::Win32::Security::Authentication::Identity::SecBuffer {
            cbBuffer: 0,
            BufferType: windows_sys::Win32::Security::Authentication::Identity::SECBUFFER_TOKEN,
            pvBuffer: std::ptr::null_mut(),
        };
        let mut output_desc = windows_sys::Win32::Security::Authentication::Identity::SecBufferDesc {
            ulVersion: windows_sys::Win32::Security::Authentication::Identity::SECBUFFER_VERSION,
            cBuffers: 1,
            pBuffers: &mut output_buffer,
        };

        let mut input_buffer_opt = challenge.map(|token| {
            windows_sys::Win32::Security::Authentication::Identity::SecBuffer {
                cbBuffer: token.len() as u32,
                BufferType: windows_sys::Win32::Security::Authentication::Identity::SECBUFFER_TOKEN,
                pvBuffer: token.as_ptr() as *mut _,
            }
        });
        let mut input_desc_opt = input_buffer_opt.as_mut().map(|input_buffer| {
            windows_sys::Win32::Security::Authentication::Identity::SecBufferDesc {
                ulVersion: windows_sys::Win32::Security::Authentication::Identity::SECBUFFER_VERSION,
                cBuffers: 1,
                pBuffers: input_buffer,
            }
        });

        let mut new_context = windows_sys::Win32::Security::Credentials::SecHandle {
            dwLower: 0,
            dwUpper: 0,
        };
        let mut attrs: u32 = 0;
        let mut expiry: i64 = 0;

        let status = unsafe {
            windows_sys::Win32::Security::Authentication::Identity::InitializeSecurityContextW(
                &mut self.credential,
                self.context
                    .as_mut()
                    .map(|ctx| ctx as *mut _)
                    .unwrap_or(std::ptr::null_mut()),
                self.target_name.as_mut_ptr(),
                windows_sys::Win32::Security::Authentication::Identity::ISC_REQ_ALLOCATE_MEMORY
                    | windows_sys::Win32::Security::Authentication::Identity::ISC_REQ_CONFIDENTIALITY
                    | windows_sys::Win32::Security::Authentication::Identity::ISC_REQ_CONNECTION,
                0,
                windows_sys::Win32::Security::Authentication::Identity::SECURITY_NATIVE_DREP,
                input_desc_opt
                    .as_mut()
                    .map(|desc| desc as *mut _)
                    .unwrap_or(std::ptr::null_mut()),
                0,
                &mut new_context,
                &mut output_desc,
                &mut attrs,
                &mut expiry,
            )
        };

        if self.context.is_none() {
            self.context = Some(new_context);
        } else if let Some(existing) = self.context.as_mut() {
            *existing = new_context;
        }

        let continue_needed =
            status == windows_sys::Win32::Foundation::SEC_I_CONTINUE_NEEDED;
        if status != 0 && !continue_needed {
            anyhow::bail!("InitializeSecurityContextW failed: 0x{:08X}", status as u32);
        }

        let token = if output_buffer.cbBuffer > 0 && !output_buffer.pvBuffer.is_null() {
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    output_buffer.pvBuffer as *const u8,
                    output_buffer.cbBuffer as usize,
                )
            };
            let out = bytes.to_vec();
            unsafe {
                windows_sys::Win32::Security::Authentication::Identity::FreeContextBuffer(output_buffer.pvBuffer);
            }
            out
        } else {
            Vec::new()
        };

        if token.is_empty() {
            anyhow::bail!("SSPI produced an empty token during handshake");
        }

        Ok((token, !continue_needed))
    }
}

#[cfg(windows)]
impl Drop for WindowsSspiContext {
    fn drop(&mut self) {
        if let Some(mut context) = self.context.take() {
            unsafe {
                windows_sys::Win32::Security::Authentication::Identity::DeleteSecurityContext(&mut context);
            }
        }

        unsafe {
            windows_sys::Win32::Security::Authentication::Identity::FreeCredentialsHandle(&mut self.credential);
        }
    }
}

