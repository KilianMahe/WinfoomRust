// Application configuration
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use anyhow::Result;

const CONFIG_DIR_NAME: &str = "winfoom-rust";
const CONFIG_FILE_NAME: &str = "config.toml";
/// Copy of a file that could not be read, since the next save replaces it.
const INVALID_CONFIG_FILE_NAME: &str = "config.invalid.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ProxyType {
    HTTP,
    SOCKS4,
    SOCKS5,
    PAC,
    DIRECT,
}

impl Default for ProxyType {
    fn default() -> Self {
        ProxyType::HTTP
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum HttpAuthProtocol {
    NTLM,
    BASIC,
    KERBEROS,
}

impl Default for HttpAuthProtocol {
    fn default() -> Self {
        HttpAuthProtocol::NTLM
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    // Configuration du proxy
    pub proxy_type: ProxyType,
    pub proxy_host: String,
    pub proxy_port: u16,
    /// Addresses reached without the proxy, in HTTP and SOCKS modes
    pub proxy_bypass: String,
    
    // Port local
    pub local_port: u16,
    /// Also listen on the WSL network adapter
    pub listen_wsl: bool,
    
    // Authentification
    pub http_auth_enabled: bool,
    pub use_current_credentials: bool,
    pub proxy_username: String,
    pub proxy_password: String,
    /// The password as it is saved on Windows. Only used in the file.
    pub proxy_password_protected: String,
    pub http_auth_protocol: HttpAuthProtocol,
    pub allow_insecure_basic: bool,
    
    // Configuration PAC
    pub proxy_pac_file_location: String,
    pub pac_http_auth_protocol: Option<HttpAuthProtocol>,
    
    // Tests
    pub proxy_test_url: String,
    
    // Timeouts (en secondes)
    pub socket_timeout: u64,
    pub connect_timeout: u64,
    /// Time during which a proxy that cannot be reached is tried last
    pub blacklist_timeout: u64,

    // Cache PAC (en secondes)
    pub pac_cache_ttl_seconds: u64,
    pub pac_stale_ttl_seconds: u64,
    /// Time between two readings of the PAC file, 0 to read it only once
    pub pac_refresh_seconds: u64,
    
    // Auto-start
    pub autostart: bool,
    pub start_minimized: bool,
    pub autodetect: bool,
    
    // API
    pub api_port: u16,
    
    // Logging
    pub log_level: String,

    /// What the user must know about the file that was just read
    #[serde(skip)]
    pub load_warning: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            proxy_type: ProxyType::HTTP,
            proxy_host: String::new(),
            proxy_port: 80,
            proxy_bypass: String::new(),
            local_port: 3129,
            listen_wsl: false,
            http_auth_enabled: false,
            use_current_credentials: false,
            proxy_username: String::new(),
            proxy_password: String::new(),
            proxy_password_protected: String::new(),
            http_auth_protocol: HttpAuthProtocol::NTLM,
            allow_insecure_basic: false,
            proxy_pac_file_location: String::new(),
            pac_http_auth_protocol: None,
            proxy_test_url: "https://example.com".to_string(),
            socket_timeout: 5,
            connect_timeout: 5,
            blacklist_timeout: 200,
            pac_cache_ttl_seconds: 300,
            pac_stale_ttl_seconds: 900,
            pac_refresh_seconds: 3600,
            autostart: false,
            start_minimized: false,
            autodetect: false,
            api_port: 3128,
            log_level: "info".to_string(),
            load_warning: None,
        }
    }
}

impl Config {
    pub fn config_directory() -> Result<PathBuf> {
        let config_dir = dirs::config_dir()
            .ok_or_else(|| anyhow::anyhow!("Unable to find configuration directory"))?;

        Ok(config_dir.join(CONFIG_DIR_NAME))
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&Self::config_path()?)
    }

    fn load_from(config_path: &Path) -> Result<Self> {
        if !config_path.exists() {
            tracing::info!("Configuration not found, using default values");
            return Ok(Self::default());
        }

        let parsed = std::fs::read_to_string(config_path)
            .map_err(anyhow::Error::from)
            .and_then(|content| {
                let config = toml::from_str::<Config>(&content)?;
                let auth_is_set = content.parse::<toml::Table>()?.contains_key("http_auth_enabled");
                Ok((config, auth_is_set))
            });
        let (mut config, auth_is_set) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => {
                let copy = config_path.with_file_name(INVALID_CONFIG_FILE_NAME);
                match std::fs::copy(config_path, &copy) {
                    Ok(_) => anyhow::bail!(
                        "Unable to read config.toml. Your file was copied to {}. Cause: {}",
                        copy.display(),
                        e
                    ),
                    Err(copy_error) => anyhow::bail!(
                        "Unable to read config.toml, or to copy it ({}). Starting the proxy or saving will replace it. Cause: {}",
                        copy_error,
                        e
                    ),
                }
            }
        };
        // Only guess for a file that does not say it: "no sign-in" is a choice
        if !auth_is_set {
            config.guess_http_auth();
        }
        if !config.http_auth_enabled {
            config.use_current_credentials = false;
        }
        config.read_protected_password(config_path);

        tracing::info!("Configuration loaded from {:?}", config_path);
        Ok(config)
    }

    /// A password in clear text, from an older version or typed in the file, is
    /// used as it is and protected at once.
    #[cfg(windows)]
    fn read_protected_password(&mut self, config_path: &Path) {
        let protected = std::mem::take(&mut self.proxy_password_protected);
        if !self.proxy_password.is_empty() {
            match self.save_to(config_path) {
                Ok(()) => tracing::info!("The saved password is now protected"),
                Err(e) => tracing::warn!("Unable to protect the saved password: {}", e),
            }
        } else if !protected.is_empty() {
            match crate::secret::unprotect(&protected) {
                Ok(password) => self.proxy_password = password,
                Err(e) => {
                    self.load_warning = Some(format!(
                        "The saved password cannot be read with this Windows account. Please type it again. Cause: {}",
                        e
                    ));
                }
            }
        }
    }

    #[cfg(not(windows))]
    fn read_protected_password(&mut self, _config_path: &Path) {}

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::config_path()?)
    }

    fn save_to(&self, config_path: &Path) -> Result<()> {
        if let Some(parent) = config_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        #[allow(unused_mut)]
        let mut saved = self.clone();
        #[cfg(windows)]
        if !saved.proxy_password.is_empty() {
            saved.proxy_password_protected = crate::secret::protect(&saved.proxy_password)
                .map_err(|e| anyhow::anyhow!("Unable to protect the password: {}", e))?;
            saved.proxy_password.clear();
        }

        let content = toml::to_string_pretty(&saved)?;
        std::fs::write(config_path, content)?;
        
        tracing::info!("Configuration saved to {:?}", config_path);
        Ok(())
    }

    fn config_path() -> Result<PathBuf> {
        let config_dir = dirs::config_dir()
            .ok_or_else(|| anyhow::anyhow!("Unable to find configuration directory"))?;
        
        Ok(config_dir.join(CONFIG_DIR_NAME).join(CONFIG_FILE_NAME))
    }

    fn guess_http_auth(&mut self) {
        // Without BASIC, they are the credentials of a SOCKS proxy
        let http_credentials = self.http_auth_protocol == HttpAuthProtocol::BASIC
            && !(self.proxy_username.is_empty() && self.proxy_password.is_empty());
        self.http_auth_enabled = self.use_current_credentials || http_credentials;
    }
}

// Pour dirs
#[cfg(windows)]
mod dirs {
    use std::path::PathBuf;
    
    pub fn config_dir() -> Option<PathBuf> {
        std::env::var("APPDATA")
            .ok()
            .map(PathBuf::from)
    }
}

#[cfg(not(windows))]
mod dirs {
    use std::path::PathBuf;
    
    pub fn config_dir() -> Option<PathBuf> {
        std::env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join(".config"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unreadable_file_is_reported_and_copied() {
        let dir = std::env::temp_dir().join(format!("winfoomrust-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CONFIG_FILE_NAME);
        let broken = "proxy_host = \"proxy.company.com\"\nproxy_port = oops\n";
        std::fs::write(&path, broken).unwrap();

        let error = Config::load_from(&path).unwrap_err().to_string();
        let copy = std::fs::read_to_string(dir.join(INVALID_CONFIG_FILE_NAME)).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(error.contains(INVALID_CONFIG_FILE_NAME), "{}", error);
        assert_eq!(copy, broken);
    }

    #[test]
    fn no_sign_in_stays_so_after_a_restart() {
        let dir = std::env::temp_dir().join(format!("winfoomrust-sign-in-{}", std::process::id()));
        let path = dir.join(CONFIG_FILE_NAME);
        Config::default().save_to(&path).unwrap();
        assert!(!Config::load_from(&path).unwrap().http_auth_enabled);

        for (content, expected) in [
            // Saved by version 1.4.0 after a first start without sign-in
            ("http_auth_enabled = false\nuse_current_credentials = true\n", false),
            ("http_auth_enabled = true\nuse_current_credentials = true\n", true),
            // Without the main setting, the others decide
            ("use_current_credentials = true\n", true),
            ("proxy_host = \"proxy.company.com\"\n", false),
        ] {
            std::fs::write(&path, content).unwrap();
            let config = Config::load_from(&path).unwrap();
            assert_eq!(config.http_auth_enabled, expected, "{content}");
            assert_eq!(config.use_current_credentials, expected, "{content}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn the_password_is_never_left_in_clear_text() {
        let dir = std::env::temp_dir().join(format!("winfoomrust-password-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(CONFIG_FILE_NAME);
        // Written by version 1.2.0, which did not protect the password
        std::fs::write(
            &path,
            "http_auth_enabled = true\nuse_current_credentials = false\nhttp_auth_protocol = \"BASIC\"\n\
             proxy_username = \"user\"\nproxy_password = \"s3cret é\"\nlocal_port = 4000\n",
        )
        .unwrap();

        // The first reading protects it, and the second one reads the protected form
        for _ in 0..2 {
            let config = Config::load_from(&path).unwrap();
            assert_eq!(config.proxy_password, "s3cret é");
            assert_eq!((config.proxy_username.as_str(), config.local_port), ("user", 4000));
            assert!(config.http_auth_enabled && config.load_warning.is_none());
            assert!(!std::fs::read_to_string(&path).unwrap().contains("s3cret"));
        }

        // A file from another account
        std::fs::write(&path, "proxy_password_protected = \"AAAA\"\nproxy_username = \"user\"\n").unwrap();
        let config = Config::load_from(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(config.proxy_password.is_empty() && config.load_warning.is_some());
        assert_eq!(config.proxy_username, "user");
    }
}
