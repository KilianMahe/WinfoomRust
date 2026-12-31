// How WSL reaches this machine, and the commands to paste there
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WslNetwork {
    /// WSL shares the network of Windows: 127.0.0.1 is the same on both sides
    Mirrored,
    /// WSL has its own network, where Windows has this address
    Nat(Ipv4Addr),
    /// WSL is not running, or not installed
    NotRunning,
}

pub fn detect() -> WslNetwork {
    if is_mirrored() {
        return WslNetwork::Mirrored;
    }
    nat_address().map_or(WslNetwork::NotRunning, WslNetwork::Nat)
}

fn is_mirrored() -> bool {
    std::env::var_os("USERPROFILE")
        .map(|home| std::path::Path::new(&home).join(".wslconfig"))
        .and_then(|path| std::fs::read_to_string(path).ok())
        .is_some_and(|text| config_is_mirrored(&text))
}

fn config_is_mirrored(text: &str) -> bool {
    text.lines()
        .filter_map(|line| line.split('#').next()?.split_once('='))
        .any(|(key, value)| {
            key.trim().eq_ignore_ascii_case("networkingMode")
                && value.trim().eq_ignore_ascii_case("mirrored")
        })
}

/// Address of the "vEthernet (WSL...)" adapter, which only WSL can reach.
#[cfg(windows)]
fn nat_address() -> Option<Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 32 * 1024;

    // The list may grow between two calls
    for _ in 0..3 {
        // u64 items keep the structures aligned
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        let status = unsafe {
            GetAdaptersAddresses(AF_INET as u32, flags, std::ptr::null(), first, &mut size)
        };
        match status {
            0 => {}
            111 => continue, // ERROR_BUFFER_OVERFLOW: `size` now holds the need
            _ => return None,
        }

        // SAFETY: Windows filled `buffer` with linked structures that point into
        // it, and it outlives this loop.
        unsafe {
            let mut adapter = first as *const IP_ADAPTER_ADDRESSES_LH;
            while !adapter.is_null() {
                let mut length = 0;
                while *(*adapter).FriendlyName.add(length) != 0 {
                    length += 1;
                }
                let name = String::from_utf16_lossy(std::slice::from_raw_parts(
                    (*adapter).FriendlyName,
                    length,
                ));
                let address = (*adapter).FirstUnicastAddress;
                if name.starts_with("vEthernet (WSL") && !address.is_null() {
                    let socket = (*address).Address.lpSockaddr as *const SOCKADDR_IN;
                    let raw = (*socket).sin_addr.S_un.S_addr;
                    return Some(Ipv4Addr::from(raw.to_ne_bytes()));
                }
                adapter = (*adapter).Next;
            }
        }
        return None;
    }
    None
}

#[cfg(not(windows))]
fn nat_address() -> Option<Ipv4Addr> {
    None
}

/// Defines `proxy` in the shell. The address of Windows changes when it restarts,
/// so WSL looks it up instead of keeping a fixed value.
fn proxy_variable(network: WslNetwork, port: u16) -> String {
    match network {
        WslNetwork::Mirrored => format!("proxy=http://127.0.0.1:{port}"),
        _ => format!("proxy=http://$(ip route show default | awk '{{print $3; exit}}'):{port}"),
    }
}

/// For the programs started from a terminal. Meant for ~/.bashrc.
pub fn shell_commands(network: WslNetwork, port: u16) -> String {
    format!(
        "{}\n\
         export http_proxy=$proxy https_proxy=$proxy HTTP_PROXY=$proxy HTTPS_PROXY=$proxy\n\
         export no_proxy=localhost,127.0.0.1 NO_PROXY=localhost,127.0.0.1\n",
        proxy_variable(network, port)
    )
}

/// For a Docker Engine installed in WSL: the daemon does the pulls and pushes,
/// and it does not see the variables of the terminal.
pub fn docker_commands(network: WslNetwork, port: u16) -> String {
    format!(
        "{}\n\
         sudo mkdir -p /etc/systemd/system/docker.service.d\n\
         printf '[Service]\\nEnvironment=\"HTTP_PROXY=%s\" \"HTTPS_PROXY=%s\" \"NO_PROXY=localhost,127.0.0.1\"\\n' \"$proxy\" \"$proxy\" | sudo tee /etc/systemd/system/docker.service.d/http-proxy.conf\n\
         sudo systemctl daemon-reload && sudo systemctl restart docker\n",
        proxy_variable(network, port)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_networking_mode() {
        assert!(config_is_mirrored("[wsl2]\nnetworkingMode = Mirrored # new\n"));
        assert!(!config_is_mirrored("[wsl2]\nmemory=25GB\n#networkingMode=mirrored\n"));
        assert!(!config_is_mirrored("[wsl2]\nnetworkingMode=nat\n"));
    }

    #[test]
    fn commands_use_the_address_seen_from_wsl() {
        assert!(shell_commands(WslNetwork::Mirrored, 3129).starts_with("proxy=http://127.0.0.1:3129\n"));
        let nat = shell_commands(WslNetwork::Nat(Ipv4Addr::new(172, 20, 0, 1)), 3129);
        assert!(nat.starts_with("proxy=http://$(ip route show default | awk '{print $3; exit}'):3129\n"));
    }
}
