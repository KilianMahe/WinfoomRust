// Addresses reached without the company proxy
use crate::pac::sh_exp_match;
use std::net::{IpAddr, SocketAddr};
use url::Host;

#[derive(Debug, PartialEq)]
enum Pattern {
    /// `<local>`: names without a dot
    PlainNames,
    Network(IpAddr, u8),
    /// A name and its subdomains
    Name(String),
    Wildcard(String),
}

/// Tells whether the list holds the host of `url`. Names are compared as they are
/// written: they are not resolved to find out if they belong to a network.
pub fn matches(list: &str, url: &str) -> bool {
    let Ok(url) = url::Url::parse(url) else {
        return false;
    };
    let (name, ip) = match url.host() {
        Some(Host::Domain(name)) => (name.trim_end_matches('.').to_ascii_lowercase(), None),
        Some(Host::Ipv4(ip)) => (ip.to_string(), Some(IpAddr::V4(ip))),
        Some(Host::Ipv6(ip)) => (ip.to_string(), Some(IpAddr::V6(ip))),
        None => return false,
    };

    entries(list).filter_map(parse).any(|(pattern, port)| {
        (port.is_none() || port == url.port_or_known_default())
            && match pattern {
                Pattern::PlainNames => ip.is_none() && !name.contains('.'),
                Pattern::Network(network, prefix) => ip.is_some_and(|ip| in_network(ip, network, prefix)),
                Pattern::Name(suffix) => name
                    .strip_suffix(suffix.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.')),
                Pattern::Wildcard(pattern) => sh_exp_match(&name, &pattern),
            }
    })
}

/// First entry that means nothing, to warn about it.
pub fn first_invalid(list: &str) -> Option<&str> {
    entries(list).find(|entry| parse(entry).is_none())
}

fn entries(list: &str) -> impl Iterator<Item = &str> {
    list.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|entry| !entry.is_empty())
}

fn parse(entry: &str) -> Option<(Pattern, Option<u16>)> {
    let entry = entry.to_ascii_lowercase();
    if entry == "<local>" {
        return Some((Pattern::PlainNames, None));
    }
    if let Some((network, prefix)) = entry.split_once('/') {
        let network: IpAddr = network.parse().ok()?;
        let prefix = prefix.parse().ok().filter(|prefix| *prefix <= bits(network))?;
        return Some((Pattern::Network(network, prefix), None));
    }
    if let Ok(address) = entry.parse::<SocketAddr>() {
        return Some((Pattern::Network(address.ip(), bits(address.ip())), Some(address.port())));
    }
    if let Ok(ip) = entry.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Some((Pattern::Network(ip, bits(ip)), None));
    }

    let (name, port) = match entry.split_once(':') {
        Some((name, port)) => (name, Some(port.parse().ok()?)),
        None => (entry.as_str(), None),
    };
    let known = |c: char| c.is_ascii_alphanumeric() || "-_.*?".contains(c);
    if name.trim_matches('.').is_empty() || !name.chars().all(known) {
        return None;
    }
    let pattern = if name.contains(['*', '?']) {
        Pattern::Wildcard(name.to_string())
    } else {
        Pattern::Name(name.trim_matches('.').to_string())
    };
    Some((pattern, port))
}

fn bits(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

fn in_network(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    // Both are aligned on the left, so that the prefix means the same for each
    let value = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)) << 96,
        IpAddr::V6(ip) => u128::from(ip),
    };
    let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
    ip.is_ipv4() == network.is_ipv4() && value(ip) & mask == value(network) & mask
}

#[cfg(test)]
mod tests {
    use super::{first_invalid, matches};

    #[test]
    fn names_and_wildcards() {
        for (list, host, expected) in [
            ("corp.local", "corp.local", true),
            ("corp.local", "git.corp.local", true),
            (".corp.local", "GIT.Corp.Local.", true),
            ("corp.local", "mycorp.local", false),
            ("*.corp.local", "git.corp.local", true),
            ("*.corp.local", "corp.local", false),
            ("srv-*", "srv-12", true),
            ("<local>", "intranet", true),
            ("<local>", "intranet.corp.local", false),
            ("<local>", "10.0.0.1", false),
            ("other.com; corp.local", "corp.local", true),
            ("", "corp.local", false),
        ] {
            assert_eq!(matches(list, &format!("https://{host}/")), expected, "{list} / {host}");
        }
    }

    #[test]
    fn addresses_networks_and_ports() {
        for (list, host, expected) in [
            ("10.0.0.0/8", "10.20.30.40", true),
            ("10.0.0.0/8", "11.0.0.1", false),
            ("0.0.0.0/0", "11.0.0.1", true),
            ("0.0.0.0/0", "[::1]", false),
            ("192.168.1.5", "192.168.1.5", true),
            ("192.168.1.5", "192.168.1.50", false),
            ("fd00::/8", "[fd12::1]", true),
            ("::1", "[::1]", true),
            ("registry.corp:5000", "registry.corp:5000", true),
            ("registry.corp:5000", "registry.corp", false),
            ("registry.corp:443", "registry.corp", true),
            ("10.0.0.1:8443", "10.0.0.1:8443", true),
            ("10.0.0.1:8443", "10.0.0.1", false),
        ] {
            assert_eq!(matches(list, &format!("https://{host}/")), expected, "{list} / {host}");
        }
    }

    #[test]
    fn invalid_entries_are_reported() {
        assert_eq!(first_invalid("corp.local, 10.0.0.0/8 <local>;*.lan ::1 [::1]:80 a:80"), None);
        for wrong in ["https://corp.local", "10.0.0.0/33", "corp.local:http", "a|b", "."] {
            assert_eq!(first_invalid(&format!("corp.local, {wrong}")), Some(wrong));
        }
    }
}
