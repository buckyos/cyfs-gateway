//! Pure, bounded IP and network operations for pc-v1.
use std::collections::BTreeSet;
use std::net::IpAddr;

use cyfs_wasm_common::Record;
use ipnet::IpNet;
use pc::export_functions;
use serde::Deserialize;

type Result<T> = std::result::Result<T, &'static str>;
const MAX_NETWORKS: usize = 32;

fn address(text: &str) -> Result<IpAddr> {
    text.parse::<IpAddr>()
        .map(|ip| ip.to_canonical())
        .map_err(|_| "invalid_ip")
}

fn network(text: &str) -> Result<IpNet> {
    let (addr, len) = text.split_once('/').ok_or("invalid_cidr")?;
    let ip: IpAddr = addr.parse().map_err(|_| "invalid_cidr")?;
    if len.is_empty() || len.len() > 3 || !len.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_cidr");
    }
    let mut prefix: u8 = len.parse().map_err(|_| "invalid_cidr")?;
    let canonical = ip.to_canonical();
    if ip != canonical {
        // Map ::ffff:192.0.2.0/120 and 192.0.2.0/24 to the same network.
        prefix = prefix.checked_sub(96).ok_or("invalid_cidr")?;
    }
    let net = IpNet::new(canonical, prefix).map_err(|_| "invalid_cidr")?;
    if net.network() != canonical {
        return Err("host_bits_set");
    }
    Ok(net)
}

fn ip_valid(ip: &str) -> Result<bool> {
    Ok(address(ip).is_ok())
}

fn ip_normalize(ip: &str) -> Result<String> {
    Ok(address(ip)?.to_string())
}

fn ip_version(ip: &str) -> Result<i64> {
    Ok(if address(ip)?.is_ipv4() { 4 } else { 6 })
}

fn ip_is_private(ip: &str) -> Result<bool> {
    Ok(match address(ip)? {
        IpAddr::V4(ip) => ip.is_private(),
        IpAddr::V6(ip) => ip.is_unique_local(),
    })
}

fn ip_is_loopback(ip: &str) -> Result<bool> {
    Ok(address(ip)?.is_loopback())
}

fn ip_in_cidr(ip: &str, cidr: &str) -> Result<bool> {
    let ip = address(ip)?;
    Ok(network(cidr)?.contains(&ip))
}

fn ip_in_cidrs(ip: &str, cidrs: Vec<&str>) -> Result<bool> {
    let ip = address(ip)?;
    if cidrs.len() > MAX_NETWORKS {
        return Err("too_many_networks");
    }
    let mut matched = false;
    for cidr in cidrs {
        // Validate even the tail of a list whose first rule matched.
        matched |= network(cidr)?.contains(&ip);
    }
    Ok(matched)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule<'a> {
    cidr: &'a str,
    label: &'a str,
}

fn ip_classify<'a>(ip: &str, rules: Vec<Record<Rule<'a>>>) -> Result<Option<&'a str>> {
    let ip = address(ip)?;
    if rules.len() > MAX_NETWORKS {
        return Err("too_many_networks");
    }
    let mut seen = BTreeSet::new();
    let mut best = None;
    for Record(Rule { cidr, label }) in rules {
        let net = network(cidr)?;
        if label.is_empty() || label.len() > 64 {
            return Err("invalid_label");
        }
        if !seen.insert(net) {
            return Err("duplicate_network");
        }
        if net.contains(&ip) && best.is_none_or(|(len, _)| net.prefix_len() > len) {
            best = Some((net.prefix_len(), label));
        }
    }
    Ok(best.map(|(_, label)| label))
}

export_functions!(
    ip_valid(ip),
    ip_normalize(ip),
    ip_version(ip),
    ip_is_private(ip),
    ip_is_loopback(ip),
    ip_in_cidr(ip, cidr),
    ip_in_cidrs(ip, cidrs),
    ip_classify(ip, rules),
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_boundaries_and_families() {
        for (ip, cidr, expected) in [
            ("255.255.255.255", "0.0.0.0/0", true),
            ("::1", "0.0.0.0/0", false),
            ("2001:db8::1", "::/0", true),
            ("::ffff:10.0.0.1", "::/0", false),
            ("192.0.2.1", "::ffff:192.0.2.1/128", true),
            ("192.0.2.2", "192.0.2.1/32", false),
            ("2001:db8::1", "2001:db8::1/128", true),
            ("2001:db8:0:8000::", "2001:db8::/49", false),
        ] {
            assert_eq!(ip_in_cidr(ip, cidr), Ok(expected), "{ip} {cidr}");
        }
        for cidr in [
            "::/129",
            "::ffff:0:0/95",
            "0.0.0.0/33",
            "::/+1",
            "::/2/3",
            "::",
            "::/",
        ] {
            assert_eq!(network(cidr), Err("invalid_cidr"), "{cidr}");
        }
        assert_eq!(network("::1/0"), Err("host_bits_set"));
    }

    #[test]
    fn classify_is_order_independent_and_bounded() {
        let networks = (0..MAX_NETWORKS)
            .map(|i| format!("10.0.0.{i}/32"))
            .collect::<Vec<_>>();
        let rules = networks
            .iter()
            .map(|cidr| {
                Record(Rule {
                    cidr,
                    label: "exact",
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(ip_classify("10.0.0.31", rules), Ok(Some("exact")));
        let default = || {
            Record(Rule {
                cidr: "0.0.0.0/0",
                label: "any",
            })
        };
        let specific = || {
            Record(Rule {
                cidr: "10.0.0.0/8",
                label: "local",
            })
        };
        for rules in [vec![default(), specific()], vec![specific(), default()]] {
            assert_eq!(ip_classify("10.1.2.3", rules), Ok(Some("local")));
        }
        assert_eq!(
            ip_classify("::1", (0..33).map(|_| default()).collect()),
            Err("too_many_networks")
        );
        assert_eq!(
            ip_in_cidrs("::1", vec!["::/0"; 33]),
            Err("too_many_networks")
        );
    }
}
