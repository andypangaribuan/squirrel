/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! IP addresses and networks, for the ssh and firewall topics: does an address belong to a network, and what kind of
//! place is it.

use super::sys::wildcard_match;
use crate::util;
use std::net::IpAddr;
use std::path::Path;

/// `10.0.0.0/8`, `2001:db8::/32`, or a single address (`203.0.113.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    pub addr: IpAddr,
    pub prefix: u8,
}

pub fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(a) => (u128::from(u32::from(a)), 32),
        IpAddr::V6(a) => (u128::from(a), 128),
    }
}

/// `::ffff:203.0.113.7` is an IPv4 client on an IPv6 socket.
pub fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// An address as programs print it: `[::1]`, `fe80::1%eth0`, `::ffff:10.0.0.1`.
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    let t = text.trim().trim_start_matches('[').trim_end_matches(']');
    t.split('%').next()?.parse().ok().map(unmapped)
}

impl Network {
    pub fn parse(text: &str) -> Option<Self> {
        let (addr, prefix) = match text.trim().split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().ok()?, p.parse::<u8>().ok()?),
            None => {
                let a: IpAddr = text.trim().parse().ok()?;
                (a, bits(a).1)
            }
        };
        (prefix <= bits(addr).1).then_some(Network { addr, prefix })
    }

    /// One address.
    pub fn single(addr: IpAddr) -> Self {
        Network { addr, prefix: bits(addr).1 }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ((net, width), (ip, ip_width)) = (bits(self.addr), bits(ip));
        if width != ip_width {
            return false;
        }
        let host_bits = u32::from(width - self.prefix);
        host_bits >= 128 || net >> host_bits == ip >> host_bits
    }

    /// Every address there is: `0.0.0.0/0`, `::/0`.
    pub fn is_everyone(&self) -> bool {
        self.prefix == 0
    }

    /// The network itself, without the host part of an address in it: `10.8.0.7/24` → `10.8.0.0/24`.
    pub fn masked(&self) -> Network {
        let host = u32::from(bits(self.addr).1 - self.prefix);
        let keep = |v: u128| if host >= 128 { 0 } else { (v >> host) << host };
        let addr = match self.addr {
            IpAddr::V4(a) => IpAddr::V4(std::net::Ipv4Addr::from(keep(u128::from(u32::from(a))) as u32)),
            IpAddr::V6(a) => IpAddr::V6(std::net::Ipv6Addr::from(keep(u128::from(a)))),
        };
        Network { addr, prefix: self.prefix }
    }
}

/// `203.0.113.7`, `10.8.0.0/24`: a single address without its prefix.
impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.prefix == bits(self.addr).1 { write!(f, "{}", self.addr) } else { write!(f, "{}/{}", self.addr, self.prefix) }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The interfaces of this server
// ---------------------------------------------------------------------------------------------------------------------

/// A network interface that is not the loopback.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    /// Its own addresses, with the network each one is in. Link-local IPv6 (`fe80::`) is left out: every interface has
    /// one, and only its direct neighbours reach it.
    pub nets: Vec<Network>,
    /// The other networks behind it, by the routes: another site behind a VPN, the clients of a VPN that runs in a container.
    pub routes: Vec<Network>,
    /// A default route leaves through it: this is where the internet is.
    pub outside: bool,
    /// It carries its traffic inside other packets: WireGuard, OpenVPN's tun device, PPP.
    pub tunnel: bool,
    /// A network card is behind it: a bridge with one in it leads to other machines.
    pub card: bool,
}

impl Interface {
    /// A bridge for the containers and virtual machines of this server. By its name `br-…` can be a LAN as well (`br-lan`), or
    /// the way to the internet (`br-ex`).
    pub fn is_for_guests(&self) -> bool {
        is_guest_bridge(&self.name) && !self.outside && !(self.card && self.name.starts_with("br-"))
    }

    /// The networks behind it. An address of its own without a network, as Tailscale has it, says nothing about the others.
    pub fn behind(&self) -> impl Iterator<Item = &Network> {
        self.nets.iter().filter(|n| n.prefix < if n.addr.is_ipv6() { 128 } else { 32 }).chain(&self.routes)
    }
}

/// `ip -o addr show` and the routes (`ip -o route show`, `ip -6 -o route show`).
pub fn parse_interfaces(addrs: &str, routes: &str) -> Vec<Interface> {
    let outside: Vec<&str> = routes
        .lines()
        .filter(|l| l.starts_with("default"))
        .flat_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            words.windows(2).filter(|w| w[0] == "dev").map(|w| w[1]).collect::<Vec<_>>()
        })
        .collect();
    let mut out: Vec<Interface> = Vec::new();
    for line in addrs.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let [_, name, "inet" | "inet6", addr, ..] = words.as_slice() else { continue };
        let name = name.trim_end_matches(':').split('@').next().unwrap_or("").to_string();
        let Some(net) = Network::parse(addr) else { continue };
        if name == "lo" || net.addr.is_loopback() || is_link_local(net.addr) {
            continue;
        }
        match out.iter_mut().find(|i| i.name == name) {
            Some(i) => i.nets.push(net),
            None => out.push(Interface { outside: outside.contains(&name.as_str()), name, nets: vec![net], ..Default::default() }),
        }
    }
    for line in routes.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(net) = words.first().and_then(|to| Network::parse(to)).filter(|n| !n.is_everyone() && !is_link_local(n.addr)) else {
            continue;
        };
        let device = words.windows(2).find(|w| w[0] == "dev").map(|w| w[1]);
        let Some(i) = out.iter_mut().find(|i| Some(i.name.as_str()) == device) else { continue };
        if !i.nets.iter().any(|own| own.masked() == net) && !i.routes.contains(&net) {
            i.routes.push(net);
        }
    }
    out
}

/// `fe80::…`: every interface has such an address.
pub fn is_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80)
}

pub fn read_interfaces() -> Vec<Interface> {
    let read = |cmd: &str| util::exec(cmd, false, false).1;
    // (a router may have a million of them, and the default ones can come last)
    let routes = |family: &str| read(&format!("ip {f} -o route show default; ip {f} -o route show | head -n 2000", f = family));
    let mut out = parse_interfaces(&read("ip -o addr show 2>/dev/null"), &[routes("-4"), routes("-6")].join("\n"));
    for i in &mut out {
        let device = Path::new(NET_DEVICES).join(&i.name);
        (i.tunnel, i.card) = (is_tunnel(&device), has_card(&device, 4));
    }
    out
}

/// The kernel's folder of network devices.
const NET_DEVICES: &str = "/sys/class/net";

/// What the kernel says about a device, whatever its name is: a tun device, or a link without addresses of its own kind
/// (512 PPP, 768 / 769 / 776 / 778 IP in IP, 65534 none, as WireGuard has it).
fn is_tunnel(device: &Path) -> bool {
    let kind = std::fs::read_to_string(device.join("type")).unwrap_or_default();
    device.join("tun_flags").exists() || matches!(kind.trim(), "512" | "768" | "769" | "776" | "778" | "65534")
}

/// It is a network card, or has one in it or below it: a bridge, a bond, a VLAN.
fn has_card(device: &Path, depth: u8) -> bool {
    let below =
        || std::fs::read_dir(device).into_iter().flatten().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("lower_"));
    device.join("device").exists() || (depth > 0 && below().any(|e| has_card(&e.path(), depth - 1)))
}

/// Something is plugged into this bridge now: a running container or virtual machine. Unknown counts as yes.
pub fn has_guests(bridge: &str) -> bool {
    std::fs::read_dir(Path::new(NET_DEVICES).join(bridge).join("brif")).map_or(true, |mut list| list.next().is_some())
}

/// The word for "from everywhere" where places are asked for.
pub const ANYONE: &str = "anyone";

/// Where connections may come from: an address or network, an interface, or both (`10.8.0.0/24@wg0`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Place {
    pub net: Option<Network>,
    pub iface: Option<String>,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.net, &self.iface) {
            (Some(n), Some(i)) => write!(f, "{}@{}", n, i),
            (Some(n), None) => write!(f, "{}", n),
            (None, Some(i)) => write!(f, "{}", i),
            (None, None) => write!(f, "{}", ANYONE),
        }
    }
}

/// `anyone` (`None`), or a list of places: `203.0.113.7, 10.8.0.0/24, tailscale0`. An interface has to exist, as far as
/// this system can tell: a typo there would shut everybody out.
pub fn parse_places(raw: &str) -> Result<Option<Vec<Place>>, String> {
    let known = |name: &str| !Path::new(NET_DEVICES).is_dir() || Path::new(NET_DEVICES).join(name).exists();
    parse_places_with(raw, &known)
}

fn parse_places_with(raw: &str, known_iface: &dyn Fn(&str) -> bool) -> Result<Option<Vec<Place>>, String> {
    let words: Vec<&str> = raw.split([',', ' ']).map(str::trim).filter(|w| !w.is_empty() && *w != "on" && *w != "from").collect();
    if words.is_empty() {
        return Err("enter anyone, or addresses, networks and interfaces: 203.0.113.7, 10.8.0.0/24, tailscale0".into());
    }
    if words.len() == 1 && ["anyone", "any", "anywhere", "all", "everyone"].contains(&words[0].to_ascii_lowercase().as_str()) {
        return Ok(None);
    }
    let mut out: Vec<Place> = Vec::new();
    for word in words {
        let (net, iface) = match word.split_once('@') {
            Some((net, iface)) => (Some(net), Some(iface)),
            None if Network::parse(word).is_some() => (Some(word), None),
            None => (None, Some(word)),
        };
        let net = match net {
            Some(text) => match Network::parse(text) {
                Some(n) if n.is_everyone() => return Err(format!("{} is every address: write {} for that", text, ANYONE)),
                Some(n) => Some(n.masked()),
                None => return Err(format!("'{}' is no address or network, e.g. 203.0.113.7, 10.8.0.0/24", text)),
            },
            None => None,
        };
        if let Some(name) = iface {
            let plain = !name.is_empty() && name.len() <= 15 && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
            if !plain || name == "lo" || !known_iface(name) {
                return Err(format!("'{}' is no address, network or interface of this server (see: ip -br addr)", name));
            }
        }
        let place = Place { net, iface: iface.map(str::to_string) };
        if !out.contains(&place) {
            out.push(place);
        }
    }
    Ok(Some(out))
}

/// The list as sq writes it, for a prompt or a flag.
pub fn normalize_places(raw: &str) -> Result<String, String> {
    Ok(match parse_places(raw)? {
        Some(places) => places.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(","),
        None => ANYONE.to_string(),
    })
}

/// The name of a bridge that containers or virtual machines of this server are connected to. For an interface that is there,
/// ask `Interface::is_for_guests`.
pub fn is_guest_bridge(name: &str) -> bool {
    const PREFIXES: &[&str] =
        &["docker", "br-", "podman", "cni", "nerdctl", "lxdbr", "lxcbr", "incusbr", "virbr", "flannel", "cali", "kube"];
    PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Docker's own bridges: Docker gives containers on them their addresses and DNS without asking this server's ports, and a
/// network that is created again gets a bridge with another name.
pub fn is_docker_bridge(name: &str) -> bool {
    name.starts_with("docker") || name.starts_with("br-")
}

/// An address the internet can route to. IPv4 behind a cloud provider's NAT looks private: ask for the interface instead.
pub fn is_global_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(a) if a.segments()[0] & 0xe000 == 0x2000)
}

/// What makes sshd refuse an OpenSSH pattern list as a whole: an empty entry (`10.0.0.0/8,`), or one that looks like a
/// network and is none (`203.0.113.7/24`: the bits behind the mask are set).
pub fn refused_list(list: &str) -> Option<String> {
    let odd = |p: &str| match p.split_once('/') {
        Some((ip, bits)) if ip.parse::<IpAddr>().is_ok() && bits.parse::<u8>().is_ok_and(|b| b <= 128) => {
            Network::parse(p).is_none_or(|net| net.masked() != net)
        }
        _ => false,
    };
    let mut entries = list.split(',').map(|entry| entry.strip_prefix('!').unwrap_or(entry));
    let bad = entries.find(|p| p.is_empty() || odd(p))?;
    Some(if bad.is_empty() { "an empty entry".to_string() } else { format!("{}, which is no network", util::printable(bad, 40)) })
}

/// An OpenSSH pattern list for addresses (`from="10.0.0.0/8,!10.0.0.5,192.168.1.*"`): may this address use it?
/// `None` when only host names could decide, which sq does not look up. A space belongs to its entry, as sshd reads it: an
/// entry with one matches nothing.
pub fn pattern_list_allows(list: &str, ip: IpAddr) -> Option<bool> {
    let text = ip.to_string();
    let (mut allowed, mut names) = (false, false);
    for pattern in list.split(',') {
        let (negated, p) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        let hit = match Network::parse(p) {
            _ if p.contains(char::is_whitespace) => false,
            Some(net) => net.contains(ip),
            None if p.chars().all(|c| c.is_ascii_hexdigit() || ".:*?".contains(c)) => wildcard_match(p, &text),
            None => {
                names = true;
                false
            }
        };
        match (hit, negated) {
            // a negated match refuses, whatever else is in the list
            (true, true) => return Some(false),
            (true, false) => allowed = true,
            _ => {}
        }
    }
    if allowed || !names { Some(allowed) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn test_lists_sshd_refuses() {
        for (list, odd) in [
            ("203.0.113.0/24,!10.0.0.5", None),
            ("203.0.113.7/24", Some("203.0.113.7/24, which is no network")),
            ("10.0.0.0/8,!10.0.0.5/16", Some("10.0.0.5/16, which is no network")),
            ("203.0.113.7/33", Some("203.0.113.7/33, which is no network")),
            ("2001:db8::/32,2001:db8::1/64", Some("2001:db8::1/64, which is no network")),
            ("203.0.113.7/32,vpn.example,192.168.1.*,a/b, 10.0.0.1", None),
            ("203.0.113.7,", Some("an empty entry")),
            ("203.0.113.7,!,10.0.0.1", Some("an empty entry")),
            ("", Some("an empty entry")),
        ] {
            assert_eq!(refused_list(list).as_deref(), odd, "{}", list);
        }
    }

    #[test]
    fn test_networks() {
        let n = Network::parse("10.8.0.0/16").unwrap();
        assert!(n.contains(ip("10.8.3.4")) && !n.contains(ip("10.9.0.1")) && !n.contains(ip("2001:db8::1")));
        assert!(Network::parse("203.0.113.7").unwrap().contains(ip("203.0.113.7")));
        let v6 = Network::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(ip("2001:db8:1::5")) && !v6.contains(ip("2001:db9::1")));
        assert!(Network::parse("0.0.0.0/0").unwrap().is_everyone() && Network::parse("::/0").unwrap().contains(ip("::1")));
        assert!(Network::parse("10.0.0.0/33").is_none() && Network::parse("example.com").is_none() && Network::parse("").is_none());
    }

    #[test]
    fn test_parse_ip_as_printed() {
        assert_eq!(parse_ip("[::1]"), Some(ip("::1")));
        assert_eq!(parse_ip("fe80::1%eth0"), Some(ip("fe80::1")));
        assert_eq!(parse_ip("::ffff:10.0.0.1"), Some(ip("10.0.0.1")));
        assert_eq!(parse_ip("*"), None);
    }

    #[test]
    fn test_interfaces() {
        let addrs = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n\
                     2: ens3    inet 10.0.0.5/32 metric 100 scope global dynamic ens3\\       valid_lft 2674sec preferred_lft 2674sec\n\
                     2: ens3    inet6 2001:db8:1::5/64 scope global \\       valid_lft forever preferred_lft forever\n\
                     2: ens3    inet6 fe80::5054:ff:fe12:3456/64 scope link \\       valid_lft forever preferred_lft forever\n\
                     5: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\\       valid_lft forever preferred_lft forever\n\
                     7: wg0    inet 10.8.0.1 peer 10.8.0.2/32 scope global wg0\\       valid_lft forever preferred_lft forever\n\
                     9: veth0a1b2c3@if8    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever\n";
        let routes = "default via 10.0.0.1 dev ens3 proto dhcp src 10.0.0.5 metric 100\ndefault via fe80::1 dev ens3 proto ra\n";
        let list = parse_interfaces(addrs, routes);
        assert_eq!(
            list.iter().map(|i| (i.name.as_str(), i.outside)).collect::<Vec<_>>(),
            [("ens3", true), ("docker0", false), ("wg0", false)]
        );
        assert_eq!(list[0].nets.iter().map(|n| n.to_string()).collect::<Vec<_>>(), ["10.0.0.5", "2001:db8:1::5/64"]);
        assert!(list[1].nets[0].contains(ip("172.17.0.9")));
        assert!(list.iter().all(|i| i.routes.is_empty()));
        // what else is behind them: another site, a single address, the clients of a VPN in a container
        let more = "172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n\
                    192.168.50.0/24 dev wg0 scope link\n10.8.0.9 dev wg0 scope link\n\
                    10.9.0.0/24 via 172.17.0.5 dev docker0\n10.0.0.1 dev ens3 proto dhcp scope link src 10.0.0.5 metric 100\n\
                    blackhole 10.42.0.0/26 proto bird\nfd17::/64 dev docker0 proto kernel metric 256 pref medium\n\
                    fe80::/64 dev docker0 proto kernel metric 256 pref medium\n10.77.0.0/16 dev gone0 scope link\n";
        let list = parse_interfaces(addrs, &format!("{}{}", routes, more));
        let behind = |i: usize| list[i].behind().map(|n| n.masked().to_string()).collect::<Vec<_>>();
        assert_eq!(behind(0), ["2001:db8:1::/64", "10.0.0.1"]);
        assert_eq!(behind(1), ["172.17.0.0/16", "10.9.0.0/24", "fd17::/64"]);
        assert_eq!(behind(2), ["192.168.50.0/24", "10.8.0.9"]);
        // two uplinks in one route
        let two = parse_interfaces(
            "2: eth0    inet 192.0.2.5/24 scope global eth0\n3: eth1    inet 198.51.100.5/24 scope global eth1\n",
            "default proto static \\\tnexthop via 192.0.2.1 dev eth0 weight 1 \\\tnexthop via 198.51.100.1 dev eth1 weight 1\n",
        );
        assert!(two.iter().all(|i| i.outside));
        assert!(is_guest_bridge("br-0123456789ab") && is_guest_bridge("docker0") && !is_guest_bridge("tailscale0"));
        assert!(is_global_v6(ip("2a01:4f8::1")) && !is_global_v6(ip("fd00::1")) && !is_global_v6(ip("10.0.0.1")));
    }

    #[test]
    fn test_devices() {
        let dir = std::env::temp_dir().join(format!("sq-net-devices-{}", std::process::id()));
        for (name, kind, file) in [("wg0", "65534", ""), ("tap0", "1", "tun_flags"), ("eth0", "1", ""), ("ppp0", "512", "")] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            std::fs::write(dir.join(name).join("type"), format!("{}\n", kind)).unwrap();
            if !file.is_empty() {
                std::fs::write(dir.join(name).join(file), "0x1002\n").unwrap();
            }
        }
        let tunnels: Vec<bool> = ["wg0", "tap0", "eth0", "ppp0", "gone"].iter().map(|n| is_tunnel(&dir.join(n))).collect();
        // a card; one in a bridge, below a VLAN and a bond; a bridge of containers, and one with nothing in it
        for made in ["eth0/device", "br-lan/lower_eth0.20/lower_bond0/lower_eth0/device", "br-0123456789ab/lower_veth1", "br-empty/brif"] {
            std::fs::create_dir_all(dir.join(made)).unwrap();
        }
        let cards: Vec<bool> =
            ["eth0", "br-lan", "br-0123456789ab", "br-empty", "gone"].iter().map(|n| has_card(&dir.join(n), 4)).collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(tunnels, [true, true, false, true, false]);
        assert_eq!(cards, [true, true, false, false, false]);
        let bridge =
            |name: &str, card: bool, outside: bool| Interface { name: name.into(), card, outside, ..Default::default() }.is_for_guests();
        assert!(bridge("br-0123456789ab", false, false) && bridge("lxdbr0", true, false));
        assert!(
            !bridge("br-lan", true, false)
                && !bridge("br-ex", true, true)
                && !bridge("docker0", false, true)
                && !bridge("eth1", true, false)
        );
        assert!(has_guests("sq-no-such-bridge"), "not known to be empty");
        assert!(is_docker_bridge("br-0123456789ab") && is_docker_bridge("docker_gwbridge") && !is_docker_bridge("lxdbr0"));
    }

    #[test]
    fn test_places() {
        let parse = |raw: &str| parse_places_with(raw, &|name| ["wg0", "tailscale0"].contains(&name));
        let shown = |raw: &str| parse(raw).unwrap().unwrap().iter().map(|p| p.to_string()).collect::<Vec<_>>();
        assert_eq!(parse("Anyone").unwrap(), None);
        assert_eq!(shown("203.0.113.7, 10.8.0.9/24,wg0 2001:db8::/32"), ["203.0.113.7", "10.8.0.0/24", "wg0", "2001:db8::/32"]);
        assert_eq!(shown("10.8.0.0/24@wg0, on tailscale0"), ["10.8.0.0/24@wg0", "tailscale0"]);
        assert!(parse("").is_err() && parse("0.0.0.0/0").unwrap_err().contains("write anyone"));
        assert!(parse("wg1").unwrap_err().contains("'wg1' is no address, network or interface"), "a typo would shut everybody out");
        assert!(parse("lo").is_err() && parse("10.0.0.0/33").is_err() && parse("anyone,wg0").is_err());
        assert_eq!(Network::parse("2001:db8::5/64").unwrap().masked().to_string(), "2001:db8::/64");
    }

    #[test]
    fn test_pattern_lists() {
        let here = ip("10.0.0.5");
        assert_eq!(pattern_list_allows("10.0.0.0/8", here), Some(true));
        assert_eq!(pattern_list_allows("10.0.0.0/8,!10.0.0.5", here), Some(false), "a negated match refuses");
        assert_eq!(pattern_list_allows("192.168.1.*,10.0.0.?", here), Some(true));
        assert_eq!(pattern_list_allows("203.0.113.7", here), Some(false));
        assert_eq!(pattern_list_allows("*.example.com", here), None, "a host name: not looked up");
        assert_eq!(pattern_list_allows("*.example.com,10.0.0.0/8", here), Some(true));
        assert_eq!(pattern_list_allows("*", here), Some(true));
        // sshd takes the space for a part of the entry
        assert_eq!(pattern_list_allows("203.0.113.0/24, 10.0.0.5", here), Some(false));
        assert_eq!(pattern_list_allows("10.0.0.5 ,192.168.0.0/16", here), Some(false));
        assert_eq!(pattern_list_allows("10.0.0.0/8, !10.0.0.5", here), Some(true));
    }
}
