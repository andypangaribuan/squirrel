/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! The packet filter rules that are really loaded (`iptables -S`, `ip6tables -S`, `nft -j list ruleset`), and one
//! question to them: who can open a connection to this port? ufw's own list shows ufw's rules only; Tailscale, a VPN
//! script or an old iptables line can let traffic in before ufw is asked. A list of ufw rules is read into the same
//! model, so it is judged the way the kernel does it: in order, and the first rule that matches decides.

use super::net::{self, Network};
use super::sys;
use serde_json::Value;
use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// ---------------------------------------------------------------------------------------------------------------------
// Sets of addresses
// ---------------------------------------------------------------------------------------------------------------------

/// Addresses of one family, as sorted ranges with a gap between them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddrSet(Vec<(u128, u128)>);

/// The lowest `n` bits set.
fn low_bits(n: u32) -> u128 {
    if n >= 128 { u128::MAX } else { (1u128 << n) - 1 }
}

impl AddrSet {
    pub fn all(v6: bool) -> Self {
        AddrSet(vec![(0, low_bits(if v6 { 128 } else { 32 }))])
    }

    fn from_ranges(mut ranges: Vec<(u128, u128)>) -> Self {
        // mostly two sorted lists behind each other, which this sort notices
        ranges.sort();
        let mut out: Vec<(u128, u128)> = Vec::new();
        for (a, b) in ranges {
            match out.last_mut() {
                Some(last) if last.1 == u128::MAX || a <= last.1 + 1 => last.1 = last.1.max(b),
                _ => out.push((a, b)),
            }
        }
        AddrSet(out)
    }

    pub fn range(from: IpAddr, to: IpAddr) -> Self {
        let ((a, wa), (b, wb)) = (net::bits(from), net::bits(to));
        AddrSet(if wa == wb && a <= b { vec![(a, b)] } else { Vec::new() })
    }

    pub fn network(n: &Network) -> Self {
        let (addr, width) = net::bits(n.addr);
        let host = low_bits(u32::from(width - n.prefix));
        AddrSet(vec![(addr & !host, addr | host)])
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let (ip, _) = net::bits(ip);
        self.0.iter().any(|(a, b)| (*a..=*b).contains(&ip))
    }

    pub fn union(&self, other: &Self) -> Self {
        Self::from_ranges(self.0.iter().chain(&other.0).copied().collect())
    }

    /// The part of a sorted list that a set can touch: with a blocklist of 50,000 addresses loaded, most questions are
    /// about one of them.
    fn near(&self, other: &Self) -> std::ops::Range<usize> {
        let (Some((first, _)), Some((_, last))) = (other.0.first(), other.0.last()) else { return 0..0 };
        self.0.partition_point(|(_, b)| b < first)..self.0.partition_point(|(a, _)| a <= last)
    }

    // both lists are sorted, with a gap between their ranges: one walk along the two is enough
    pub fn intersect(&self, other: &Self) -> Self {
        let (mine, theirs) = (&self.0[self.near(other)], &other.0[other.near(self)]);
        let (mut i, mut j, mut out) = (0, 0, Vec::new());
        while let (Some(&(a, b)), Some(&(c, d))) = (mine.get(i), theirs.get(j)) {
            let (from, to) = (a.max(c), b.min(d));
            if from <= to {
                out.push((from, to));
            }
            if b < d { i += 1 } else { j += 1 }
        }
        AddrSet(out)
    }

    pub fn subtract(&self, other: &Self) -> Self {
        let near = self.near(other);
        let mut out = Vec::with_capacity(self.0.len() + 1);
        out.extend_from_slice(&self.0[..near.start]);
        let mut j = 0;
        for &(a, b) in &self.0[near.clone()] {
            let mut from = Some(a);
            while let Some(&(c, d)) = other.0.get(j)
                && let Some(start) = from
                && c <= b
            {
                if c > start {
                    out.push((start, c - 1));
                }
                if d >= b {
                    // it may reach into the next range as well
                    from = None;
                } else {
                    from = Some(start.max(d + 1));
                    j += 1;
                }
            }
            out.extend(from.map(|start| (start, b)));
        }
        out.extend_from_slice(&self.0[near.end..]);
        AddrSet(out)
    }

    pub fn covers(&self, other: &Self) -> bool {
        other.subtract(self).is_empty()
    }

    /// Without the ranges that lie in `other` as a whole. (`10.0.0.0/8` stays one network, also when a part of it is there.)
    pub fn without_parts(&self, other: &Self) -> Self {
        AddrSet(self.0.iter().filter(|range| !other.covers(&AddrSet(vec![**range]))).copied().collect())
    }

    fn size(&self) -> f64 {
        self.0.iter().map(|(a, b)| (b - a) as f64 + 1.0).sum()
    }

    /// At least half of the addresses in use on the internet: some blocked addresses don't make a port closed.
    pub fn is_everyone(&self, v6: bool) -> bool {
        // global IPv6 addresses are all in 2000::/3
        let world = if v6 { AddrSet(vec![(1u128 << 125, (1u128 << 126) - 1)]) } else { AddrSet::all(false) };
        self.intersect(&world).size() * 2.0 >= world.size()
    }

    /// The networks that make up the set.
    pub fn networks(&self, v6: bool) -> Vec<Network> {
        let width: u32 = if v6 { 128 } else { 32 };
        let mut out = Vec::new();
        for &(first, end) in &self.0 {
            let mut start = first;
            loop {
                // the largest network that starts here and does not go past the end
                let mut host = if start == 0 { width } else { start.trailing_zeros().min(width) };
                while host > 0 && low_bits(host) > end - start {
                    host -= 1;
                }
                let addr = if v6 { IpAddr::V6(Ipv6Addr::from(start)) } else { IpAddr::V4(Ipv4Addr::from(start as u32)) };
                out.push(Network { addr, prefix: (width - host) as u8 });
                let last = start + low_bits(host);
                if last >= end {
                    break;
                }
                start = last + 1;
            }
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------------------------------

/// What a rule asks of a packet that opens a new connection from another host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cond {
    /// `Some(true)`: IPv6 only, `Some(false)`: IPv4 only.
    pub v6: Option<bool>,
    pub src: Option<AddrSet>,
    pub dst: Option<AddrSet>,
    /// Interface names (`eth+` and `eth*` stand for all that start with it); `true`: any interface but these. A rule can ask
    /// more than once (`iifname != eth0 iifname != wg0`): then all of it holds, here and in the three lists below.
    pub iface: Vec<(Vec<String>, bool)>,
    /// The one it leaves through, for traffic that passes through this server.
    pub oface: Vec<(Vec<String>, bool)>,
    /// `tcp`, `udp`, …; `true`: any protocol but these.
    pub protos: Vec<(Vec<String>, bool)>,
    /// Destination ports; `true`: any port but these.
    pub ports: Vec<(Vec<(u16, u16)>, bool)>,
    /// Can't match a new connection from another host: established traffic, the loopback, ICMP.
    pub never: bool,
    /// Matches up to a rate (`limit`), so everybody gets through sometimes.
    pub rate: bool,
    /// Conditions sq can't judge, as text: `set office src`.
    pub unknown: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Accept,
    Drop,
    Return,
    Jump(String),
    Goto(String),
    /// Logging, marking, counting: the next rule goes on.
    Next,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub cond: Cond,
    pub target: Target,
}

/// One packet that opens a connection.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a> {
    pub v6: bool,
    /// Interface it comes in on; empty when unknown.
    pub iface: &'a str,
    /// The address of this server it is sent to, when known.
    pub dst: Option<IpAddr>,
    pub proto: &'a str,
    pub port: u16,
}

fn narrow(slot: &mut Option<AddrSet>, set: AddrSet) {
    *slot = Some(match slot.take() {
        Some(old) => old.intersect(&set),
        None => set,
    });
}

/// `eth0`, or all that start with the text before `+` (iptables, ufw) or `*` (nftables).
fn iface_matches(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix(['+', '*']) {
        Some(start) => name.starts_with(start),
        None => pattern == name,
    }
}

impl Cond {
    pub fn narrow_src(&mut self, set: AddrSet) {
        narrow(&mut self.src, set);
    }

    pub fn narrow_dst(&mut self, set: AddrSet) {
        narrow(&mut self.dst, set);
    }

    fn only_family(&mut self, v6: bool) {
        self.never |= self.v6.is_some_and(|before| before != v6);
        self.v6 = Some(v6);
    }

    fn only_proto(&mut self, proto: &str) {
        self.protos.push((vec![proto.to_string()], false));
    }

    /// The sources among `from` the rule applies to, with the conditions that stay open. `None`: it can't match.
    /// `out` is the interface the packet leaves through; empty for one to this server itself.
    fn hit(&self, p: &Packet, out: &str, from: &AddrSet) -> Option<(AddrSet, Vec<String>)> {
        if self.never || self.v6.is_some_and(|v6| v6 != p.v6) {
            return None;
        }
        for (conds, name) in [(&self.iface, p.iface), (&self.oface, out)] {
            if conds.iter().any(|(names, negated)| names.iter().any(|n| iface_matches(n, name)) == *negated) {
                return None;
            }
        }
        if self.protos.iter().any(|(names, negated)| names.iter().any(|n| n == p.proto) == *negated)
            || self.ports.iter().any(|(ports, negated)| ports.iter().any(|(a, b)| (*a..=*b).contains(&p.port)) == *negated)
        {
            return None;
        }
        let mut unknown = self.unknown.clone();
        match (&self.dst, p.dst) {
            (Some(set), Some(ip)) if !set.contains(ip) => return None,
            (Some(set), None) => {
                unknown.push(format!("to {}", set.networks(p.v6).iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ")))
            }
            _ => {}
        }
        let sources = match &self.src {
            Some(set) => from.intersect(set),
            None => from.clone(),
        };
        (!sources.is_empty()).then_some((sources, unknown))
    }
}

impl Rule {
    /// The same rule for other addresses the packet comes from.
    fn same_but_source(&self, other: &Rule) -> bool {
        let Cond { v6, src, dst, iface, oface, protos, ports, never, rate, unknown } = &self.cond;
        let o = &other.cond;
        src.is_some()
            && o.src.is_some()
            && self.target == other.target
            && (v6, never, rate, dst) == (&o.v6, &o.never, &o.rate, &o.dst)
            && (iface, oface, protos, ports, unknown) == (&o.iface, &o.oface, &o.protos, &o.ports, &o.unknown)
    }
}

/// fail2ban, or a blocklist written as single rules, brings one rule for each address, and every question would walk through
/// thousands of them. Neighbours that differ in nothing but the source become one rule for all these addresses.
pub fn merged(rules: Vec<Rule>) -> Vec<Rule> {
    let mut out: Vec<Rule> = Vec::new();
    // the sources of the last rule, while there is more than one
    let mut run: Vec<(u128, u128)> = Vec::new();
    let close = |out: &mut Vec<Rule>, run: &mut Vec<(u128, u128)>| {
        if let Some(last) = out.last_mut().filter(|_| !run.is_empty()) {
            last.cond.src = Some(AddrSet::from_ranges(std::mem::take(run)));
        }
    };
    for rule in rules {
        match out.last() {
            Some(last) if last.same_but_source(&rule) => {
                if run.is_empty() {
                    run.extend(last.cond.src.iter().flat_map(|s| &s.0));
                }
                run.extend(rule.cond.src.iter().flat_map(|s| &s.0));
            }
            _ => {
                close(&mut out, &mut run);
                out.push(rule);
            }
        }
    }
    close(&mut out, &mut run);
    out
}

/// `not in the set office` → `in the set office`: where a rule refuses everybody else, only these go on. `None` for a
/// condition that says little about who they are.
fn turned_round(condition: &str) -> Option<String> {
    const WHO: &[&str] = &["in the set ", "src-cc ", "mac-source "];
    if let Some(rest) = condition.strip_prefix("not ") {
        return WHO.iter().any(|w| rest.starts_with(w)).then(|| rest.to_string());
    }
    [(" was not seen before", " was seen before"), ("ether saddr is not ", "ether saddr is ")]
        .into_iter()
        .find(|(not, _)| condition.contains(not))
        .map(|(not, so)| condition.replace(not, so))
}

// ---------------------------------------------------------------------------------------------------------------------
// The filter and its answer
// ---------------------------------------------------------------------------------------------------------------------

/// Chains ufw writes anew from its list of rules and its policy. The others of its chains (`ufw-before-input`, …) hold what
/// stands in /etc/ufw/before.rules and after.rules: `ufw status` doesn't show that, and no ufw command changes it.
fn from_the_list(chain: &str) -> bool {
    let Some(name) = chain.strip_prefix("ufw6-").or_else(|| chain.strip_prefix("ufw-")) else { return chain == UFW_LIST };
    name.starts_with("user-") || matches!(name, "track-input" | "skip-to-policy-input" | "reject-input")
}

/// The name of the one chain `ufw status` is read into.
pub const UFW_LIST: &str = "ufw";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Table {
    /// Which families it sees.
    v4: bool,
    v6: bool,
    chains: BTreeMap<String, Vec<Rule>>,
}

impl Table {
    fn merge(&mut self) {
        for rules in self.chains.values_mut() {
            *rules = merged(std::mem::take(rules));
        }
    }
}

/// A chain the kernel sends incoming packets to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hook {
    table: usize,
    chain: String,
    /// What happens to a packet no rule decides about.
    accept: bool,
}

/// All loaded rules for incoming traffic. A packet has to get through every hook.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    tables: Vec<Table>,
    hooks: Vec<Hook>,
    /// iptables' list for traffic that passes through this server: from its containers, from the clients of a VPN.
    through: Vec<Hook>,
}

/// Who gets in, as far as the rules tell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reach {
    pub v6: bool,
    pub open: AddrSet,
    /// Under conditions sq can't judge, others too: `set office src`.
    pub maybe: Vec<String>,
    /// The chains whose rules let them in, and whom each of them let in for sure; `policy` where no rule had to.
    pub by: Vec<(String, AddrSet)>,
}

/// A chain let these in, too.
fn let_in(by: &mut Vec<(String, AddrSet)>, chain: &str, sources: &AddrSet) {
    match by.iter_mut().find(|(name, _)| name == chain) {
        Some((_, set)) => *set = set.union(sources),
        None => by.push((chain.to_string(), sources.clone())),
    }
}

impl Reach {
    pub fn none(v6: bool) -> Self {
        Reach { v6, ..Default::default() }
    }

    pub fn everyone(&self) -> bool {
        self.open.is_everyone(self.v6)
    }

    pub fn nobody(&self) -> bool {
        self.open.is_empty() && self.maybe.is_empty()
    }

    /// Nobody gets in by simply opening a connection, as an SSH client does: see `may_be_met`.
    pub fn no_client(&self) -> bool {
        self.open.is_empty() && !self.maybe.iter().any(|conditions| may_be_met(conditions))
    }

    /// Both together, for two addresses or interfaces of the server.
    pub fn merge(&mut self, other: &Reach) {
        self.open = self.open.union(&other.open);
        for item in &other.maybe {
            if !self.maybe.contains(item) {
                self.maybe.push(item.clone());
            }
        }
        for (chain, sources) in &other.by {
            let_in(&mut self.by, chain, sources);
        }
    }

    /// Without the sources of `other`, e.g. the ones that reach every port anyway.
    pub fn without(&self, other: &Reach) -> Reach {
        let maybe = self.maybe.iter().filter(|m| !other.maybe.contains(m)).cloned().collect();
        Reach { v6: self.v6, open: self.open.subtract(&other.open), maybe, by: self.by.clone() }
    }

    /// Nobody gets in here who doesn't get in there too.
    pub fn within(&self, other: &Reach) -> bool {
        self.v6 == other.v6 && self.without(other).nobody()
    }

    /// `from 10.0.0.0/8`, `from 203.0.113.7`, `if set office src`; empty for everyone.
    pub fn places(&self) -> Vec<String> {
        if self.everyone() {
            return Vec::new();
        }
        let nets = self.open.networks(self.v6);
        let mut out: Vec<String> = nets.iter().take(4).map(|n| format!("from {}", n)).collect();
        if nets.len() > 4 {
            out.push(format!("from {} more networks", nets.len() - 4));
        }
        out.extend(self.maybe.iter().map(|m| format!("if {}", m)));
        out
    }

    /// Chains besides ufw's list that let them in. Where everybody gets in, one that opens the port to a single address is
    /// not the reason.
    pub fn past_ufw(&self) -> Vec<&str> {
        let everyone = self.everyone();
        self.by
            .iter()
            .filter(|(chain, sources)| !from_the_list(chain) && chain != "policy" && (!everyone || sources.is_everyone(self.v6)))
            .map(|(chain, _)| chain.as_str())
            .collect()
    }
}

/// What the walk through the chains collects: the sources let in, and by which chain.
#[derive(Default)]
struct Outcome {
    open: AddrSet,
    maybe: Vec<(String, AddrSet)>,
    by: Vec<(String, AddrSet)>,
}

impl Outcome {
    fn accept(&mut self, sources: AddrSet, unknown: &[String], chain: &str) {
        if sources.is_empty() {
            return;
        }
        if unknown.is_empty() {
            self.open = self.open.union(&sources);
            let_in(&mut self.by, chain, &sources);
        } else {
            self.maybe.push((unknown.join(" and "), sources));
            let_in(&mut self.by, chain, &AddrSet::default());
        }
    }
}

/// Sources no rule of a chain decided about: they go on where the chain was called.
#[derive(Default)]
struct Left {
    sure: AddrSet,
    /// They only leave the chain undecided under conditions sq can't judge: `-m set --match-set office src -j RETURN`.
    maybe: Vec<(Vec<String>, AddrSet)>,
}

struct Walk<'a> {
    table: &'a Table,
    packet: &'a Packet<'a>,
    /// See `Cond::hit`.
    out: &'a str,
    /// How often sources went on under a condition: each time the rest of a chain is walked once more.
    forks: Cell<u32>,
}

impl Walk<'_> {
    /// Send `sources` through a chain.
    fn chain(&self, name: &str, sources: AddrSet, given: &[String], depth: u32, out: &mut Outcome) -> Left {
        match self.table.chains.get(name) {
            // the kernel refuses loops; a list sq misread must not hang it
            Some(rules) if depth <= 32 => self.rules(name, rules, sources, given, depth, out),
            _ => Left { sure: sources, ..Default::default() },
        }
    }

    /// The same for the rules of the chain `name` from one of them on. `given` holds for all the sources.
    fn rules(&self, name: &str, rules: &[Rule], sources: AddrSet, given: &[String], depth: u32, out: &mut Outcome) -> Left {
        let (mut rest, mut left) = (sources, Left::default());
        for (i, rule) in rules.iter().enumerate() {
            if rest.is_empty() {
                break;
            }
            let Some((hit, open)) = rule.cond.hit(self.packet, self.out, &rest) else { continue };
            let mut unknown = given.to_vec();
            unknown.extend(open.into_iter().filter(|o| !given.contains(o)));
            let judged = unknown.len() == given.len();
            // a rate only matters where it takes something away: "accept up to 3 per minute" still lets everybody in
            let sure = judged && !(rule.cond.rate && rule.target != Target::Accept);
            match &rule.target {
                Target::Accept => {
                    out.accept(hit.clone(), &unknown, name);
                    if sure {
                        rest = rest.subtract(&hit);
                    }
                }
                Target::Drop if sure => rest = rest.subtract(&hit),
                // below a rate they leave the chain here, above it they stay: a drop that follows is not for everybody
                Target::Return if judged => {
                    left.sure = left.sure.union(&hit);
                    if sure {
                        rest = rest.subtract(&hit);
                    }
                }
                Target::Return => left.maybe.push((unknown, hit)),
                Target::Jump(to) | Target::Goto(to) => {
                    if judged && !sure {
                        unknown.push("below a rate limit".into());
                    }
                    let back = self.chain(to, hit.clone(), &unknown, depth + 1, out);
                    if !sure {
                        continue;
                    }
                    rest = rest.subtract(&hit);
                    if matches!(rule.target, Target::Goto(_)) {
                        left.sure = left.sure.union(&back.sure);
                        left.maybe.extend(back.maybe);
                        continue;
                    }
                    rest = rest.union(&back.sure);
                    for (why, some) in back.maybe {
                        self.go_on(name, &rules[i + 1..], some, why, depth, out, &mut left);
                    }
                }
                // `! --match-set office src -j DROP`: whoever goes on is in that set. (A list of addresses to refuse says
                // nothing of the kind: everybody else goes on as before.)
                Target::Drop if !judged && !rule.cond.rate => {
                    let others: Option<Vec<String>> = unknown[given.len()..].iter().map(|c| turned_round(c)).collect();
                    let Some(others) = others else { continue };
                    let why = given.iter().cloned().chain([others.join(" or ")]).collect();
                    rest = rest.subtract(&hit);
                    self.go_on(name, &rules[i + 1..], hit, why, depth, out, &mut left);
                }
                Target::Drop | Target::Next => {}
            }
        }
        left.sure = left.sure.union(&rest);
        left
    }

    /// These sources go on with the rest of the chain, under a condition.
    #[allow(clippy::too_many_arguments)]
    fn go_on(&self, name: &str, rest: &[Rule], some: AddrSet, why: Vec<String>, depth: u32, out: &mut Outcome, left: &mut Left) {
        self.forks.set(self.forks.get() + 1);
        if self.forks.get() > 200 {
            // too many conditions to follow each of them: they may get in
            return out.accept(some, &why, name);
        }
        let on = self.rules(name, rest, some, &why, depth, out);
        left.maybe.push((why, on.sure));
        left.maybe.extend(on.maybe);
    }
}

/// A packet on its way through one list of rules, a rule at a time.
#[derive(Debug, Clone)]
pub struct Progress {
    /// Let in so far.
    pub open: AddrSet,
    /// No rule decided about these yet.
    pub rest: AddrSet,
}

impl Progress {
    pub fn new(v6: bool) -> Self {
        Progress { open: AddrSet::default(), rest: AddrSet::all(v6) }
    }

    /// The next rules. Neighbours that decide the same are one step: a blocklist has thousands of them. A rule with a
    /// condition sq can't judge decides nothing for sure.
    pub fn steps<'r>(&mut self, p: &Packet, rules: impl Iterator<Item = &'r Rule>) {
        let all = AddrSet::all(p.v6);
        let (mut accept, mut run): (bool, Vec<(u128, u128)>) = (false, Vec::new());
        for rule in rules.filter(|r| matches!(r.target, Target::Accept | Target::Drop)) {
            let Some((hit, _)) = rule.cond.hit(p, "", &all).filter(|(_, unknown)| unknown.is_empty()) else { continue };
            if accept != (rule.target == Target::Accept) {
                self.decide(accept, std::mem::take(&mut run));
                accept = !accept;
            }
            run.extend(hit.0);
        }
        self.decide(accept, run);
    }

    fn decide(&mut self, accept: bool, sources: Vec<(u128, u128)>) {
        let hit = self.rest.intersect(&AddrSet::from_ranges(sources));
        self.rest = self.rest.subtract(&hit);
        if accept {
            self.open = self.open.union(&hit);
        }
    }
}

impl Filter {
    /// One list of rules, e.g. ufw's.
    pub fn from_rules(name: &str, rules: Vec<Rule>, accept: bool) -> Self {
        let table = Table { v4: true, v6: true, chains: BTreeMap::from([(name.to_string(), rules)]) };
        Filter { tables: vec![table], hooks: vec![Hook { table: 0, chain: name.to_string(), accept }], through: Vec::new() }
    }

    fn add(&mut self, table: Table, hooks: Vec<(String, bool)>) {
        let index = self.tables.len();
        self.tables.push(table);
        self.hooks.extend(hooks.into_iter().map(|(chain, accept)| Hook { table: index, chain, accept }));
    }

    /// How many rules there are to walk through.
    pub fn size(&self) -> usize {
        self.tables.iter().flat_map(|t| t.chains.values()).map(Vec::len).sum()
    }

    /// Everything another filter holds, behind what is here.
    fn append(&mut self, other: Filter) {
        let shift = self.tables.len();
        self.tables.extend(other.tables);
        self.hooks.extend(other.hooks.into_iter().map(|h| Hook { table: h.table + shift, ..h }));
        self.through.extend(other.through.into_iter().map(|h| Hook { table: h.table + shift, ..h }));
    }

    /// Whom a rule of iptables lets through this server, in at the packet's interface and out at another one. What no rule
    /// lets through depends on the policy, and turning ufw on sets that to drop. Rules in a table of somebody else's own
    /// (LXD, Incus, newer versions of libvirt and Podman) can't overrule a drop there, so they don't count here.
    pub fn passes(&self, p: &Packet, out: &str) -> Reach {
        let mut got = Outcome::default();
        if let Some(hook) = self.through.iter().find(|h| if p.v6 { self.tables[h.table].v6 } else { self.tables[h.table].v4 }) {
            let walk = Walk { table: &self.tables[hook.table], packet: p, out, forks: Cell::new(0) };
            walk.chain(&hook.chain, AddrSet::all(p.v6), &[], 0, &mut got);
        }
        Reach { v6: p.v6, open: got.open, maybe: got.maybe.into_iter().map(|(why, _)| why).collect(), by: got.by }
    }

    /// Whatever no rule stops passes through this server (IPv4). ufw turns this policy to drop.
    pub fn passes_by_policy(&self) -> bool {
        !self.stops_passing(false)
    }

    /// iptables' policy for traffic that passes through this server is to drop it: Docker sets it so, or an admin.
    pub fn stops_passing(&self, v6: bool) -> bool {
        let family = |t: &Table| if v6 { t.v6 } else { t.v4 };
        self.through.iter().find(|h| family(&self.tables[h.table])).is_some_and(|h| !h.accept)
    }

    /// What gets in whatever ufw's rules say, e.g. through Tailscale's own chain or a rule in /etc/ufw/before.rules: iptables'
    /// list without the chains ufw writes from its own list, closed at its end. Closed as well where no rule is loaded yet:
    /// ufw is about to write the list.
    pub fn without_ufw(&self) -> Filter {
        let mut out = self.clone();
        for hook in out.hooks.iter_mut().filter(|h| h.chain == "INPUT") {
            hook.accept = false;
            for rules in out.tables[hook.table].chains.values_mut() {
                rules.retain(|r| !matches!(&r.target, Target::Jump(t) | Target::Goto(t) if from_the_list(t)));
            }
        }
        for v6 in [false, true] {
            let family = |t: &Table| if v6 { t.v6 } else { t.v4 };
            if !out.hooks.iter().any(|h| h.chain == "INPUT" && family(&out.tables[h.table])) {
                out.tables.push(Table { v4: !v6, v6, ..Default::default() });
                out.hooks.push(Hook { table: out.tables.len() - 1, chain: "INPUT".into(), accept: false });
            }
        }
        out
    }

    /// Who gets in, of everybody.
    pub fn reach(&self, p: &Packet) -> Reach {
        self.reach_of(p, &AddrSet::all(p.v6))
    }

    /// Who gets in, of these.
    pub fn reach_of(&self, p: &Packet, who: &AddrSet) -> Reach {
        let mut total = Reach { v6: p.v6, open: who.clone(), ..Default::default() };
        let asked = |h: &&Hook| if p.v6 { self.tables[h.table].v6 } else { self.tables[h.table].v4 };
        // beside iptables' own list another table only refuses: what it lets in still has to get through that list
        let listed = self.hooks.iter().filter(asked).any(|h| h.chain == "INPUT");
        for hook in self.hooks.iter().filter(asked) {
            let table = &self.tables[hook.table];
            let mut out = Outcome::default();
            let walk = Walk { table, packet: p, out: "", forks: Cell::new(0) };
            let left = walk.chain(&hook.chain, who.clone(), &[], 0, &mut out);
            if hook.accept {
                out.accept(left.sure, &[], "policy");
                for (why, sources) in left.maybe {
                    out.accept(sources, &why, "policy");
                }
            }
            // sources that need luck here and are let in elsewhere, or the other way round
            let before = total.open.clone();
            let maybe_before = !total.maybe.is_empty();
            total.open = total.open.intersect(&out.open);
            total.maybe.retain(|_| !out.open.is_empty() || !out.maybe.is_empty());
            for (why, sources) in out.maybe {
                let fits = !sources.intersect(&before).is_empty() || maybe_before;
                if fits && !total.open.covers(&sources) && !total.maybe.contains(&why) {
                    total.maybe.push(why);
                }
            }
            for (chain, sources) in out.by.into_iter().filter(|_| !listed || hook.chain == "INPUT") {
                let_in(&mut total.by, &chain, &sources);
            }
        }
        if total.nobody() {
            total.by.clear();
        }
        total
    }

    /// Whom a rule about the packet's port lets in by name: an address, a network, or whoever comes in on an interface.
    /// (Another one may refuse them before it.)
    pub fn named(&self, p: &Packet) -> AddrSet {
        let all = AddrSet::all(p.v6);
        let mut out = AddrSet::default();
        for table in self.tables.iter().filter(|t| if p.v6 { t.v6 } else { t.v4 }) {
            for rule in table.chains.values().flatten() {
                let (cond, lets_in) = (&rule.cond, matches!(rule.target, Target::Accept | Target::Jump(_) | Target::Goto(_)));
                if !lets_in || !cond.ports.iter().any(|(_, negated)| !negated) {
                    continue;
                }
                let Some((sources, _)) = cond.hit(p, "", &all) else { continue };
                if cond.iface.iter().any(|(_, negated)| !negated) || !sources.is_everyone(p.v6) {
                    out = out.union(&sources);
                }
            }
        }
        out
    }

    /// A port no rule names: what happens to it is what the firewall does by default.
    pub fn unnamed_port(&self) -> u16 {
        let named: Vec<(u16, u16)> = self
            .tables
            .iter()
            .flat_map(|t| t.chains.values().flatten())
            .flat_map(|r| &r.cond.ports)
            .flat_map(|(ports, _)| ports)
            .filter(|(a, b)| b - a < 20000)
            .copied()
            .collect();
        (1..=u16::MAX).find(|p| !named.iter().any(|(a, b)| (*a..=*b).contains(p))).unwrap_or(1)
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// iptables -S
// ---------------------------------------------------------------------------------------------------------------------

/// Words of an `iptables -S` line: `--log-prefix "[UFW BLOCK] "` is two.
fn split_words(line: &str) -> Vec<String> {
    let (mut out, mut word, mut quoted, mut any) = (Vec::new(), String::new(), false, false);
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => word.extend(chars.next()),
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
                any = false;
            }
            c => word.push(c),
        }
    }
    if any || !word.is_empty() {
        out.push(word);
    }
    out
}

/// `80`, `6000:6007`, `80,443` (also with `-` for nftables ranges written that way).
pub fn parse_ports(list: &str) -> Option<Vec<(u16, u16)>> {
    list.split(',')
        .map(|item| {
            let (a, b) = item.split_once([':', '-']).unwrap_or((item, item));
            let from = if a.is_empty() { 0 } else { a.trim().parse().ok()? };
            let to = if b.is_empty() { 65535 } else { b.trim().parse().ok()? };
            (from <= to).then_some((from, to))
        })
        .collect()
}

fn proto_name(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "6" => "tcp".into(),
        "17" => "udp".into(),
        "1" => "icmp".into(),
        "58" => "ipv6-icmp".into(),
        other => other.into(),
    }
}

/// A new connection, seen by `--ctstate` / `ct state`: does the list of states contain it?
fn new_state(states: &[&str], negated: bool) -> bool {
    states.iter().any(|s| s.eq_ignore_ascii_case("new")) != negated
}

/// Is a packet to this server's own address of one of these kinds (`LOCAL`, `MULTICAST`, …)?
fn dst_type_matches(kinds: &[&str]) -> bool {
    kinds.iter().any(|kind| matches!(kind.to_ascii_lowercase().as_str(), "local" | "unspec"))
}

/// Is a new connection from another host of one of these kinds, by the address it comes from? `None`: that depends.
fn src_type_matches(kinds: &[&str]) -> Option<bool> {
    let is = |kind: &&str, list: &[&str]| list.contains(&kind.to_ascii_lowercase().as_str());
    if kinds.iter().any(|kind| is(kind, &["unicast"])) {
        return Some(true);
    }
    // another host never sends from this server's own address, nor from one that stands for many
    (!kinds.is_empty() && kinds.iter().all(|kind| is(kind, &["local", "broadcast", "multicast", "anycast"]))).then_some(false)
}

/// How the condition about the client's own port begins.
const SENDS_FROM: &str = "the client sends from port ";

/// A rule about the port a packet comes from is no protection: whoever sends it chooses that port.
pub fn sends_from(ports: &str) -> String {
    format!("{}{} (anyone can)", SENDS_FROM, ports)
}

/// Can a program that simply connects meet these conditions? Its system picks the port it sends from, and that is a high one
/// (32768 to 60999 on Linux, 49152 to 65535 elsewhere): a rule for clients on port 20 or 53 lets in nobody who logs in.
fn may_be_met(conditions: &str) -> bool {
    conditions.split(" and ").filter_map(|c| c.strip_prefix(SENDS_FROM)).all(|rest| {
        let ports = rest.split_once(' ').map_or(rest, |(ports, _)| ports);
        parse_ports(ports).is_none_or(|list| list.iter().any(|(from, to)| *from <= 50000 && *to >= 60000))
    })
}

/// The flags of the first packet of a TCP connection against `--tcp-flags <mask> <set>`.
fn syn_matches(mask: &str, set: &str) -> bool {
    let has_syn = |list: &str| list.split(',').any(|f| f == "SYN" || f == "ALL");
    let expected: Vec<&str> = set.split(',').filter(|f| *f != "NONE").collect();
    if has_syn(mask) { expected == ["SYN"] } else { expected.is_empty() }
}

/// One `-A <chain> …` rule, from its words after the chain's name.
fn iptables_rule(words: &[String]) -> Rule {
    let mut c = Cond::default();
    let mut target = Target::Next;
    let (mut i, mut negated) = (0, false);
    let set_of = |text: &str| Network::parse(text).map(|n| AddrSet::network(&n));
    let v6 =
        |set: &AddrSet, text: &str| if text.contains(':') { AddrSet::all(true).subtract(set) } else { AddrSet::all(false).subtract(set) };
    while i < words.len() {
        let option = words[i].as_str();
        if option == "!" {
            negated = true;
            i += 1;
            continue;
        }
        let not = std::mem::take(&mut negated);
        // free text, which may look like an option
        if option == "--comment" {
            i += 2;
            continue;
        }
        // the option's values: everything up to the next option
        let is_option = |w: &str| w == "!" || (w.starts_with('-') && w.contains(|c: char| c.is_ascii_alphabetic()));
        let values: Vec<&str> = words[i + 1..].iter().map(String::as_str).take_while(|w| !is_option(w)).collect();
        let first = values.first().copied().unwrap_or("");
        let whole = |c: &mut Cond| {
            let text = std::iter::once(option.trim_start_matches('-')).chain(values.iter().copied()).collect::<Vec<_>>().join(" ");
            c.unknown.push(if not { format!("not {}", text) } else { text });
        };
        match option {
            "-s" | "--source" | "-d" | "--destination" => match set_of(first) {
                Some(set) => {
                    let set = if not { v6(&set, first) } else { set };
                    if option.starts_with("-s") || option == "--source" { c.narrow_src(set) } else { c.narrow_dst(set) }
                }
                None => whole(&mut c),
            },
            "--src-range" | "--dst-range" => {
                let range = first.split_once('-').and_then(|(a, b)| Some(AddrSet::range(a.parse().ok()?, b.parse().ok()?)));
                match range {
                    Some(set) => {
                        let set = if not { v6(&set, first) } else { set };
                        if option == "--src-range" { c.narrow_src(set) } else { c.narrow_dst(set) }
                    }
                    None => whole(&mut c),
                }
            }
            "-i" | "--in-interface" if first == "lo" => c.never |= !not,
            "-i" | "--in-interface" => c.iface.push((vec![first.to_string()], not)),
            // packets to this server have no outgoing interface, and no process on this server sent them
            "-o" | "--out-interface" => c.oface.push((vec![first.to_string()], not)),
            "--uid-owner" | "--gid-owner" | "--socket-exists" => c.never = true,
            "-p" | "--protocol" => {
                let name = proto_name(first);
                if matches!(name.as_str(), "all" | "0") {
                    c.never |= not;
                } else {
                    c.protos.push((vec![name], not));
                }
            }
            "-f" | "--fragment" => c.never |= !not,
            "--dport" | "--dports" | "--destination-port" | "--destination-ports" => match parse_ports(first) {
                Some(ports) => c.ports.push((ports, not)),
                None => whole(&mut c),
            },
            "--sport" | "--sports" | "--source-port" | "--source-ports" if !not => c.unknown.push(sends_from(first)),
            "--ctstate" | "--state" => c.never |= !new_state(&first.split(',').collect::<Vec<_>>(), not),
            "--dst-type" => c.never |= dst_type_matches(&first.split(',').collect::<Vec<_>>()) == not,
            "--src-type" => match src_type_matches(&first.split(',').collect::<Vec<_>>()) {
                Some(matches) => c.never |= matches == not,
                None => whole(&mut c),
            },
            "--pkt-type" => c.never |= matches!(first, "unicast" | "host") == not,
            "--syn" => c.never |= not,
            "--tcp-flags" => c.never |= syn_matches(first, values.get(1).copied().unwrap_or("")) == not,
            "--icmp-type" | "--icmpv6-type" => c.never = true,
            "-m" | "--match" => {
                if matches!(first, "socket" | "rpfilter") {
                    whole(&mut c);
                }
            }
            "--limit" | "--connlimit-above" | "--connlimit-upto" | "--hashlimit-upto" | "--hashlimit-above" | "--hashlimit" => {
                c.rate = true
            }
            "--rcheck" | "--update" | "--remove" => {
                c.unknown.push(format!("the address was {}seen before (-m recent)", if not { "not " } else { "" }));
            }
            // what goes with the options above, and with `recent --set`, which only writes down the address
            "--limit-burst" | "--connlimit-mask" | "--connlimit-saddr" | "--connlimit-daddr" | "--set" | "--name" | "--mask"
            | "--rsource" | "--rdest" | "--seconds" | "--hitcount" | "--rttl" | "--reap" => {}
            o if o.starts_with("--hashlimit-") => {}
            "--match-set" => c.unknown.push(format!("{}in the set {}", if not { "not " } else { "" }, first)),
            "-j" | "--jump" | "-g" | "--goto" => {
                target = match first {
                    "ACCEPT" => Target::Accept,
                    "DROP" | "REJECT" | "TARPIT" | "STEAL" | "DELUDE" => Target::Drop,
                    "RETURN" => Target::Return,
                    "NFQUEUE" | "QUEUE" => {
                        c.unknown.push("a program behind NFQUEUE lets it pass".into());
                        Target::Accept
                    }
                    // targets of the kernel are written in capitals: LOG, MARK, CT, …; chains of people are not always small
                    t if option.starts_with("-g") || option == "--goto" => Target::Goto(t.to_string()),
                    t => Target::Jump(t.to_string()),
                };
                // the rest belongs to the target: --reject-with, --log-prefix
                break;
            }
            _ => whole(&mut c),
        }
        i += 1 + values.len();
    }
    Rule { cond: c, target }
}

/// The filter table as `iptables -S` prints it: policies, chains and rules in order. Traffic to this server and traffic
/// that passes through it matter here.
pub fn parse_iptables(out: &str, v6: bool) -> Option<Filter> {
    let mut table = Table { v4: !v6, v6, chains: BTreeMap::new() };
    let (mut accept, mut through) = (None, None);
    for line in out.lines() {
        let words = split_words(line);
        match words.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["-P", chain @ ("INPUT" | "FORWARD"), policy, ..] => {
                *(if *chain == "INPUT" { &mut accept } else { &mut through }) = Some(*policy == "ACCEPT");
                table.chains.entry(chain.to_string()).or_default();
            }
            ["-N", chain, ..] => {
                table.chains.entry(chain.to_string()).or_default();
            }
            ["-A", chain, ..] => table.chains.entry(chain.to_string()).or_default().push(iptables_rule(&words[2..])),
            _ => {}
        }
    }
    // a jump to something that is no chain is a target of its own (LOG, MARK): the next rule goes on
    let names: Vec<String> = table.chains.keys().cloned().collect();
    for rule in table.chains.values_mut().flatten() {
        if matches!(&rule.target, Target::Jump(t) | Target::Goto(t) if !names.contains(t)) {
            rule.target = Target::Next;
        }
    }
    table.merge();
    let mut filter = Filter::default();
    filter.add(table, vec![("INPUT".into(), accept?)]);
    filter.through.extend(through.map(|accept| Hook { table: 0, chain: "FORWARD".into(), accept }));
    Some(filter)
}

// ---------------------------------------------------------------------------------------------------------------------
// nft -j list ruleset
// ---------------------------------------------------------------------------------------------------------------------

/// Named sets and maps of a ruleset: (family, table, name) → elements.
type NftSets = BTreeMap<(String, String, String), Vec<Value>>;

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

/// `"flags"` of a table or a condition: one word, or a list of them.
fn has_flag(flags: &Value, flag: &str) -> bool {
    flags == flag || flags.as_array().is_some_and(|list| list.iter().any(|f| f == flag))
}

/// TCP flags as the bits they are in a packet: one by its name, several (`fin|syn`, which nft 1.0 prints as a plain list), or a
/// number.
fn tcp_flag_bits(v: &Value) -> Option<u64> {
    match v {
        Value::String(name) => {
            let at = ["fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr"].iter().position(|f| f == name);
            at.map(|bit| 1 << bit).or_else(|| u64::from_str_radix(name.strip_prefix("0x")?, 16).ok())
        }
        Value::Number(n) => n.as_u64(),
        Value::Array(list) => list.iter().try_fold(0, |bits, f| Some(bits | tcp_flag_bits(f)?)),
        Value::Object(o) => tcp_flag_bits(o.get("|")?),
        _ => None,
    }
}

struct Nft<'a> {
    sets: &'a NftSets,
    family: &'a str,
    table: &'a str,
}

impl Nft<'_> {
    /// The values on the right of a comparison: one, a list, or the elements of a named set.
    fn values(&self, v: &Value) -> Vec<Value> {
        let plain = |v: &Value| if v["elem"].is_object() { v["elem"]["val"].clone() } else { v.clone() };
        match v {
            Value::String(s) if s.starts_with('@') => self
                .sets
                .get(&(self.family.to_string(), self.table.to_string(), s[1..].to_string()))
                .map(|e| e.iter().map(plain).collect())
                .unwrap_or_default(),
            Value::Array(list) => list.iter().map(plain).collect(),
            Value::Object(o) if o.contains_key("set") => match &v["set"] {
                Value::Array(list) => list.iter().map(plain).collect(),
                one => vec![plain(one)],
            },
            one => vec![plain(one)],
        }
    }

    fn addresses(&self, values: &[Value]) -> Option<AddrSet> {
        let mut out = Vec::new();
        for v in values {
            let set = if let Some(s) = v.as_str() {
                AddrSet::network(&Network::parse(s)?)
            } else if v["prefix"].is_object() {
                let prefix = v["prefix"]["len"].as_u64()?;
                AddrSet::network(&Network::parse(&format!("{}/{}", text(&v["prefix"], "addr"), prefix))?)
            } else {
                AddrSet::range(v["range"][0].as_str()?.parse().ok()?, v["range"][1].as_str()?.parse().ok()?)
            };
            out.extend(set.0);
        }
        Some(AddrSet::from_ranges(out))
    }

    fn ports(values: &[Value]) -> Option<Vec<(u16, u16)>> {
        let port = |v: &Value| v.as_u64().and_then(|n| u16::try_from(n).ok()).or_else(|| v.as_str()?.parse().ok());
        values.iter().map(|v| port(v).map(|p| (p, p)).or_else(|| Some((port(&v["range"][0])?, port(&v["range"][1])?)))).collect()
    }

    /// `<left> <op> <right>` as a condition.
    fn compare(&self, left: &Value, op: &str, right: &Value, c: &mut Cond) {
        let not = op == "!=";
        let values = self.values(right);
        let words: Vec<&str> = values.iter().filter_map(Value::as_str).collect();
        let unknown = |c: &mut Cond, what: &str| {
            let shown = match right {
                Value::String(s) => s.trim_start_matches('@').to_string(),
                other if other.is_number() => other.to_string(),
                _ => words.join(", "),
            };
            c.unknown.push(format!("{} {} {}", what, if not { "is not" } else { "is" }, shown).trim_end().to_string());
        };
        // `tcp flags & (fin | syn | rst | ack) == syn`
        let (field, mask) = match left["&"].as_array().map(Vec::as_slice) {
            Some([field, mask]) => (field, Some(mask)),
            _ => (left, None),
        };
        if field["payload"]["protocol"] == "tcp" && field["payload"]["field"] == "flags" {
            c.only_proto("tcp");
            return match self.syn_passes(mask, op, right) {
                Some(passes) => c.never |= !passes,
                None => unknown(c, "the TCP flags"),
            };
        }
        // `<`, `>` on ports and the like: rare, and nothing to guess about
        if !matches!(op, "==" | "!=" | "in" | "") {
            return unknown(c, "a comparison");
        }
        if let Some(key) = left["meta"]["key"].as_str() {
            match key {
                "iif" | "iifname" => {
                    let names: Vec<String> = words.iter().filter(|w| **w != "lo").map(|w| w.to_string()).collect();
                    match (names.is_empty(), words.is_empty()) {
                        // only the loopback: nothing from outside comes in there
                        (true, false) => c.never |= !not,
                        (true, true) => unknown(c, "the interface"),
                        _ => c.iface.push((names, not)),
                    }
                }
                "oif" | "oifname" => c.never |= !not,
                "l4proto" => c.protos.push((words.iter().map(|w| proto_name(w)).collect(), not)),
                "nfproto" | "protocol" => {
                    match (words.contains(&"ipv4") || words.contains(&"ip"), words.contains(&"ipv6") || words.contains(&"ip6")) {
                        (true, false) => c.only_family(not),
                        (false, true) => c.only_family(!not),
                        (true, true) => c.never |= not,
                        _ => c.never |= !not,
                    }
                }
                "iiftype" if words.contains(&"loopback") => c.never |= !not,
                "pkttype" => c.never |= words.iter().any(|w| matches!(*w, "host" | "unicast")) == not,
                "skuid" | "skgid" => c.never |= !not,
                other => unknown(c, &format!("meta {}", other)),
            }
            return;
        }
        if let Some(field) = left["payload"]["field"].as_str() {
            let proto = text(&left["payload"], "protocol");
            match (proto, field) {
                ("ip" | "ip6", "saddr" | "daddr") => {
                    let v6 = proto == "ip6";
                    c.only_family(v6);
                    match self.addresses(&values) {
                        Some(set) => {
                            let set = if not { AddrSet::all(v6).subtract(&set) } else { set };
                            if field == "saddr" { c.narrow_src(set) } else { c.narrow_dst(set) }
                        }
                        None => unknown(c, field),
                    }
                }
                ("ip", "protocol") | ("ip6", "nexthdr") => {
                    c.only_family(proto == "ip6");
                    c.protos.push((words.iter().map(|w| proto_name(w)).collect(), not));
                }
                (_, "dport") => {
                    if proto != "th" {
                        c.only_proto(proto);
                    }
                    match Self::ports(&values) {
                        Some(ports) => c.ports.push((ports, not)),
                        None => unknown(c, "the port"),
                    }
                }
                ("icmp" | "icmpv6", _) => c.never = true,
                (_, "sport") if !not && Self::ports(&values).is_some() => {
                    if proto != "th" {
                        c.only_proto(proto);
                    }
                    let ports = Self::ports(&values).unwrap_or_default();
                    let list = ports.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{}:{}", a, b) });
                    c.unknown.push(sends_from(&list.collect::<Vec<_>>().join(",")));
                }
                _ => {
                    if matches!(proto, "tcp" | "udp") {
                        c.only_proto(proto);
                    }
                    unknown(c, &format!("{} {}", proto, field));
                }
            }
            return;
        }
        if let Some(key) = left["ct"]["key"].as_str() {
            match key {
                "state" => c.never |= !new_state(&words, not),
                // set by Docker's port forwarding: such packets don't come in here
                "status" if words.contains(&"dnat") || words.contains(&"snat") => c.never |= !not,
                other => unknown(c, &format!("ct {}", other)),
            }
            return;
        }
        if left["fib"]["result"].as_str() == Some("type") {
            if has_flag(&left["fib"]["flags"], "saddr") {
                match src_type_matches(&words) {
                    Some(matches) => c.never |= matches == not,
                    None => unknown(c, "the kind of the source address"),
                }
                return;
            }
            c.never |= dst_type_matches(&words) == not;
            return;
        }
        match left.as_object().and_then(|o| o.keys().next()).map(String::as_str) {
            Some("concat") => c.unknown.push("a combination of address and port matches".into()),
            Some(what) => unknown(c, what),
            None => unknown(c, "a condition"),
        }
    }

    /// The first packet of a TCP connection carries the flag `syn` and no other: is it one this comparison means? With `mask`
    /// only those flags are looked at. `None`: sq can't tell.
    fn syn_passes(&self, mask: Option<&Value>, op: &str, right: &Value) -> Option<bool> {
        let syn = tcp_flag_bits(&Value::from("syn"))?;
        let seen = syn & mask.map_or(Some(u64::MAX), tcp_flag_bits)?;
        // `{ syn, fin | ack }`: each as a whole
        let set = !right["set"].is_null() || right.as_str().is_some_and(|s| s.starts_with('@'));
        let is_one = || {
            let values = if set { self.values(right) } else { vec![right.clone()] };
            Some(values.iter().map(tcp_flag_bits).collect::<Option<Vec<u64>>>()?.contains(&seen))
        };
        match op {
            "==" => is_one(),
            "!=" => is_one().map(|one| !one),
            // `tcp flags syn,ack`: at least one of them
            "in" | "" if !set => Some(seen & tcp_flag_bits(right)? != 0),
            "in" | "" => is_one(),
            "!" => Some(seen & tcp_flag_bits(right)? == 0),
            _ => None,
        }
    }

    fn verdict(v: &Value) -> Option<Target> {
        let (kind, arg) = v.as_object()?.iter().next()?;
        Some(match kind.as_str() {
            "accept" => Target::Accept,
            "drop" | "reject" => Target::Drop,
            "return" => Target::Return,
            "jump" => Target::Jump(text(arg, "target").to_string()),
            "goto" => Target::Goto(text(arg, "target").to_string()),
            "continue" => Target::Next,
            _ => return None,
        })
    }

    /// A rule is a list of statements: conditions, then what to do. A verdict map (`tcp dport vmap { 22 : accept }`)
    /// stands for one rule per entry.
    fn rules(&self, expr: &[Value]) -> Vec<Rule> {
        let mut c = Cond::default();
        for statement in expr {
            let Some((kind, arg)) = statement.as_object().and_then(|o| o.iter().next()) else { continue };
            if let Some(target) = Self::verdict(statement) {
                // where a table is for both, the answer decides: `reject with icmp …` is for IPv4 alone
                match (kind.as_str(), text(arg, "type")) {
                    ("reject", "icmp") => c.only_family(false),
                    ("reject", "icmpv6") => c.only_family(true),
                    _ => {}
                }
                return vec![Rule { cond: c, target }];
            }
            match kind.as_str() {
                "match" => self.compare(&arg["left"], text(arg, "op"), &arg["right"], &mut c),
                // `add @seen { ip saddr limit rate over 10/minute } drop`, `quota over 1 gbytes drop`: for some packets only.
                // Older versions of nft leave the limit out of what they print for a set.
                "limit" | "ct count" | "set" | "meter" | "quota" => c.rate = true,
                "vmap" => {
                    let mut rules: Vec<Rule> = Vec::new();
                    let mut others = None;
                    for entry in self.values(&arg["data"]) {
                        let Some(target) = Self::verdict(&entry[1]) else { continue };
                        let mut cond = c.clone();
                        if entry[0] == "*" {
                            others = Some(Rule { cond, target });
                            continue;
                        }
                        self.compare(&arg["key"], "==", &entry[0], &mut cond);
                        rules.push(Rule { cond, target });
                    }
                    // the entries exclude each other, so the ones with the same verdict may stand together
                    let mut verdicts: Vec<Target> = Vec::new();
                    for rule in &rules {
                        if !verdicts.contains(&rule.target) {
                            verdicts.push(rule.target.clone());
                        }
                    }
                    rules.sort_by_key(|rule| verdicts.iter().position(|t| *t == rule.target));
                    rules.extend(others);
                    return rules;
                }
                // a rule of iptables with an extension nft can't show: `conntrack` stands for established traffic
                "xt" if text(arg, "type") == "match" => match text(arg, "name") {
                    "conntrack" | "state" => c.never = true,
                    "comment" | "tcp" | "udp" | "recent" => {}
                    "limit" | "hashlimit" | "connlimit" => c.rate = true,
                    name => c.unknown.push(format!("iptables' {} match", name)),
                },
                // versions before 1.0.3 don't say which: it may be a condition as well as LOG
                "xt" if arg.is_null() => c.unknown.push("a match of iptables that nft doesn't name".into()),
                "xt" if matches!(text(arg, "name"), "REJECT" | "TARPIT") => return vec![Rule { cond: c, target: Target::Drop }],
                "queue" => {
                    c.unknown.push("a program behind the queue lets it pass".into());
                    return vec![Rule { cond: c, target: Target::Accept }];
                }
                _ => {}
            }
        }
        Vec::new()
    }
}

/// The tables of a ruleset with a chain on `hook input`. `skip` names the tables read through iptables already
/// (`ip filter`): their rules can hold conditions nft doesn't show.
pub fn parse_nft(json: &str, skip: &[&str]) -> Option<Filter> {
    let doc: Value = serde_json::from_str(json).ok()?;
    let items = doc["nftables"].as_array()?;
    let mut sets = NftSets::new();
    for item in items {
        for kind in ["set", "map"] {
            let s = &item[kind];
            if s.is_object() {
                let key = (text(s, "family").to_string(), text(s, "table").to_string(), text(s, "name").to_string());
                sets.insert(key, s["elem"].as_array().cloned().unwrap_or_default());
            }
        }
    }
    let mut filter = Filter::default();
    for table in items.iter().map(|i| &i["table"]).filter(|t| t.is_object()) {
        let (family, name) = (text(table, "family"), text(table, "name"));
        if !matches!(family, "ip" | "ip6" | "inet") || skip.contains(&format!("{} {}", family, name).as_str()) {
            continue;
        }
        // switched off: the kernel asks none of its chains
        if has_flag(&table["flags"], "dormant") {
            continue;
        }
        let nft = Nft { sets: &sets, family, table: name };
        let here = |v: &Value| text(v, "family") == family && text(v, "table") == name;
        let mut out = Table { v4: family != "ip6", v6: family != "ip", chains: BTreeMap::new() };
        let mut hooks = Vec::new();
        for chain in items.iter().map(|i| &i["chain"]).filter(|c| c.is_object() && here(c)) {
            out.chains.entry(text(chain, "name").to_string()).or_default();
            if text(chain, "hook") == "input" && text(chain, "type") == "filter" {
                hooks.push((text(chain, "name").to_string(), text(chain, "policy") != "drop"));
            }
        }
        if hooks.is_empty() {
            continue;
        }
        for rule in items.iter().map(|i| &i["rule"]).filter(|r| r.is_object() && here(r)) {
            let expr = rule["expr"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            out.chains.entry(text(rule, "chain").to_string()).or_default().extend(nft.rules(expr));
        }
        out.merge();
        filter.add(out, hooks);
    }
    Some(filter)
}

// ---------------------------------------------------------------------------------------------------------------------
// Reading them
// ---------------------------------------------------------------------------------------------------------------------

/// Everything that filters incoming traffic, in one command. The tables of the old iptables kernel code exist only once
/// their module is loaded, and asking the old tool would load it: so it is asked only when they are there.
const READ_SCRIPT: &str = r#"part() { printf '\n@@ %s\n' "$1"; shift; "$@" 2>/dev/null || printf '\n@@ failed\n'; }
nf=no; case "$(iptables -V 2>/dev/null)" in *nf_tables*) nf=yes;; esac
if [ $nf = yes ]; then part v4 iptables -S; part v6 ip6tables -S; fi
old() {
  grep -qx filter "/proc/net/$2" 2>/dev/null || return 0
  if command -v "$1-legacy" >/dev/null 2>&1; then part "$3" "$1-legacy" -S; elif [ $nf = no ]; then part "$3" "$1" -S; fi
}
old iptables ip_tables_names old4
old ip6tables ip6_tables_names old6
if command -v nft >/dev/null 2>&1; then part nft nft -j list ruleset; fi
printf '\n@@ end\n'"#;

/// The answer of `READ_SCRIPT`. `None` when it is cut off, or when a tool failed and no other shows the same rules.
pub fn parse_loaded(out: &str) -> Option<Filter> {
    let mut parts: Vec<(&str, String)> = Vec::new();
    let mut failed: Vec<&str> = Vec::new();
    let mut complete = false;
    for line in out.lines() {
        match line.strip_prefix("@@ ") {
            Some("failed") => failed.extend(parts.pop().map(|(name, _)| name)),
            Some("end") => complete = true,
            Some(name) => parts.push((name, String::new())),
            None => {
                if let Some((_, body)) = parts.last_mut() {
                    body.push_str(line);
                    body.push('\n');
                }
            }
        }
    }
    // nft shows the rules of the new iptables too; nothing shows what the others would have said
    let nft = parts.iter().any(|(name, _)| *name == "nft");
    if !complete || failed.iter().any(|name| !(nft && matches!(*name, "v4" | "v6"))) {
        return None;
    }
    let mut filter = Filter::default();
    let mut skip = Vec::new();
    for (name, body) in &parts {
        let part = match *name {
            "v4" | "old4" => parse_iptables(body, false),
            "v6" | "old6" => parse_iptables(body, true),
            "nft" => parse_nft(body, &skip),
            _ => None,
        };
        let part = part?;
        match *name {
            "v4" => skip.push("ip filter"),
            "v6" => skip.push("ip6 filter"),
            _ => {}
        }
        filter.append(part);
    }
    Some(filter)
}

/// The rules loaded now (needs root); `None` when they can't be read.
pub fn load() -> Option<Filter> {
    parse_loaded(&sys::exec_root_noninteractive(READ_SCRIPT)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> AddrSet {
        AddrSet::network(&Network::parse(s).unwrap())
    }

    fn tcp<'a>(iface: &'a str, dst: &str, port: u16) -> Packet<'a> {
        let dst = ip(dst);
        Packet { v6: dst.is_ipv6(), iface, dst: Some(dst), proto: "tcp", port }
    }

    fn udp<'a>(iface: &'a str, dst: &str, port: u16) -> Packet<'a> {
        Packet { proto: "udp", ..tcp(iface, dst, port) }
    }

    #[test]
    fn test_address_sets() {
        let ten = net("10.0.0.0/8");
        assert!(ten.contains(ip("10.255.0.1")) && !ten.contains(ip("11.0.0.0")));
        let rest = AddrSet::all(false).subtract(&ten);
        assert!(!rest.contains(ip("10.0.0.0")) && rest.contains(ip("9.255.255.255")) && rest.contains(ip("255.255.255.255")));
        assert_eq!(rest.union(&ten), AddrSet::all(false), "both halves together are everything again");
        assert_eq!(rest.networks(false).len(), 8);
        assert!(rest.is_everyone(false) && !ten.is_everyone(false));
        assert_eq!(ten.intersect(&net("10.1.0.0/16")), net("10.1.0.0/16"));
        assert!(ten.covers(&net("10.1.0.0/16")) && !net("10.1.0.0/16").covers(&ten));
        assert_eq!(net("203.0.113.7").networks(false)[0].to_string(), "203.0.113.7");
        assert_eq!(net("192.168.1.77/24").networks(false)[0].to_string(), "192.168.1.0/24", "a network written with a host address");
        // the whole IPv6 range does not overflow
        let v6 = AddrSet::all(true).subtract(&net("2001:db8::/32"));
        assert!(v6.is_everyone(true) && !v6.contains(ip("2001:db8::1")) && v6.contains(ip("ffff::")));
        assert_eq!(AddrSet::all(true).networks(true)[0].to_string(), "::/0");
        assert!(net("2000::/3").is_everyone(true), "all global addresses are everyone");
        assert!(AddrSet::range(ip("10.0.0.5"), ip("10.0.0.6")).networks(false).len() == 2);
    }

    /// The walks along two sorted lists against what the words say, for sets full of small holes.
    #[test]
    fn test_address_sets_with_many_ranges() {
        let mut seed = 7u64;
        let mut random = |max: u128| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            u128::from(seed >> 33) % max
        };
        for round in 0..400 {
            let mut set = || {
                let ranges = (0..random(9)).map(|_| {
                    let from = random(60);
                    (from, from + random(6))
                });
                AddrSet::from_ranges(ranges.collect())
            };
            let (a, b) = (set(), set());
            let (both, rest, any) = (a.intersect(&b), a.subtract(&b), a.union(&b));
            let has = |s: &AddrSet, n: u128| s.0.iter().any(|(from, to)| (*from..=*to).contains(&n));
            for n in 0..70 {
                assert_eq!(has(&both, n), has(&a, n) && has(&b, n), "round {}: {} in {:?} and {:?}", round, n, a, b);
                assert_eq!(has(&rest, n), has(&a, n) && !has(&b, n), "round {}: {} in {:?} without {:?}", round, n, a, b);
                assert_eq!(has(&any, n), has(&a, n) || has(&b, n), "round {}: {} in {:?} or {:?}", round, n, a, b);
            }
            for s in [&both, &rest, &any] {
                assert!(s.0.windows(2).all(|w| w[0].1 + 1 < w[1].0) && s.0.iter().all(|(from, to)| from <= to), "{:?}", s);
            }
        }
        // a blocklist: each address one hole
        let list = AddrSet::from_ranges((0..50_000u128).map(|i| (i * 1000, i * 1000)).collect());
        let rest = AddrSet::all(false).subtract(&list);
        assert!(rest.is_everyone(false) && !rest.contains(ip("0.0.3.232")) && rest.contains(ip("0.0.3.233")));
        assert_eq!(rest.intersect(&net("0.0.3.0/24")).0, [(768, 999), (1001, 1023)]);
        assert_eq!(AddrSet::all(false).subtract(&rest), list);
    }

    /// The rules ufw, Tailscale and Docker load on a server: SSH and 443 for everyone, 5432 for a network, SSH limited.
    const LOADED: &str = r#"-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER-USER
-N ts-input
-N ufw-after-input
-N ufw-before-input
-N ufw-before-logging-input
-N ufw-logging-deny
-N ufw-not-local
-N ufw-skip-to-policy-input
-N ufw-user-input
-N ufw-user-limit
-N ufw-user-limit-accept
-A INPUT -j ts-input
-A INPUT -j ufw-before-logging-input
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
-A FORWARD -j DOCKER-USER
-A ts-input -s 100.101.102.103/32 -i lo -j ACCEPT
-A ts-input -i tailscale0 -j ACCEPT
-A ts-input -p udp -m udp --dport 41641 -j ACCEPT
-A ts-input -s 100.115.92.0/23 ! -i tailscale0 -j RETURN
-A ts-input -s 100.64.0.0/10 ! -i tailscale0 -j DROP
-A ufw-after-input -p udp -m udp --dport 137 -j ufw-skip-to-policy-input
-A ufw-after-input -m addrtype --dst-type BROADCAST -j ufw-skip-to-policy-input
-A ufw-before-input -i lo -j ACCEPT
-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A ufw-before-input -m conntrack --ctstate INVALID -j ufw-logging-deny
-A ufw-before-input -m conntrack --ctstate INVALID -j DROP
-A ufw-before-input -p icmp -m icmp --icmp-type 8 -j ACCEPT
-A ufw-before-input -p udp -m udp --sport 67 --dport 68 -j ACCEPT
-A ufw-before-input -j ufw-not-local
-A ufw-before-input -d 224.0.0.251/32 -p udp -m udp --dport 5353 -j ACCEPT
-A ufw-before-input -j ufw-user-input
-A ufw-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix "[UFW BLOCK] "
-A ufw-not-local -m addrtype --dst-type LOCAL -j RETURN
-A ufw-not-local -m addrtype --dst-type MULTICAST -j RETURN
-A ufw-not-local -m limit --limit 3/min --limit-burst 10 -j ufw-logging-deny
-A ufw-not-local -j DROP
-A ufw-skip-to-policy-input -j DROP
-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --mask 255.255.255.255 --rsource
-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --mask 255.255.255.255 --rsource -j ufw-user-limit
-A ufw-user-input -p tcp -m tcp --dport 22 -j ufw-user-limit-accept
-A ufw-user-input -p tcp -m multiport --dports 80,443 -m comment --comment "\'dapp_Nginx%20Full\'" -j ACCEPT
-A ufw-user-input -s 10.0.0.0/8 -p tcp -m tcp --dport 5432 -j ACCEPT
-A ufw-user-input -s 198.51.100.7/32 -j DROP
-A ufw-user-input -p tcp -m tcp --dport 8080 -j ACCEPT
-A ufw-user-limit -m limit --limit 3/min -j LOG --log-prefix "[UFW LIMIT BLOCK] "
-A ufw-user-limit -j REJECT --reject-with icmp-port-unreachable
-A ufw-user-limit-accept -j ACCEPT
"#;

    #[test]
    fn test_rules_of_ufw_and_tailscale() {
        let f = parse_iptables(LOADED, false).unwrap();
        let ssh = f.reach(&tcp("ens3", "10.0.0.5", 22));
        assert!(ssh.everyone() && ssh.maybe.is_empty(), "rate-limited is still open: {:?}", ssh);
        assert_eq!(ssh.by.iter().map(|(chain, _)| chain.as_str()).collect::<Vec<_>>(), ["ufw-user-limit-accept"]);
        assert!(f.reach(&tcp("ens3", "10.0.0.5", 443)).everyone());
        let db = f.reach(&tcp("ens3", "10.0.0.5", 5432));
        assert_eq!((db.everyone(), db.places()), (false, vec!["from 10.0.0.0/8".to_string()]));
        assert!(f.reach(&tcp("ens3", "10.0.0.5", 9000)).nobody());
        // Tailscale's own chain lets everything in before ufw is asked
        let vpn = f.reach(&tcp("tailscale0", "100.101.102.103", 9000));
        assert!(vpn.everyone());
        assert_eq!(vpn.past_ufw(), ["ts-input"]);
        let own = f.reach(&udp("ens3", "10.0.0.5", 41641));
        assert!(own.everyone() && own.past_ufw() == ["ts-input"]);
        // one denied address does not close a port, and mDNS / DHCP rules open nothing
        let web = f.reach(&tcp("ens3", "10.0.0.5", 8080));
        assert!(web.everyone() && !web.open.contains(ip("198.51.100.7")) && web.open.contains(ip("8.8.8.8")));
        assert!(!web.open.contains(ip("100.64.0.9")), "Tailscale drops its addresses on other interfaces");
        assert!(f.reach(&udp("ens3", "10.0.0.5", 5353)).nobody());
        // the port no rule names
        assert_eq!(f.unnamed_port(), 1);
        assert!(f.reach(&tcp("ens3", "10.0.0.5", f.unnamed_port())).nobody());
        // IPv6 isn't in this list: nothing filters it here
        assert!(f.reach(&tcp("ens3", "2001:db8::5", 9000)).everyone());
    }

    #[test]
    fn test_order_negation_and_conditions_sq_cannot_judge() {
        let parse = |rules: &str| parse_iptables(&format!("-P INPUT ACCEPT\n{}", rules), false).unwrap();
        let at = |f: &Filter, port| f.reach(&tcp("eth0", "203.0.113.5", port));
        // a rule that comes too late, and one that comes in time
        let late = parse("-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -s 198.51.100.7/32 -j DROP\n-A INPUT -j DROP\n");
        assert!(at(&late, 22).open.contains(ip("198.51.100.7")));
        let early = parse("-A INPUT -p tcp -m tcp --dport 8080 -j DROP\n-A INPUT -p tcp -m tcp --dport 8080 -j ACCEPT\n");
        assert!(at(&early, 8080).nobody() && at(&early, 8081).everyone());
        // everybody else is dropped first: only the office is left
        let office = parse("-A INPUT ! -s 192.0.2.0/24 -p tcp -m tcp --dport 22 -j DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n");
        assert_eq!(at(&office, 22).places(), ["from 192.0.2.0/24"]);
        assert!(at(&office, 80).everyone());
        // an ipset is a list sq doesn't read; blocking by one closes nothing for the others
        let set =
            parse("-A INPUT -p tcp -m tcp --dport 22 -m set --match-set office src -j ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j DROP\n");
        let r = at(&set, 22);
        assert!(!r.everyone() && !r.nobody());
        assert_eq!(r.places(), ["if in the set office"]);
        let banned = parse("-A INPUT -m set --match-set crowdsec src -j DROP\n");
        assert!(at(&banned, 22).everyone() && at(&banned, 22).maybe.is_empty());
        // a port range, an interface, everything but some ports
        let odd = parse(
            "-A INPUT -i eth1 -j ACCEPT\n-A INPUT -p tcp -m multiport ! --dports 22,443 -j REJECT --reject-with icmp-port-unreachable\n",
        );
        assert!(at(&odd, 443).everyone() && at(&odd, 80).nobody());
        assert!(odd.reach(&tcp("eth1", "192.168.0.5", 80)).everyone());
        assert_eq!(odd.unnamed_port(), 1, "22 is named, as a port the rule leaves alone");
        // packets no connection starts with
        let flags = parse(
            "-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -j DROP\n-A INPUT -p tcp -m tcp ! --tcp-flags FIN,SYN,RST,ACK SYN -m conntrack --ctstate NEW -j DROP\n",
        );
        assert!(at(&flags, 22).everyone());
        // limits and other hosts' states
        let limit = parse("-A INPUT -p tcp -m tcp --dport 22 -m limit --limit 3/min -j ACCEPT\n-A INPUT -j DROP\n");
        assert!(at(&limit, 22).everyone());
        let hits = parse("-A INPUT -p tcp -m tcp --dport 22 -m connlimit --connlimit-above 5 -j REJECT\n");
        assert!(at(&hits, 22).everyone());
        // chains: goto does not come back, return does
        let go = parse_iptables("-P INPUT DROP\n-N a\n-N b\n-A INPUT -g a\n-A INPUT -j ACCEPT\n-A a -j b\n-A b -p tcp -m tcp --dport 22 -j ACCEPT\n-A b -j RETURN\n", false).unwrap();
        assert!(at(&go, 22).everyone() && at(&go, 80).nobody());
        // a source port is something the client picks
        let sport = parse("-A INPUT -p udp -m udp --sport 53 -j ACCEPT\n-A INPUT -j DROP\n");
        assert_eq!(sport.reach(&udp("eth0", "203.0.113.5", 9000)).places(), ["if the client sends from port 53 (anyone can)"]);
    }

    /// Who leaves a chain under a condition goes on where it was called: the drop at the end of the chain is not for all.
    #[test]
    fn test_a_way_out_of_a_chain_under_a_condition() {
        let parse = |rules: &str| parse_iptables(rules, false).unwrap();
        let at = |f: &Filter, port| f.reach(&tcp("eth0", "203.0.113.5", port));
        // the usual chain against floods, in front of ufw's
        let flood = parse(
            "-P INPUT DROP\n-N syn-flood\n-N ufw-user-input\n-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j syn-flood\n\
             -A INPUT -j ufw-user-input\n-A syn-flood -m limit --limit 10/sec --limit-burst 50 -j RETURN\n-A syn-flood -j DROP\n\
             -A ufw-user-input -p tcp -m tcp --dport 5432 -j ACCEPT\n",
        );
        assert!(at(&flood, 5432).everyone() && at(&flood, 5432).maybe.is_empty(), "{:?}", at(&flood, 5432));
        assert!(at(&flood, 80).nobody());
        // Proxmox VE's own firewall: the way in is `RETURN` and the policy behind it
        let proxmox = |policy: &str| {
            parse(&format!(
                "-P INPUT {}\n-N PVEFW-HOST-IN\n-N PVEFW-INPUT\n-A INPUT -j PVEFW-INPUT\n-A PVEFW-INPUT -j PVEFW-HOST-IN\n\
                 -A PVEFW-HOST-IN -i lo -j ACCEPT\n-A PVEFW-HOST-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
                 -A PVEFW-HOST-IN -p tcp -m set --match-set PVEFW-0-management-v4 src -m tcp --dport 22 -j RETURN\n\
                 -A PVEFW-HOST-IN -j DROP\n",
                policy
            ))
        };
        assert_eq!(at(&proxmox("ACCEPT"), 22).places(), ["if in the set PVEFW-0-management-v4"]);
        assert!(at(&proxmox("ACCEPT"), 443).nobody());
        assert!(at(&proxmox("DROP"), 22).nobody(), "nothing behind the chain lets them in");
        // what follows is judged with that condition: the second rule about the same set is sure to match
        let set = "-m set --match-set office src";
        let office = parse(&format!(
            "-P INPUT DROP\n-N check\n-A INPUT -j check\n-A INPUT {set} -p tcp -m tcp --dport 80 -j DROP\n-A INPUT -s 198.51.100.0/24 -j DROP\n\
             -A INPUT -j ACCEPT\n-A check {set} -j RETURN\n-A check -j DROP\n",
        ));
        assert!(at(&office, 80).nobody(), "{:?}", at(&office, 80));
        let https = at(&office, 443);
        assert_eq!((https.places(), https.open.is_empty()), (vec!["if in the set office".to_string()], true));
        // goto: they leave the chain that sent them there as well
        let go =
            parse(&format!("-P INPUT ACCEPT\n-N a\n-N b\n-A INPUT -j a\n-A a -g b\n-A a -j DROP\n-A b {set} -j RETURN\n-A b -j DROP\n"));
        assert_eq!(at(&go, 22).places(), ["if in the set office"]);
        // hundreds of conditions in a row end, and nobody is called shut out
        let mut many = String::from("-P INPUT DROP\n");
        for i in 0..40 {
            many += &format!(
                "-N c{i}\n-A INPUT -j c{i}\n-A c{i} -m set --match-set s{i} src -j RETURN\n-A c{i} -m limit --limit 1/sec -j RETURN\n-A c{i} -j DROP\n"
            );
        }
        let many = parse(&(many + "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"));
        assert!(at(&many, 22).everyone());
    }

    /// ufw sets the policy for traffic through the server to drop: who has a rule in iptables' own list goes on.
    #[test]
    fn test_traffic_that_passes_through() {
        let f = parse_loaded(
            "@@ v4\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n-N DOCKER-FORWARD\n-N DOCKER-USER\n-N NETAVARK_FORWARD\n\
             -A FORWARD -j DOCKER-USER\n-A FORWARD -j DOCKER-FORWARD\n-A FORWARD -j NETAVARK_FORWARD\n-A FORWARD -i wg0 -o ens3 -j ACCEPT\n\
             -A DOCKER-FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n-A DOCKER-FORWARD -i docker0 ! -o docker0 -j ACCEPT\n\
             -A NETAVARK_FORWARD -s 10.88.0.0/16 -j ACCEPT\n@@ v6\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n@@ end\n",
        )
        .unwrap();
        let from = |iface: &str, network: &str| {
            let p = Packet { v6: network.contains(':'), iface, dst: None, proto: "tcp", port: 443 };
            f.passes(&p, "ens3").open.covers(&net(network))
        };
        assert!(from("docker0", "172.17.0.0/16") && from("wg0", "10.8.0.0/24") && from("podman0", "10.88.0.0/16"));
        assert!(!from("lxdbr0", "10.77.0.0/24"), "LXD's own rules are in a table of its own");
        assert!(!from("docker0", "fd00:1::/64"), "nothing for IPv6");
        assert!(!f.passes(&Packet { v6: false, iface: "wg0", dst: None, proto: "tcp", port: 443 }, "eth1").everyone());
        // the same rule says nothing about connections to the server itself
        assert!(f.reach(&tcp("wg0", "10.8.0.1", 5432)).everyone() && f.without_ufw().reach(&tcp("wg0", "10.8.0.1", 5432)).nobody());
        assert!(Filter::default().passes(&Packet { v6: false, iface: "lxdbr0", dst: None, proto: "tcp", port: 443 }, "ens3").nobody());
    }

    /// Where everybody gets in, a chain that opens the port to one address is not the reason.
    #[test]
    fn test_the_chain_that_let_them_in() {
        let f = parse_iptables(
            "-P INPUT DROP\n-N ufw-user-input\n-N office\n-A INPUT -s 198.51.100.20/32 -j ACCEPT\n-A INPUT -j office\n-A INPUT -j ufw-user-input\n\
             -A office -m set --match-set office src -j ACCEPT\n-A ufw-user-input -p tcp -m tcp --dport 443 -j ACCEPT\n",
            false,
        )
        .unwrap();
        let web = f.reach(&tcp("eth0", "203.0.113.5", 443));
        assert!(web.everyone() && web.past_ufw().is_empty(), "{:?}", web);
        let other = f.reach(&tcp("eth0", "203.0.113.5", 80));
        assert_eq!(
            (other.places(), other.past_ufw()),
            (vec!["from 198.51.100.20".into(), "if in the set office".into()], vec!["INPUT", "office"])
        );
    }

    /// A ruleset of one's own: `inet filter` with sets and a verdict map, IPv4 and IPv6 judged separately.
    const NFT: &str = r#"{"nftables": [
      {"metainfo": {"version": "1.1.3"}},
      {"table": {"family": "inet", "name": "filter", "handle": 1}},
      {"set": {"family": "inet", "name": "admins", "table": "filter", "type": "ipv4_addr", "handle": 4, "flags": ["interval"], "elem": ["203.0.113.7", {"prefix": {"addr": "10.8.0.0", "len": 24}}]}},
      {"chain": {"family": "inet", "table": "filter", "name": "input", "handle": 1, "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}},
      {"chain": {"family": "inet", "table": "filter", "name": "web", "handle": 2}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 5, "expr": [{"vmap": {"key": {"ct": {"key": "state"}}, "data": {"set": [["established", {"accept": null}], ["related", {"accept": null}], ["invalid", {"drop": null}]]}}}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 6, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": "lo"}}, {"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 7, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 22}}, {"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@admins"}}, {"counter": {"packets": 1, "bytes": 60}}, {"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 8, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}}, {"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": 5432}}, {"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 9, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "tcp", "field": "dport"}}, "right": {"set": [80, 443, {"range": [6000, 6007]}]}}}, {"jump": {"target": "web"}}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "input", "handle": 10, "expr": [{"match": {"op": "==", "left": {"meta": {"key": "l4proto"}}, "right": {"set": ["icmp", "ipv6-icmp"]}}}, {"accept": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "web", "handle": 11, "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "198.51.100.7"}}, {"drop": null}]}},
      {"rule": {"family": "inet", "table": "filter", "chain": "web", "handle": 12, "expr": [{"limit": {"rate": 100, "burst": 5, "per": "second"}}, {"accept": null}]}}
    ]}"#;

    #[test]
    fn test_nftables_ruleset() {
        let f = parse_nft(NFT, &[]).unwrap();
        let ssh = f.reach(&tcp("eth0", "203.0.113.5", 22));
        assert_eq!(ssh.places(), ["from 10.8.0.0/24", "from 203.0.113.7"]);
        assert!(f.reach(&tcp("eth0", "2001:db8::5", 22)).nobody(), "an IPv4 set lets nobody in over IPv6");
        assert!(f.reach(&tcp("eth0", "203.0.113.5", 5432)).nobody());
        assert!(f.reach(&tcp("eth0", "2001:db8::5", 5432)).everyone(), "open over IPv6 only");
        assert!(f.reach(&tcp("eth0", "203.0.113.5", 443)).everyone() && f.reach(&tcp("eth0", "2001:db8::5", 6003)).everyone());
        assert!(f.reach(&tcp("eth0", "203.0.113.5", 81)).nobody() && f.reach(&udp("eth0", "203.0.113.5", 443)).nobody());
        // tables read through iptables are left out, and chains without a hook filter nothing
        assert!(parse_nft(NFT, &["inet filter"]).unwrap().hooks.is_empty());
        assert!(parse_nft("not json", &[]).is_none());
        // fail2ban's chain drops some addresses: not a firewall
        let f2b = r#"{"nftables": [{"table": {"family": "inet", "name": "f2b"}}, {"set": {"family": "inet", "table": "f2b", "name": "bad", "elem": [{"elem": {"val": "192.0.2.9", "timeout": 600}}]}},
          {"chain": {"family": "inet", "table": "f2b", "name": "in", "type": "filter", "hook": "input", "prio": -1, "policy": "accept"}},
          {"rule": {"family": "inet", "table": "f2b", "chain": "in", "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "saddr"}}, "right": "@bad"}}, {"reject": {"type": "icmp", "expr": "port-unreachable"}}]}}]}"#;
        let f = parse_nft(f2b, &[]).unwrap();
        let r = f.reach(&tcp("eth0", "203.0.113.5", f.unnamed_port()));
        assert!(r.everyone() && !r.open.contains(ip("192.0.2.9")));
    }

    /// Conditions that are statements of their own in nftables: a rule with one of them is not for every packet.
    #[test]
    fn test_nftables_rules_for_some_packets_only() {
        let with = |expr: &str| {
            parse_nft(
                &format!(
                    r#"{{"nftables": [{{"table": {{"family": "inet", "name": "f"}}}},
                      {{"chain": {{"family": "inet", "table": "f", "name": "in", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}}},
                      {{"rule": {{"family": "inet", "table": "f", "chain": "in", "expr": [{}, {{"drop": null}}]}}}}]}}"#,
                    expr
                ),
                &[],
            )
            .unwrap()
            .reach(&tcp("eth0", "203.0.113.5", 22))
        };
        let address = r#"{"payload": {"protocol": "ip", "field": "saddr"}}"#;
        for some in [
            // add @denylist { ip saddr limit rate over 10/minute } drop; without `stmt` as older versions print it
            format!(
                r#"{{"set": {{"op": "add", "elem": {address}, "set": "@denylist", "stmt": [{{"limit": {{"rate": 10, "per": "minute", "inv": true}}}}]}}}}"#
            ),
            format!(r#"{{"set": {{"op": "add", "elem": {address}, "set": "@denylist"}}}}"#),
            format!(
                r#"{{"meter": {{"key": {address}, "stmt": {{"limit": {{"rate": 10, "per": "second", "inv": true}}}}, "name": "flood"}}}}"#
            ),
            r#"{"quota": {"val": 1, "val_unit": "gbytes", "inv": true}}"#.to_string(),
            // the sender uses an address of this server: spoofed, and never a client
            r#"{"match": {"op": "==", "left": {"fib": {"result": "type", "flags": "saddr"}}, "right": "local"}}"#.to_string(),
            r#"{"match": {"op": "!=", "left": {"fib": {"result": "type", "flags": ["saddr", "iif"]}}, "right": "unicast"}}"#.to_string(),
            // no way back to the sender through this interface
            r#"{"match": {"op": "==", "left": {"fib": {"result": "oif", "flags": ["saddr", "iif"]}}, "right": false}}"#.to_string(),
            r#"{"match": {"op": "!=", "left": {"fib": {"result": "type", "flags": "daddr"}}, "right": {"set": ["local", "broadcast"]}}}"#
                .to_string(),
        ] {
            assert!(with(&some).everyone(), "{}", some);
        }
        assert!(with(r#"{"match": {"op": "==", "left": {"fib": {"result": "type", "flags": "daddr"}}, "right": "local"}}"#).nobody());
        assert!(with(r#"{"match": {"op": "==", "left": {"fib": {"result": "type", "flags": "saddr"}}, "right": "unicast"}}"#).nobody());
        assert!(with(r#"{"counter": {"packets": 0, "bytes": 0}}"#).nobody());
    }

    /// One rule of a table for both families, with everything open that it leaves alone.
    fn one_rule(expr: &str) -> Filter {
        let doc = format!(
            r#"{{"nftables": [{{"table": {{"family": "inet", "name": "f"}}}},
              {{"chain": {{"family": "inet", "table": "f", "name": "in", "type": "filter", "hook": "input", "prio": 0, "policy": "accept"}}}},
              {{"rule": {{"family": "inet", "table": "f", "chain": "in", "expr": [{}]}}}}]}}"#,
            expr
        );
        parse_nft(&doc, &[]).unwrap()
    }

    const V4: &str = "203.0.113.5";
    const V6: &str = "2001:db8::5";

    /// The same comparisons as nft 0.9.8, 1.0.6 and 1.1.3 print them (their own tests: tests/py/inet/tcp.t.json).
    #[test]
    fn test_tcp_flags_of_a_new_connection() {
        const FLAGS: &str = r#"{"payload": {"protocol": "tcp", "field": "flags"}}"#;
        let blocks = |mask: &str, op: &str, right: &str| {
            let left = if mask.is_empty() { FLAGS.to_string() } else { format!(r#"{{"&": [{}, {}]}}"#, FLAGS, mask) };
            let expr = format!(r#"{{"match": {{"op": "{}", "left": {}, "right": {}}}}}, {{"drop": null}}"#, op, left, right);
            let f = one_rule(&expr);
            assert!(f.reach(&udp("eth0", V4, 53)).everyone(), "{}: TCP only", expr);
            let reach = f.reach(&tcp("eth0", V4, 22));
            assert!(reach.maybe.is_empty(), "{}", expr);
            reach.nobody()
        };
        for (mask, op, right, syn) in [
            // the usual "bad flags" rules leave a new connection alone, however they are printed
            (r#"["fin", "syn"]"#, "==", r#"["fin", "syn"]"#, false),
            (r#"{"|": ["fin", "syn"]}"#, "==", r#"{"|": ["fin", "syn"]}"#, false),
            (r#"["syn", "rst"]"#, "==", r#"["syn", "rst"]"#, false),
            (r#"["fin", "syn", "rst", "psh", "ack", "urg"]"#, "==", "0", false),
            ("", "==", "255", false),
            ("", "!", r#""syn""#, false),
            ("", "!", r#"["syn", "ack"]"#, false),
            (r#"["fin", "syn", "rst", "ack"]"#, "!=", r#""syn""#, false),
            (r#"{"|": ["fin", {"|": ["syn", {"|": ["rst", "ack"]}]}]}"#, "!=", r#""syn""#, false),
            (r#"["fin", "ack"]"#, "==", r#""fin""#, false),
            ("", "==", r#"{"set": [{"|": ["syn", "ack"]}, "fin"]}"#, false),
            // these are about it
            (r#"["fin", "syn", "rst", "ack"]"#, "==", r#""syn""#, true),
            (r#""syn""#, "==", r#""syn""#, true),
            (r#"["fin", "syn", "rst", "ack"]"#, "!=", r#"["syn", "ack"]"#, true),
            (r#"["fin", "ack"]"#, "==", "0", true),
            ("", "==", r#""syn""#, true),
            ("", "in", r#""syn""#, true),
            ("", "in", r#"["syn", "ack"]"#, true),
            ("", "!", r#"["fin", "rst"]"#, true),
            ("", "==", r#"{"set": ["syn", {"|": ["syn", "ack"]}]}"#, true),
            ("", "!=", r#"{"set": ["fin", "urg"]}"#, true),
        ] {
            assert_eq!(blocks(mask, op, right), syn, "flags & {} {} {}", mask, op, right);
        }
    }

    /// Rules in a table for both families that are about one of them.
    #[test]
    fn test_nftables_rules_for_one_family() {
        let (v4, v6) = (tcp("eth0", V4, 5432), tcp("eth0", V6, 5432));
        // nft leaves the family out of what it prints: the kind of the answer says it
        let icmp = one_rule(r#"{"reject": {"type": "icmp", "expr": "port-unreachable"}}"#);
        assert!(icmp.reach(&v4).nobody() && icmp.reach(&v6).everyone());
        let icmpv6 = one_rule(r#"{"reject": {"type": "icmpv6", "expr": "no-route"}}"#);
        assert!(icmpv6.reach(&v4).everyone() && icmpv6.reach(&v6).nobody());
        for both in
            [r#"{"reject": {"type": "icmpx", "expr": "admin-prohibited"}}"#, r#"{"reject": null}"#, r#"{"reject": {"type": "tcp reset"}}"#]
        {
            assert!(one_rule(both).reach(&v4).nobody() && one_rule(both).reach(&v6).nobody(), "{}", both);
        }
        // `ip protocol tcp` is a field of an IPv4 packet
        let proto =
            r#"{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "protocol"}}, "right": "tcp"}}, {"drop": null}"#;
        assert!(one_rule(proto).reach(&v4).nobody() && one_rule(proto).reach(&v6).everyone());
        // both at once is no packet
        let none = r#"{"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}}, {"reject": {"type": "icmp"}}"#;
        assert!(one_rule(none).reach(&v4).everyone() && one_rule(none).reach(&v6).everyone());
    }

    /// A rule can ask twice about the same thing, and all of it holds.
    #[test]
    fn test_more_than_one_condition_of_a_kind() {
        let port = |op: &str, port: u16| {
            format!(r#"{{"match": {{"op": "{}", "left": {{"payload": {{"protocol": "tcp", "field": "dport"}}}}, "right": {}}}}}"#, op, port)
        };
        let f = one_rule(&format!(r#"{}, {}, {{"drop": null}}"#, port("!=", 22), port("!=", 5432)));
        let at = |port| f.reach(&tcp("eth0", V4, port));
        assert!(at(22).everyone() && at(5432).everyone() && at(80).nobody());
        let not = |name: &str| format!(r#"{{"match": {{"op": "!=", "left": {{"meta": {{"key": "iifname"}}}}, "right": "{}"}}}}"#, name);
        let f = one_rule(&format!(r#"{}, {}, {{"drop": null}}"#, not("eth0"), not("wg0")));
        assert!(f.reach(&tcp("eth0", V4, 80)).everyone() && f.reach(&tcp("wg0", V4, 80)).everyone());
        assert!(f.reach(&tcp("eth1", V4, 80)).nobody());
        // iptables: what is no address of this server, nor for all of them
        let other =
            parse_iptables("-P INPUT ACCEPT\n-A INPUT -m addrtype ! --dst-type LOCAL,BROADCAST,MULTICAST -j DROP\n", false).unwrap();
        assert!(other.reach(&tcp("eth0", V4, 80)).everyone());
        let own = parse_iptables("-P INPUT ACCEPT\n-A INPUT -m addrtype --dst-type BROADCAST,LOCAL -j DROP\n", false).unwrap();
        assert!(own.reach(&tcp("eth0", V4, 80)).nobody());
        let spoofed = parse_iptables("-P INPUT ACCEPT\n-A INPUT -m addrtype --src-type LOCAL,MULTICAST -j DROP\n", false).unwrap();
        assert!(spoofed.reach(&tcp("eth0", V4, 80)).everyone());
    }

    #[test]
    fn test_nftables_catch_all_and_tables_switched_off() {
        // tcp dport vmap { 22 : accept, * : drop }, wherever the last entry is printed
        let map = r#"{"vmap": {"key": {"payload": {"protocol": "tcp", "field": "dport"}}, "data": {"set": [["*", {"drop": null}], [22, {"accept": null}], [443, {"accept": null}]]}}}"#;
        let f = one_rule(map);
        let at = |port| f.reach(&tcp("eth0", V4, port));
        assert!(at(22).everyone() && at(443).everyone() && at(5432).nobody(), "{:?}", f);
        // each entry of a map of addresses, thousands of them, in no time
        let entries: Vec<String> =
            (0..20_000u32).map(|i| format!(r#"["{}", {{"drop": null}}]"#, Ipv4Addr::from(0x0b00_0000 + i * 2))).collect();
        let map = format!(
            r#"{{"vmap": {{"key": {{"payload": {{"protocol": "ip", "field": "saddr"}}}}, "data": {{"set": [["10.0.0.7", {{"accept": null}}], {}]}}}}}}"#,
            entries.join(", ")
        );
        let f = one_rule(&map);
        assert_eq!(f.tables[0].chains["in"].len(), 2, "one rule for each verdict");
        assert!(at(22).everyone() && !f.reach(&tcp("eth0", V4, 22)).open.contains(ip("11.0.0.8")));
        // the kernel asks nothing of a dormant table
        for flags in [r#""dormant""#, r#"["dormant"]"#] {
            let doc = format!(
                r#"{{"nftables": [{{"table": {{"family": "inet", "name": "f", "flags": {}}}}},
                  {{"chain": {{"family": "inet", "table": "f", "name": "in", "type": "filter", "hook": "input", "prio": 0, "policy": "drop"}}}}]}}"#,
                flags
            );
            assert!(parse_nft(&doc, &[]).unwrap().hooks.is_empty(), "{}", flags);
        }
        // nft 0.9.8 and 1.0.2 don't name a match of iptables: "accept established traffic" is not "accept everything"
        let xt = one_rule(r#"{"xt": null}, {"counter": {"packets": 1, "bytes": 1}}, {"accept": null}"#);
        assert!(!xt.tables[0].chains["in"][0].cond.unknown.is_empty());
    }

    /// `! --match-set office src -j DROP`: whoever goes on is one of the office, whatever the next rules say.
    #[test]
    fn test_everybody_else_is_dropped() {
        let parse = |rules: &str| parse_iptables(&format!("-P INPUT DROP\n{}", rules), false).unwrap();
        let at = |f: &Filter, port| f.reach(&tcp("eth0", V4, port));
        let office = parse(
            "-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT\n-A INPUT -m set ! --match-set office src -j DROP\n-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT\n",
        );
        assert_eq!((at(&office, 5432).places(), at(&office, 5432).everyone()), (vec!["if in the set office".to_string()], false));
        assert!(at(&office, 443).everyone() && at(&office, 80).nobody());
        let country = parse("-A INPUT -m geoip ! --src-cc DE,AT -j DROP\n-A INPUT -j ACCEPT\n");
        assert_eq!(at(&country, 22).places(), ["if src-cc DE,AT"]);
        let knock = parse(
            "-A INPUT -p tcp -m tcp --dport 22 -m recent ! --rcheck --seconds 30 --name knock --mask 255.255.255.255 --rsource -j DROP\n\
             -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n",
        );
        assert_eq!(at(&knock, 22).places(), ["if the address was seen before (-m recent)"]);
        // a list of addresses to refuse, and a condition that says nothing about who they are, close nothing for the others
        for open in ["-m set --match-set crowdsec src", "-m ttl ! --ttl-gt 5"] {
            assert!(at(&parse(&format!("-A INPUT {} -j DROP\n-A INPUT -j ACCEPT\n", open)), 22).everyone(), "{}", open);
        }
    }

    /// /etc/ufw/before.rules is no part of ufw's list: what it lets in stays open whatever an update does.
    #[test]
    fn test_what_ufw_does_not_write_anew() {
        let own = LOADED.replace(
            "-A ufw-before-input -j ufw-not-local\n",
            "-A ufw-before-input -s 198.51.100.0/24 -p tcp -m tcp --dport 22 -j ACCEPT\n-A ufw-before-input -j ufw-not-local\n",
        );
        let f = parse_iptables(&own, false).unwrap().without_ufw();
        let at = |port| f.reach(&tcp("ens3", "10.0.0.5", port));
        assert_eq!((at(22).places(), at(22).past_ufw()), (vec!["from 198.51.100.0/24".to_string()], vec!["ufw-before-input"]));
        assert!(at(443).nobody() && at(8080).nobody(), "the rules of the list are left out");
        assert!(parse_iptables(LOADED, false).unwrap().without_ufw().reach(&tcp("ens3", "10.0.0.5", 22)).nobody());
        assert!(["ufw", "ufw-user-input", "ufw6-user-limit-accept", "ufw6-track-input"].iter().all(|c| from_the_list(c)));
        assert!(["ufw-before-input", "ufw6-after-input", "ufwish", "INPUT"].iter().all(|c| !from_the_list(c)));
    }

    /// Rules for single addresses are read as one, with the same answers.
    #[test]
    fn test_neighbours_for_single_addresses() {
        let mut seed = 11u64;
        let mut random = |max: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % max
        };
        for round in 0..200 {
            let rules: Vec<Rule> = (0..20)
                .map(|_| {
                    let mut cond = Cond::default();
                    if random(5) > 0 {
                        cond.narrow_src(AddrSet::network(&Network::parse(&format!("10.0.0.{}/{}", random(16), 29 + random(4))).unwrap()));
                    }
                    if random(3) == 0 {
                        cond.ports.push((vec![(22, 22)], random(2) == 0));
                    }
                    cond.rate = random(8) == 0;
                    cond.unknown.extend((random(6) == 0).then(|| "in the set office".to_string()));
                    Rule { cond, target: [Target::Accept, Target::Drop, Target::Drop, Target::Next][random(4) as usize].clone() }
                })
                .collect();
            let short = merged(rules.clone());
            assert!(short.len() <= rules.len());
            for port in [22, 80] {
                let packet = tcp("eth0", V4, port);
                let of = |rules: &[Rule]| {
                    let r = Filter::from_rules(UFW_LIST, rules.to_vec(), false).reach(&packet);
                    (r.open, r.maybe)
                };
                assert_eq!(of(&short), of(&rules), "round {}: {:?}", round, rules);
            }
        }
        // fail2ban with 30,000 banned addresses, and a few rules between them
        let bans: String = (0..30_000u32)
            .map(|i| format!("-A f2b-sshd -s {}/32 -j REJECT --reject-with icmp-port-unreachable\n", Ipv4Addr::from(0x0b00_0000 + i * 3)))
            .collect();
        let f = parse_iptables(
            &format!("-P INPUT ACCEPT\n-N f2b-sshd\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\n{}-A f2b-sshd -j RETURN\n", bans),
            false,
        )
        .unwrap();
        assert_eq!(f.tables[0].chains["f2b-sshd"].len(), 2);
        let ssh = f.reach(&tcp("eth0", V4, 22));
        assert!(ssh.everyone() && !ssh.open.contains(ip("11.0.0.3")) && ssh.open.contains(ip("11.0.0.4")));
    }

    #[test]
    fn test_loaded_sections() {
        let script = |body: &str| format!("\n{}\n@@ end\n", body);
        // both families, and the same rules once more as nft shows them (left out)
        let both = script(&format!("@@ v4\n{}\n@@ v6\n-P INPUT ACCEPT\n\n@@ nft\n{}", LOADED, NFT));
        let f = parse_loaded(&both).unwrap();
        assert!(f.reach(&tcp("ens3", "10.0.0.5", 8080)).nobody(), "both the iptables rules and inet filter have to let it in");
        assert!(f.reach(&tcp("ens3", "10.0.0.5", 443)).everyone());
        assert!(f.reach(&tcp("ens3", "2001:db8::5", 443)).everyone() && f.reach(&tcp("ens3", "2001:db8::5", 8080)).nobody());
        // iptables could not list its table: nft's view of it is used
        let f = parse_loaded(&script(&format!("@@ v4\n@@ failed\n@@ nft\n{}", NFT))).unwrap();
        assert!(f.reach(&tcp("eth0", "203.0.113.5", 8080)).nobody());
        // nothing to ask: no rules; a cut-off answer, or a tool that failed: unknown
        assert!(parse_loaded(&script("")).unwrap().hooks.is_empty());
        assert!(parse_loaded("@@ v4\n-P INPUT DROP\n").is_none());
        assert!(parse_loaded(&script("@@ nft\n@@ failed")).is_none());
        assert!(parse_loaded(&script(&format!("@@ v4\n{}\n@@ old4\n@@ failed", LOADED))).is_none());
    }
}
