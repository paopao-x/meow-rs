//! Compact, immutable IP range sets for GEOIP / IP-ASN / ipcidr rule-sets.
//!
//! A set is two sorted, disjoint, coalesced interval lists (IPv4 and IPv6),
//! each stored as parallel `starts` / `ends` arrays. Membership is one
//! binary search over `starts` (4-byte stride for IPv4) plus one bounds
//! check — no pointer chasing. Memory is 8 bytes per IPv4 interval and
//! 32 bytes per IPv6 interval after coalescing, versus one 16-byte heap
//! node per prefix *bit* for the Patricia trie this replaces.
//!
//! Adjacent and overlapping networks merge into one interval at build time,
//! which preserves membership exactly (a rule-set matches an address iff
//! some entry contains it) while typically shrinking country tables by a
//! large factor.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// Sorted, disjoint inclusive intervals over one address family.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Intervals<A: Copy + Ord> {
    starts: Box<[A]>,
    ends: Box<[A]>,
}

impl<A: Copy + Ord> Intervals<A> {
    #[inline]
    fn contains(&self, addr: A) -> bool {
        // Index of the last interval whose start is <= addr.
        let idx = self.starts.partition_point(|&start| start <= addr);
        idx > 0 && addr <= self.ends[idx - 1]
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    fn len(&self) -> usize {
        self.starts.len()
    }

    /// Coalesce an unordered list of inclusive intervals.
    fn from_unsorted(mut ranges: Vec<(A, A)>, next: impl Fn(A) -> Option<A>) -> Self {
        ranges.sort_unstable();
        let mut starts: Vec<A> = Vec::new();
        let mut ends: Vec<A> = Vec::new();
        for (start, end) in ranges {
            if let Some(last_end) = ends.last_mut() {
                // Overlapping or adjacent: extend the previous interval.
                let touches = start <= *last_end || next(*last_end) == Some(start);
                if touches {
                    if end > *last_end {
                        *last_end = end;
                    }
                    continue;
                }
            }
            starts.push(start);
            ends.push(end);
        }
        Self {
            starts: starts.into_boxed_slice(),
            ends: ends.into_boxed_slice(),
        }
    }

    /// Adopt already-sorted intervals, requiring the canonical coalesced form:
    /// each start <= its end, strictly increasing, with at least one address
    /// between neighbours (otherwise a builder would have merged them).
    fn from_coalesced(starts: Vec<A>, ends: Vec<A>, next: impl Fn(A) -> Option<A>) -> Option<Self> {
        if starts.len() != ends.len() {
            return None;
        }
        for index in 0..starts.len() {
            if starts[index] > ends[index] {
                return None;
            }
            if index > 0 {
                let next_after_previous = next(ends[index - 1])?;
                if starts[index] <= next_after_previous {
                    return None;
                }
            }
        }
        Some(Self {
            starts: starts.into_boxed_slice(),
            ends: ends.into_boxed_slice(),
        })
    }
}

/// Immutable IPv4 + IPv6 range set. Build with [`IpRangeSetBuilder`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IpRangeSet {
    v4: Intervals<u32>,
    v6: Intervals<u128>,
    /// Complement of the stored exclusions, used by V2Ray inverse GeoIP.
    inverse: bool,
}

impl IpRangeSet {
    /// Build directly from networks; convenience over the builder.
    pub fn from_nets<I: IntoIterator<Item = IpNet>>(nets: I) -> Self {
        let mut builder = IpRangeSetBuilder::default();
        for net in nets {
            builder.add(net);
        }
        builder.build()
    }

    #[inline]
    pub fn contains(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => self.contains_v6(v6),
        }
    }

    #[inline]
    pub fn contains_v4(&self, addr: Ipv4Addr) -> bool {
        self.v4.contains(u32::from(addr)) != self.inverse
    }

    #[inline]
    pub fn contains_v6(&self, addr: Ipv6Addr) -> bool {
        self.v6.contains(u128::from(addr)) != self.inverse
    }

    /// True iff every address of `net` is in the set.
    pub fn covers(&self, net: IpNet) -> bool {
        match net {
            IpNet::V4(v4) => {
                let (start, end) = v4_bounds(v4);
                if self.inverse {
                    let i = self.v4.starts.partition_point(|&s| s <= end);
                    return i == 0 || self.v4.ends[i - 1] < start;
                }
                let idx = self.v4.starts.partition_point(|&s| s <= start);
                idx > 0 && end <= self.v4.ends[idx - 1]
            }
            IpNet::V6(v6) => {
                let (start, end) = v6_bounds(v6);
                if self.inverse {
                    let i = self.v6.starts.partition_point(|&s| s <= end);
                    return i == 0 || self.v6.ends[i - 1] < start;
                }
                let idx = self.v6.starts.partition_point(|&s| s <= start);
                idx > 0 && end <= self.v6.ends[idx - 1]
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        if self.inverse {
            !self.has_v4() && !self.has_v6()
        } else {
            self.v4.is_empty() && self.v6.is_empty()
        }
    }

    pub fn has_v4(&self) -> bool {
        if self.inverse {
            !(self.v4.starts.as_ref() == [0] && self.v4.ends.as_ref() == [u32::MAX])
        } else {
            !self.v4.is_empty()
        }
    }

    pub fn has_v6(&self) -> bool {
        if self.inverse {
            !(self.v6.starts.as_ref() == [0] && self.v6.ends.as_ref() == [u128::MAX])
        } else {
            !self.v6.is_empty()
        }
    }

    /// Preserve V2Ray's inverse flag as metadata instead of expanding exclusions.
    pub fn complement(mut self) -> Self {
        self.inverse = !self.inverse;
        self
    }

    /// Number of coalesced intervals (IPv4, IPv6).
    pub fn interval_counts(&self) -> (usize, usize) {
        (self.v4.len(), self.v6.len())
    }

    /// Serialise this immutable set into the portable snapshot format.
    ///
    /// Layout (little-endian):
    ///
    /// ```text
    /// magic:    [u8; 4] = "MIP1"
    /// flags:    u8       bit 0 = inverse, other bits reserved (must be 0)
    /// v4_count: u32
    /// v4 starts: v4_count × u32
    /// v4 ends:   v4_count × u32
    /// v6_count: u32
    /// v6 starts: v6_count × u128
    /// v6 ends:   v6_count × u128
    /// ```
    ///
    /// The interval arrays are stored exactly as built (sorted, disjoint, and
    /// coalesced), so a decoded set is byte-identical when re-encoded and has
    /// the same membership semantics. Returns `None` if a count does not fit
    /// `u32`.
    pub fn compiled_snapshot(&self) -> Option<Vec<u8>> {
        let v4_count = u32::try_from(self.v4.len()).ok()?;
        let v6_count = u32::try_from(self.v6.len()).ok()?;
        let mut out = Vec::new();
        out.extend_from_slice(&SNAPSHOT_MAGIC);
        out.push(if self.inverse {
            SNAPSHOT_FLAG_INVERSE
        } else {
            0
        });
        out.extend_from_slice(&v4_count.to_le_bytes());
        for start in &self.v4.starts {
            out.extend_from_slice(&start.to_le_bytes());
        }
        for end in &self.v4.ends {
            out.extend_from_slice(&end.to_le_bytes());
        }
        out.extend_from_slice(&v6_count.to_le_bytes());
        for start in &self.v6.starts {
            out.extend_from_slice(&start.to_le_bytes());
        }
        for end in &self.v6.ends {
            out.extend_from_slice(&end.to_le_bytes());
        }
        Some(out)
    }

    /// Rebuild a set from [`Self::compiled_snapshot`] bytes.
    ///
    /// Returns `None` for truncated/trailing input, unknown flags, out-of-order
    /// or still-adjacent intervals (which a builder would have coalesced), or
    /// any count larger than the remaining payload could hold.
    pub fn from_compiled_snapshot(bytes: &[u8]) -> Option<Self> {
        let mut reader = SnapshotReader::new(bytes);
        if reader.take(4)? != SNAPSHOT_MAGIC.as_slice() {
            return None;
        }
        let flags = reader.u8()?;
        if flags & !SNAPSHOT_FLAG_INVERSE != 0 {
            return None;
        }
        let inverse = flags & SNAPSHOT_FLAG_INVERSE != 0;

        // Each IPv4 interval is two u32 values; reject impossible counts
        // before allocating.
        let v4_count = usize::try_from(reader.u32()?).ok()?;
        if v4_count > reader.remaining() / 8 {
            return None;
        }
        let mut v4_starts = Vec::with_capacity(v4_count);
        let mut v4_ends = Vec::with_capacity(v4_count);
        for _ in 0..v4_count {
            v4_starts.push(reader.u32()?);
        }
        for _ in 0..v4_count {
            v4_ends.push(reader.u32()?);
        }
        let v4 = Intervals::from_coalesced(v4_starts, v4_ends, |a: u32| a.checked_add(1))?;

        // Each IPv6 interval is two u128 values (32 bytes).
        let v6_count = usize::try_from(reader.u32()?).ok()?;
        if v6_count > reader.remaining() / 32 {
            return None;
        }
        let mut v6_starts = Vec::with_capacity(v6_count);
        let mut v6_ends = Vec::with_capacity(v6_count);
        for _ in 0..v6_count {
            v6_starts.push(reader.u128()?);
        }
        for _ in 0..v6_count {
            v6_ends.push(reader.u128()?);
        }
        let v6 = Intervals::from_coalesced(v6_starts, v6_ends, |a: u128| a.checked_add(1))?;

        if reader.remaining() != 0 {
            return None;
        }
        Some(Self { v4, v6, inverse })
    }
}

const SNAPSHOT_MAGIC: [u8; 4] = *b"MIP1";
const SNAPSHOT_FLAG_INVERSE: u8 = 1;

/// Bounds-checked cursor over snapshot bytes.
struct SnapshotReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SnapshotReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u128(&mut self) -> Option<u128> {
        Some(u128::from_le_bytes(self.take(16)?.try_into().ok()?))
    }
}

/// Accumulates networks, then coalesces them into an [`IpRangeSet`].
#[derive(Debug, Default)]
pub struct IpRangeSetBuilder {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRangeSetBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, net: IpNet) {
        match net {
            IpNet::V4(v4) => self.add_v4(v4),
            IpNet::V6(v6) => self.add_v6(v6),
        }
    }

    pub fn add_v4(&mut self, net: Ipv4Net) {
        let (start, end) = v4_bounds(net);
        push_merging(&mut self.v4, start, end, |a| a.checked_add(1));
    }

    pub fn add_v6(&mut self, net: Ipv6Net) {
        let (start, end) = v6_bounds(net);
        push_merging(&mut self.v6, start, end, |a| a.checked_add(1));
    }

    /// Add an inclusive binary interval without expanding it into CIDR strings.
    pub(crate) fn add_range(&mut self, from: IpAddr, to: IpAddr) -> Result<(), String> {
        match (from, to) {
            (IpAddr::V4(a), IpAddr::V4(b)) if a <= b => {
                push_merging(&mut self.v4, u32::from(a), u32::from(b), |n| {
                    n.checked_add(1)
                });
            }
            (IpAddr::V6(a), IpAddr::V6(b)) if a <= b => {
                push_merging(&mut self.v6, u128::from(a), u128::from(b), |n| {
                    n.checked_add(1)
                });
            }
            _ => return Err("invalid or mixed-family IP range".into()),
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn build(self) -> IpRangeSet {
        IpRangeSet {
            v4: Intervals::from_unsorted(self.v4, |a| a.checked_add(1)),
            v6: Intervals::from_unsorted(self.v6, |a| a.checked_add(1)),
            inverse: false,
        }
    }
}

/// Append an interval, folding it into the previous one when it overlaps
/// or touches it. Sources such as an MMDB walk emit networks in address
/// order, so this keeps the pending list at its coalesced size instead of
/// buffering every raw network until `build` (the walk of one large
/// country otherwise peaks at several MiB of `u128` pairs). Unordered input
/// simply falls through to `build`'s sort-and-merge.
#[inline]
fn push_merging<A: Copy + Ord>(
    pending: &mut Vec<(A, A)>,
    start: A,
    end: A,
    next: impl Fn(A) -> Option<A>,
) {
    if let Some(last) = pending.last_mut() {
        let touches = start >= last.0 && (start <= last.1 || next(last.1) == Some(start));
        if touches {
            if end > last.1 {
                last.1 = end;
            }
            return;
        }
    }
    pending.push((start, end));
}

#[inline]
fn v4_bounds(net: Ipv4Net) -> (u32, u32) {
    (u32::from(net.network()), u32::from(net.broadcast()))
}

#[inline]
fn v6_bounds(net: Ipv6Net) -> (u128, u128) {
    (u128::from(net.network()), u128::from(net.broadcast()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(entries: &[&str]) -> IpRangeSet {
        IpRangeSet::from_nets(entries.iter().map(|e| e.parse().unwrap()))
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_set_contains_nothing() {
        let s = IpRangeSet::default();
        assert!(s.is_empty());
        assert!(!s.contains(ip("0.0.0.0")));
        assert!(!s.contains(ip("255.255.255.255")));
        assert!(!s.contains(ip("::")));
    }

    #[test]
    fn membership_matches_prefix_semantics() {
        let s = set(&["10.0.0.0/8", "192.168.1.0/24", "2001:db8::/32", "fd00::/8"]);
        assert!(s.contains(ip("10.1.2.3")));
        assert!(s.contains(ip("10.0.0.0")));
        assert!(s.contains(ip("10.255.255.255")));
        assert!(!s.contains(ip("11.0.0.0")));
        assert!(!s.contains(ip("9.255.255.255")));
        assert!(s.contains(ip("192.168.1.77")));
        assert!(!s.contains(ip("192.168.2.1")));
        assert!(s.contains(ip("2001:db8::1")));
        assert!(!s.contains(ip("2001:db9::1")));
        assert!(s.contains(ip("fd12::1")));
        assert!(!s.contains(ip("fe80::1")));
    }

    #[test]
    fn adjacent_and_nested_networks_coalesce() {
        let s = set(&[
            "10.0.0.0/24",
            "10.0.1.0/24",
            "10.0.0.128/25", // nested
            "10.0.2.0/23",   // adjacent to the /23 formed above
            "10.0.8.0/24",   // gap
        ]);
        assert_eq!(s.interval_counts(), (2, 0));
        assert!(s.contains(ip("10.0.3.255")));
        assert!(!s.contains(ip("10.0.4.0")));
        assert!(s.contains(ip("10.0.8.1")));
    }

    #[test]
    fn covers_requires_full_containment() {
        let s = set(&["10.0.0.0/9", "10.128.0.0/9", "2001:db8::/48"]);
        assert!(s.covers("10.0.0.0/8".parse().unwrap()));
        assert!(s.covers("10.5.0.0/16".parse().unwrap()));
        assert!(!s.covers("10.0.0.0/7".parse().unwrap()));
        assert!(!s.covers("11.0.0.0/8".parse().unwrap()));
        assert!(s.covers("2001:db8::/64".parse().unwrap()));
        assert!(!s.covers("2001:db8::/32".parse().unwrap()));
    }

    #[test]
    fn full_address_space_edges() {
        let s = set(&["0.0.0.0/0", "::/0"]);
        assert_eq!(s.interval_counts(), (1, 1));
        assert!(s.contains(ip("0.0.0.0")));
        assert!(s.contains(ip("255.255.255.255")));
        assert!(s.contains(ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")));
        let top = set(&["255.255.255.0/24", "255.255.254.0/24"]);
        assert_eq!(top.interval_counts(), (1, 0));
        assert!(top.contains(ip("255.255.255.255")));
    }

    #[test]
    fn coalescing_preserves_membership_exhaustively() {
        // Every /28 across a small window, inserted in shuffled order with
        // duplicates: membership of each address must equal the naive check.
        let mut nets: Vec<Ipv4Net> = Vec::new();
        let mut seed = 0x1234_5678u32;
        for i in 0..64u32 {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            if !seed.is_multiple_of(3) {
                let base = 0x0A00_0000 + i * 16;
                nets.push(Ipv4Net::new(Ipv4Addr::from(base), 28).unwrap());
                nets.push(Ipv4Net::new(Ipv4Addr::from(base), 28).unwrap());
            }
        }
        let s = IpRangeSet::from_nets(nets.iter().map(|n| IpNet::V4(*n)));
        for addr in 0x0A00_0000u32 - 8..0x0A00_0000 + 64 * 16 + 8 {
            let a = Ipv4Addr::from(addr);
            let naive = nets.iter().any(|n| n.contains(&a));
            assert_eq!(s.contains(IpAddr::V4(a)), naive, "addr {a}");
        }
    }

    fn read_u32_at(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
    }

    fn write_u32_at(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// v4 starts begin right after the 9-byte header; v4 ends follow the
    /// starts; the v6 count follows the ends.
    fn v4_layout(bytes: &[u8]) -> (usize, usize, usize) {
        let count = read_u32_at(bytes, 5) as usize;
        let starts = 9;
        let ends = starts + count * 4;
        (count, starts, ends)
    }

    #[test]
    fn compiled_snapshot_round_trips_ranges() {
        let s = set(&["10.0.0.0/8", "192.168.1.0/24", "2001:db8::/32", "fd00::/8"]);
        let bytes = s.compiled_snapshot().expect("snapshot");
        let decoded = IpRangeSet::from_compiled_snapshot(&bytes).expect("decode");
        assert_eq!(decoded, s);
        assert_eq!(decoded.interval_counts(), s.interval_counts());
        assert_eq!(
            decoded.compiled_snapshot().as_deref(),
            Some(bytes.as_slice())
        );

        for address in [
            "10.1.2.3",
            "9.255.255.255",
            "192.168.1.77",
            "192.168.2.1",
            "2001:db8::1",
            "2001:db9::1",
            "fd12::1",
            "fe80::1",
        ] {
            assert_eq!(
                decoded.contains(ip(address)),
                s.contains(ip(address)),
                "divergence on {address}"
            );
        }
    }

    #[test]
    fn compiled_snapshot_round_trips_empty_and_inverse() {
        let empty = IpRangeSet::default();
        let decoded = IpRangeSet::from_compiled_snapshot(&empty.compiled_snapshot().unwrap())
            .expect("decode empty");
        assert_eq!(decoded, empty);
        assert!(decoded.is_empty());

        let inverse = set(&["10.0.0.0/8", "fd00::/8"]).complement();
        let bytes = inverse.compiled_snapshot().expect("inverse snapshot");
        let decoded = IpRangeSet::from_compiled_snapshot(&bytes).expect("decode inverse");
        assert_eq!(decoded, inverse);
        // `PartialEq` covers the flag; membership proves the semantics.
        assert!(decoded.contains(ip("10.1.2.3")) == inverse.contains(ip("10.1.2.3")));
        assert!(decoded.contains(ip("11.0.0.1")) == inverse.contains(ip("11.0.0.1")));
        assert!(decoded.contains(ip("fd12::1")) == inverse.contains(ip("fd12::1")));
        assert!(decoded.contains(ip("2001:db8::1")) == inverse.contains(ip("2001:db8::1")));

        // Full address spaces (edge values 0 and MAX) survive.
        let full = set(&["0.0.0.0/0", "::/0"]);
        let decoded =
            IpRangeSet::from_compiled_snapshot(&full.compiled_snapshot().unwrap()).expect("full");
        assert_eq!(decoded, full);
        assert_eq!(decoded.interval_counts(), (1, 1));
    }

    #[test]
    fn compiled_snapshot_rejects_malformed_bytes() {
        let s = set(&["10.0.0.0/24", "10.0.2.0/24"]);
        let bytes = s.compiled_snapshot().expect("snapshot");

        let mut bad = bytes.clone();
        bad[0] ^= 0xff;
        assert!(IpRangeSet::from_compiled_snapshot(&bad).is_none());

        assert!(IpRangeSet::from_compiled_snapshot(&bytes[..bytes.len() - 1]).is_none());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(IpRangeSet::from_compiled_snapshot(&trailing).is_none());

        // Reserved flag bits are not defined.
        let mut bad = bytes.clone();
        bad[4] = 0x80;
        assert!(IpRangeSet::from_compiled_snapshot(&bad).is_none());

        // A count larger than the remaining payload can hold must fail before
        // allocating.
        let mut bad = bytes.clone();
        write_u32_at(&mut bad, 5, u32::MAX);
        assert!(IpRangeSet::from_compiled_snapshot(&bad).is_none());

        let (count, _starts, ends) = v4_layout(&bytes);
        assert_eq!(count, 2);
        let first_start = 9;
        let first_end = ends;
        let second_start = 9 + 4;

        // Overlapping intervals could not come from a builder.
        let mut bad = bytes.clone();
        let second_start_value = read_u32_at(&bad, second_start);
        write_u32_at(&mut bad, first_end, second_start_value);
        assert!(IpRangeSet::from_compiled_snapshot(&bad).is_none());

        // Adjacent intervals would have been coalesced.
        let mut bad = bytes.clone();
        let second_start_value = read_u32_at(&bad, second_start);
        write_u32_at(&mut bad, first_end, second_start_value - 1);
        assert!(IpRangeSet::from_compiled_snapshot(&bad).is_none());

        // start > end is invalid.
        let mut bad = bytes;
        let first_end_value = read_u32_at(&bad, first_end);
        write_u32_at(&mut bad, first_start, first_end_value + 1);
        assert!(IpRangeSet::from_compiled_snapshot(&bad).is_none());
    }
}
