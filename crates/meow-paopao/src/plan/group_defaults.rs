//! What a built-in group's 分组默认 means (Dart: `group_defaults.dart`):
//! which of its members it picks, whether it may have it, how it is named.
//! The data type itself is [`GroupDefault`] in the settings model.

use crate::model::settings::{copy_origin, GroupDefault, GroupDefaultKind, MemberUse};
use crate::plan::outbound_tags;
use crate::plan::policies::Policy;
use crate::pool::region_for_code;

/// The non-region choices, in the order the picker lists them.
pub const GROUP_DEFAULT_MODES: [GroupDefaultKind; 6] = [
    GroupDefaultKind::Fastest,
    GroupDefaultKind::Auto,
    GroupDefaultKind::Balance,
    GroupDefaultKind::Select,
    GroupDefaultKind::Direct,
    GroupDefaultKind::Block,
];

impl GroupDefault {
    /// A non-region default.
    pub fn of(kind: GroupDefaultKind) -> Self {
        Self { kind, region: None }
    }

    /// The lines of region `code` (`US`, `JP` …).
    pub fn region(code: &str) -> Self {
        Self {
            kind: GroupDefaultKind::Region,
            region: Some(code.to_owned()),
        }
    }

    /// Whether `p`'s group may have it at all (lines or not): 广告拦截 only
    /// 拦截 / 直连; never a region the service refuses.
    pub fn allowed_for(&self, p: &Policy) -> bool {
        if p.blockable {
            return matches!(
                self.kind,
                GroupDefaultKind::Direct | GroupDefaultKind::Block
            );
        }
        self.region
            .as_deref()
            .is_none_or(|r| !p.avoid_regions.contains(&r))
    }

    /// The member of `p`'s group this means, among `members`; None when
    /// the group does not offer it now (no lines there, too few to race …).
    pub fn member_in(&self, p: &Policy, members: &[String]) -> Option<String> {
        if !self.allowed_for(p) {
            return None;
        }
        let has = |t: &str| members.iter().any(|m| m == t);
        let t = match self.kind {
            // A sticky policy's 固定出口 goes over it ([`ProxySettings::sticky_of`]).
            //
            // [`ProxySettings::sticky_of`]: crate::model::settings::ProxySettings::sticky_of
            GroupDefaultKind::Region => Some(format!(
                "region:{}",
                self.region.as_deref().unwrap_or_default()
            )),
            // ♻️ 自动选择 (the group's own copy of it where it leaves
            // regions out), used in that mode ([`Self::auto_use`]).
            GroupDefaultKind::Fastest | GroupDefaultKind::Auto | GroupDefaultKind::Balance => {
                let tag = p.tag();
                members
                    .iter()
                    .find(|m| {
                        *m == outbound_tags::AUTO
                            || copy_origin(&tag, m) == Some(outbound_tags::AUTO)
                    })
                    .cloned()
            }
            // 🚀 节点选择 may be the group's own narrowed copy (AI / Google
            // leave refused regions out).
            GroupDefaultKind::Select => {
                let tag = p.tag();
                members
                    .iter()
                    .find(|m| {
                        *m == outbound_tags::PROXY
                            || copy_origin(&tag, m) == Some(outbound_tags::PROXY)
                    })
                    .cloned()
            }
            GroupDefaultKind::Direct => Some("DIRECT".to_owned()),
            GroupDefaultKind::Block => Some("REJECT".to_owned()),
        };
        t.filter(|t| has(t))
    }

    /// How a default of this kind uses ♻️ 自动选择: 速度最快 / 负载均衡 a
    /// mode of its own; anything else (自动选择 itself, a region …) as
    /// 自动选择 decides.
    pub fn auto_use(kind: GroupDefaultKind) -> Option<MemberUse> {
        match kind {
            GroupDefaultKind::Fastest => Some(MemberUse::Fastest),
            GroupDefaultKind::Balance => Some(MemberUse::Balance),
            _ => None,
        }
    }

    /// As the screen names it ("🇯🇵 日本", "速度最快"); 固定出口 is a switch
    /// of the policy's, not part of its default.
    pub fn name_for(&self, _p: &Policy) -> String {
        match self.kind {
            GroupDefaultKind::Region => {
                let code = self.region.as_deref().unwrap_or_default();
                region_for_code(Some(code)).map_or_else(|| code.to_owned(), |r| r.label())
            }
            GroupDefaultKind::Fastest => "速度最快".into(),
            GroupDefaultKind::Auto => "自动选择".into(),
            GroupDefaultKind::Balance => "负载均衡".into(),
            GroupDefaultKind::Select => "节点选择".into(),
            GroupDefaultKind::Direct => "直连".into(),
            GroupDefaultKind::Block => "拦截".into(),
        }
    }
}

/// `^region:[A-Z]{2}$`.
fn is_region_code_tag(m: &str) -> bool {
    m.strip_prefix("region:")
        .is_some_and(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
}

/// What `p`'s group (offering `members`) can default to: regions with
/// lines first, in `members`' order, then the rest it offers in
/// [`GROUP_DEFAULT_MODES`] order.
pub fn group_default_choices_in(p: &Policy, members: &[String]) -> Vec<GroupDefault> {
    let regions = members
        .iter()
        .filter(|m| is_region_code_tag(m))
        .map(|m| GroupDefault::region(&m[7..]));
    let modes = GROUP_DEFAULT_MODES.iter().map(|k| GroupDefault::of(*k));
    regions
        .chain(modes)
        .filter(|d| d.member_in(p, members).is_some())
        .collect()
}
