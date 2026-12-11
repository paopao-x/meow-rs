//! A rule group made from a speed test: the user's own group holding
//! exactly the lines it names (not the generated members).

use meow_paopao::{build, BuildInput, BuildOutput};
use serde_json::{json, Value};

fn vless(name: &str, server: &str) -> Value {
    json!({"name": name, "outbound": {"type": "vless", "server": server, "server_port": 443, "uuid": "u"}})
}

fn run(custom_groups: Value) -> BuildOutput {
    let input = json!({
        "subscriptions": [{
            "id": "s",
            "url": "https://a.example",
            "name": "a",
            "nodes": [
                vless("美国 1", "u1"),
                vless("美国 2", "u2"),
                vless("日本 1", "j1"),
                vless("香港 1", "h1"),
            ],
            "split": {},
        }],
        "settings": {
            "mode": "smart",
            "selected": "auto",
            "mixed_port": 7890,
            "rules": [],
            "custom_groups": custom_groups,
        },
        "network": {"kind": "wifi", "ssid": "home", "addresses": []},
        "now": 1_791_563_444_034_i64,
        "runtime": {"controllerPort": 1, "secret": "x", "speedTestPort": 2},
    });
    build(&BuildInput::from_json(&input))
}

fn group(out: &BuildOutput, name: &str) -> Value {
    out.config["proxy-groups"]
        .as_array()
        .expect("proxy-groups")
        .iter()
        .find(|g| g["name"] == name)
        .unwrap_or_else(|| panic!("no group {name}"))
        .clone()
}

fn members(g: &Value) -> Vec<String> {
    g["proxies"]
        .as_array()
        .expect("proxies")
        .iter()
        .map(|m| m.as_str().expect("member").to_owned())
        .collect()
}

#[test]
fn hand_picked_nodes_are_the_group_and_missing_ones_dropped() {
    let out = run(json!([{
        "id": "sp1",
        "name": "测速组 · www.youtube.com",
        "nodes": ["香港 1", "美国 1", "不存在的节点"],
    }]));
    let g = group(&out, "group:sp1");
    let all = members(&g);
    // The picked lines, and their 智能选择 / 负载均衡 / 速度最快.
    for line in ["香港 1", "美国 1"] {
        assert!(all.iter().any(|m| m == line), "{line} in {all:?}");
    }
    for mode in ["~auto", "~balance", "~fastest"] {
        assert!(
            all.iter().any(|m| m == &format!("group:sp1{mode}")),
            "{mode} in {all:?}"
        );
    }
    assert!(!all.iter().any(|m| m == "不存在的节点"));
}

#[test]
fn hand_picked_nodes_keep_their_order_and_first_default() {
    let out = run(json!([{
        "id": "sp1",
        "name": "测速组",
        "nodes": ["美国 2", "日本 1", "美国 2"],
    }]));
    let g = group(&out, "group:sp1");
    let all = members(&g);
    let lines: Vec<&String> = all
        .iter()
        .filter(|m| !m.starts_with("group:sp1~"))
        .collect();
    assert_eq!(lines, vec!["美国 2", "日本 1"]);
    // 智能选择 is what the group uses until picked otherwise.
    assert_eq!(g["proxies"][0], "group:sp1~auto");
}

#[test]
fn a_note_shows_beside_the_site_in_the_label() {
    let out = run(json!([{
        "id": "sp1",
        "name": "example.com",
        "note": "看视频",
        "site": "example.com",
        "nodes": ["香港 1", "美国 1"],
    }]));
    let g = out.tree.by_tag("group:sp1").expect("group");
    assert_eq!(g.label, "example.com（看视频）");
}

#[test]
fn a_group_without_picked_nodes_still_generates_members() {
    let out = run(json!([{"id": "g1", "name": "工作"}]));
    let all = members(&group(&out, "group:g1"));
    assert!(all.len() > 2, "generated members: {all:?}");
    assert!(all.iter().any(|m| m == "proxy"));
}

#[test]
fn nodes_parse_from_json() {
    let c = meow_paopao::model::settings::CustomGroup::from_json(&json!({
        "id": "sp1",
        "name": "测速组",
        "nodes": ["香港 1", "美国 1"],
    }))
    .expect("group");
    assert_eq!(c.nodes, vec!["香港 1", "美国 1"]);
    assert_eq!(c.to_json()["nodes"], json!(["香港 1", "美国 1"]));
}
