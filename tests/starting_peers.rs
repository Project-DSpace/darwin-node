//! The starting peers this repository ships, as they are.
//!
//! `resources/bootstrap_peers.toml` and `resources/image_bootstrap_peer_ids.toml`
//! are built into the node (`src/starting_peers.rs`), and darwin-client ships the
//! first one too. A node or a client refuses a starting peer whose peer ID is not
//! the one listed, so a wrong or lost entry shows only as one starting peer
//! fewer. These tests pin the entries; the rule that makes a node's list from
//! them has its tests beside it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ant_node::core::MultiAddr;
use ant_node::starting_peers::BuiltInPeers;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::Path;

/// Every entry of `names`: the host name, the port and the node's peer ID.
const NAMES: [(&str, u16, &str); 10] = [
    (
        "seed1.evospace.si",
        10000,
        "7bd8f171e0308a019ab8a3c8b89cc93fd7881db2b1ca7ee3f27c74d55921030c",
    ),
    (
        "seed2.evospace.si",
        10000,
        "b1220441b40e1ef046c1d8b967a7a270dfa042b4a85fd68e9a6feefb2128b829",
    ),
    (
        "seed3.evospace.si",
        10000,
        "a53b0b7df27ef33511a6ea22826bc27547afb34f222be48dad532cc1b532e35a",
    ),
    (
        "seed4.evospace.si",
        10000,
        "585d1daa553ca6b5867549cfb14ed57baec6a6f29f123d6fa853faf8f21c1afe",
    ),
    (
        "seed5.evospace.si",
        10000,
        "bc8f239703eed6b778b2e57692a7b582c9cc9c17d61d460b5a1f151bace7d067",
    ),
    (
        "seed1.evospace.si",
        10001,
        "f794a0e6d9300138775e02572d6c8080102a0a3426a46eb5bd8509355b45f1ac",
    ),
    (
        "seed2.evospace.si",
        10001,
        "f4b971858c6642d5a75170bf7d3bde298a295f7c9bb4e7d47e6caf92df349904",
    ),
    (
        "seed3.evospace.si",
        10001,
        "781a541067512bf4152ec829f8a9b788acb79c88f664486334b563d6a50668ed",
    ),
    (
        "seed4.evospace.si",
        10001,
        "18a3c1c444a52969a33a2044da361587578fd8ce213fd814ebb87e8450d0a66a",
    ),
    (
        "seed5.evospace.si",
        10001,
        "5b3bf65853c3258e4a3fda821931b6e0a3a266d7a68abce61da611f6f95836b0",
    ),
];

/// How many bare addresses the lists hold for the node images that pass them.
const IMAGE_ENTRIES: usize = 3;
const QUIC_ENTRIES: usize = 12;
const WEBRTC_ENTRIES: usize = 12;

/// A node's WebRTC Direct port is its QUIC port plus this.
const WEBRTC_PORT_OFFSET: u16 = 1000;

fn repo_text(path: &str) -> String {
    let full = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The browsers' list, which the node doesn't read.
fn webrtc() -> Vec<MultiAddr> {
    let file: toml::Value = toml::from_str(&repo_text("resources/bootstrap_peers.toml")).unwrap();
    file.get("webrtc")
        .and_then(toml::Value::as_array)
        .expect("a webrtc list")
        .iter()
        .map(|entry| entry.as_str().expect("a string").parse().unwrap())
        .collect()
}

fn socket(peer: &MultiAddr) -> SocketAddr {
    peer.socket_addr().expect("an IP address")
}

#[test]
fn the_lists_have_every_entry_once() {
    let lists = BuiltInPeers::load().unwrap();
    for (list, peers, entries) in [
        ("quic", &lists.quic, QUIC_ENTRIES),
        ("webrtc", &webrtc(), WEBRTC_ENTRIES),
        ("the image list", &lists.image, IMAGE_ENTRIES),
    ] {
        assert_eq!(peers.len(), entries, "{list}");
        let addresses: BTreeSet<SocketAddr> = peers.iter().map(socket).collect();
        assert_eq!(addresses.len(), entries, "{list}: an address twice");
        let ids: BTreeSet<String> = peers
            .iter()
            .map(|peer| peer.peer_id().expect("a peer ID").to_hex())
            .collect();
        assert_eq!(ids.len(), entries, "{list}: a peer ID twice");
    }
}

#[test]
fn every_name_has_the_peer_id_of_its_node() {
    let names: Vec<(String, u16, String)> = BuiltInPeers::load()
        .unwrap()
        .names
        .into_iter()
        .map(|name| (name.host, name.port, name.peer_id.to_hex()))
        .collect();
    let expected: Vec<(String, u16, String)> = NAMES
        .iter()
        .map(|(host, port, id)| ((*host).to_string(), *port, (*id).to_string()))
        .collect();
    assert_eq!(names, expected);
}

/// The browsers' list names the same nodes as `quic`, each at its browser port.
#[test]
fn the_browser_list_names_the_same_nodes() {
    let nodes = |peers: &[MultiAddr], offset: u16| -> BTreeSet<(SocketAddr, String)> {
        peers
            .iter()
            .map(|peer| {
                let mut address = socket(peer);
                address.set_port(address.port() - offset);
                (address, peer.peer_id().expect("a peer ID").to_hex())
            })
            .collect()
    };
    assert_eq!(
        nodes(&webrtc(), WEBRTC_PORT_OFFSET),
        nodes(&BuiltInPeers::load().unwrap().quic, 0)
    );
}

/// The addresses the earlier images pass are no starting peers of their own.
#[test]
fn no_address_of_the_image_list_is_a_starting_peer() {
    let starting = repo_text("resources/bootstrap_peers.toml");
    for peer in BuiltInPeers::load().unwrap().image {
        let ip = socket(&peer).ip().to_string();
        assert!(!starting.contains(&ip), "{ip} is in bootstrap_peers.toml");
    }
}
