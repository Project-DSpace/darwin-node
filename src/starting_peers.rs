//! The starting peers: the nodes this node dials first, to join.
//!
//! A node of the production network has our network's starting peers built in:
//! by address, and by host name, which it looks up once as it starts. They are
//! added to the peers its configuration gives (`--bootstrap`). Every built-in
//! entry carries the peer ID of its node, and saorsa-core accepts such an entry
//! only when the peer that answers proves that ID, so an address, or a name's
//! answer, that belongs to somebody else is refused.
//!
//! A node of any other network dials exactly the peers its configuration gives:
//! a test network never dials the production network ([`uses_built_in`]).

use crate::config::{NetworkMode, NodeConfig};
use crate::error::{Error, Result};
use crate::logging::info;
use futures::future::join_all;
use saorsa_core::identity::PeerId;
use saorsa_core::MultiAddr;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

/// The starting peers, by address and by host name.
const PEERS_FILE: &str = "resources/bootstrap_peers.toml";
const PEERS_TEXT: &str = include_str!("../resources/bootstrap_peers.toml");

/// The peer IDs behind the bare addresses earlier node images configure.
const IMAGE_FILE: &str = "resources/image_bootstrap_peer_ids.toml";
const IMAGE_TEXT: &str = include_str!("../resources/image_bootstrap_peer_ids.toml");

/// How long the look-up of all the host names together may take. A name with no
/// answer by then is left out, so a slow resolver delays the start by no more.
const LOOK_UP_LIMIT: Duration = Duration::from_secs(3);

/// A starting peer whose address its host name gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedPeer {
    /// The host name to look up.
    pub host: String,
    /// The node's QUIC port (UDP).
    pub port: u16,
    /// The peer ID the node at that address must prove.
    pub peer_id: PeerId,
}

/// The lists built into this program.
#[derive(Debug, Clone)]
pub struct BuiltInPeers {
    /// The starting peers by address, each with its peer ID.
    pub quic: Vec<MultiAddr>,
    /// The starting peers by host name.
    pub names: Vec<NamedPeer>,
    /// Addresses that earlier node images configure without a peer ID, each
    /// with the peer ID of its node. They give a configured address its peer
    /// ID and add no address of their own.
    pub image: Vec<MultiAddr>,
}

/// What a node reads of [`PEERS_FILE`]. The file's third list, `webrtc`, is
/// for browsers.
#[derive(Deserialize)]
struct PeersFile {
    quic: Vec<MultiAddr>,
    names: Vec<String>,
}

/// [`IMAGE_FILE`].
#[derive(Deserialize)]
struct ImageFile {
    peers: Vec<MultiAddr>,
}

impl BuiltInPeers {
    /// Parse the lists built into this program.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] if a list doesn't parse, or an entry has no
    /// peer ID. A unit test parses them, so no tested build returns it.
    pub fn load() -> Result<Self> {
        let peers: PeersFile = parse_file(PEERS_FILE, PEERS_TEXT)?;
        let image: ImageFile = parse_file(IMAGE_FILE, IMAGE_TEXT)?;
        Ok(Self {
            quic: with_peer_ids(PEERS_FILE, peers.quic)?,
            names: peers
                .names
                .iter()
                .map(|entry| parse_name(entry))
                .collect::<Result<_>>()?,
            image: with_peer_ids(IMAGE_FILE, image.peers)?,
        })
    }
}

fn parse_file<T: DeserializeOwned>(file: &str, text: &str) -> Result<T> {
    toml::from_str(text).map_err(|e| {
        Error::Config(format!(
            "{file}, built into this program, is not valid: {e}"
        ))
    })
}

/// `peers`, if each is an IPv4 QUIC address with a peer ID.
fn with_peer_ids(file: &str, peers: Vec<MultiAddr>) -> Result<Vec<MultiAddr>> {
    let complete = |peer: &MultiAddr| peer.is_quic() && peer.is_ipv4() && peer.peer_id().is_some();
    if let Some(peer) = peers.iter().find(|peer| !complete(peer)) {
        return Err(Error::Config(format!(
            "{file}, built into this program, has an entry that is not \
             /ip4/<address>/udp/<port>/quic/p2p/<peer ID>: {peer}"
        )));
    }
    Ok(peers)
}

/// Parse `/dns4/<host name>/udp/<port>/quic/p2p/<peer ID>`.
fn parse_name(entry: &str) -> Result<NamedPeer> {
    let parts: Vec<&str> = entry.split('/').collect();
    if let ["", "dns4", host, "udp", port, "quic", "p2p", peer_id] = parts.as_slice() {
        if let (false, Ok(port @ 1..), Ok(peer_id)) = (
            host.is_empty(),
            port.parse::<u16>(),
            PeerId::from_hex(peer_id),
        ) {
            return Ok(NamedPeer {
                host: (*host).to_string(),
                port,
                peer_id,
            });
        }
    }
    Err(Error::Config(format!(
        "{PEERS_FILE}, built into this program, has a name that is not \
         /dns4/<host name>/udp/<port>/quic/p2p/<peer ID>: {entry}"
    )))
}

/// Why the built-in lists are not used under `config`, or `None` if they are.
fn why_off(config: &NodeConfig) -> Option<&'static str> {
    if !config.builtin_bootstrap {
        Some("ANT_BUILTIN_BOOTSTRAP is false")
    } else if config.network_mode != NetworkMode::Production {
        Some("the network mode is not production")
    } else if !config.payment.evm_network.is_production() {
        Some("the payment token and vault are not the production network's")
    } else {
        None
    }
}

/// Whether a node with `config` uses the built-in lists: only in network mode
/// production, paid through the production network's vault, and with
/// `builtin_bootstrap` left on. In every other case it dials exactly the
/// configured peers.
#[must_use]
pub fn uses_built_in(config: &NodeConfig) -> bool {
    why_off(config).is_none()
}

/// The peers a node with `config` and the peer ID `own` dials to join, in
/// order. Looks up the built-in host names, for 3 seconds at most, when the
/// built-in lists are used.
///
/// # Errors
///
/// Returns [`Error::Config`] if a list built into this program is not valid.
pub async fn for_node(config: &NodeConfig, own: &PeerId) -> Result<Vec<MultiAddr>> {
    // Neither log line names an address: with the peer IDs beside them they
    // would tie the two together.
    if let Some(reason) = why_off(config) {
        info!(
            "Starting peers: {} configured; the built-in list is off: {reason}",
            config.bootstrap.len()
        );
        return Ok(config
            .bootstrap
            .iter()
            .map(|address| MultiAddr::quic(*address))
            .collect());
    }
    let built_in = BuiltInPeers::load()?;
    let from_names = look_up(&built_in.names).await;
    let peers = final_list(
        &config.bootstrap,
        &built_in.quic,
        &from_names,
        &built_in.image,
        own,
    );
    info!(
        "Starting peers: {} configured, {} built in, {} of {} names gave an address; {} in all",
        config.bootstrap.len(),
        built_in.quic.len(),
        from_names.len(),
        built_in.names.len(),
        peers.len()
    );
    Ok(peers)
}

/// The peers to dial, in order: the `configured` addresses as given, then the
/// peers `from_names` and the `built_in` ones by turns, so the first dials
/// reach more than one network.
///
/// An address appears once, in its earliest place, with the peer ID of the
/// first entry that has one. A configured address in the `image` list has the
/// peer ID given there. The node's `own` peer ID is left out.
///
/// An entry from a name at a `built_in` address with another peer ID is left
/// out: the name's answer is wrong, or newer than this program. Were it used,
/// the node at that address, listed or configured, would be refused.
#[must_use]
pub fn final_list(
    configured: &[SocketAddr],
    built_in: &[MultiAddr],
    from_names: &[MultiAddr],
    image: &[MultiAddr],
    own: &PeerId,
) -> Vec<MultiAddr> {
    let configured = configured.iter().map(|address| {
        let bare = MultiAddr::quic(*address);
        image
            .iter()
            .find(|known| known.transport() == bare.transport())
            .cloned()
            .unwrap_or(bare)
    });
    let contradicts = |named: &MultiAddr| {
        built_in.iter().any(|known| {
            known.transport() == named.transport() && known.peer_id() != named.peer_id()
        })
    };
    let from_names: Vec<&MultiAddr> = from_names
        .iter()
        .filter(|named| !contradicts(named))
        .collect();
    let by_turns = (0..from_names.len().max(built_in.len()))
        .flat_map(|turn| [from_names.get(turn).copied(), built_in.get(turn)])
        .flatten()
        .cloned();

    let mut peers: Vec<MultiAddr> = Vec::new();
    for peer in configured.chain(by_turns) {
        if let Some(kept) = peers
            .iter_mut()
            .find(|kept| kept.transport() == peer.transport())
        {
            if kept.peer_id().is_none() {
                *kept = peer;
            }
        } else {
            peers.push(peer);
        }
    }
    // Last, so that a configured bare address of this node, which has its peer
    // ID by now, is left out too.
    peers.retain(|peer| peer.peer_id() != Some(own));
    peers
}

/// Look up `names`, all at once and for 3 seconds at most, and give each that
/// has a public IPv4 address as an entry with its peer ID, in the order of
/// `names`. A name with no such answer is left out.
pub async fn look_up(names: &[NamedPeer]) -> Vec<MultiAddr> {
    look_up_with(names, LOOK_UP_LIMIT, resolve).await
}

/// The addresses the system's resolver gives for `host`: none if it fails.
async fn resolve(host: String) -> Vec<IpAddr> {
    let Ok(found) = tokio::net::lookup_host((host, 0_u16)).await else {
        return Vec::new();
    };
    found.map(|address| address.ip()).collect()
}

/// [`look_up`] through `resolve`, for `limit` at most.
async fn look_up_with<F, Fut>(names: &[NamedPeer], limit: Duration, resolve: F) -> Vec<MultiAddr>
where
    F: Fn(String) -> Fut + Send + Sync,
    Fut: Future<Output = Vec<IpAddr>> + Send,
{
    // Each host name once: its nodes differ only in port.
    let mut hosts: Vec<&str> = Vec::new();
    for name in names {
        if !hosts.contains(&name.host.as_str()) {
            hosts.push(&name.host);
        }
    }
    // One deadline for all, so the names answered by then are used.
    let deadline = tokio::time::Instant::now() + limit;
    let answers = join_all(
        hosts
            .iter()
            .map(|host| tokio::time::timeout_at(deadline, resolve((*host).to_string()))),
    )
    .await;
    let found: Vec<(&str, Ipv4Addr)> = hosts
        .into_iter()
        .zip(answers)
        .filter_map(|(host, answer)| {
            let address = answer.ok()?.into_iter().find_map(public_ipv4)?;
            Some((host, address))
        })
        .collect();
    names
        .iter()
        .filter_map(|name| {
            let (_, address) = found.iter().find(|(host, _)| *host == name.host)?;
            let address = SocketAddr::from((*address, name.port));
            Some(MultiAddr::quic(address).with_peer_id(name.peer_id))
        })
        .collect()
}

/// `ip`, if it is a global unicast IPv4 address. Some resolvers answer a name
/// they block, or that a proxy program carries, with one that is not.
fn public_ipv4(ip: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V4(ip) = ip else {
        return None;
    };
    let [a, b, c, _] = ip.octets();
    let special = a == 0
        || a >= 224 // multicast, reserved, broadcast
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_documentation()
        || (a == 100 && (64..128).contains(&b)) // shared by a carrier's customers
        || (a == 192 && b == 0 && c == 0) // protocol assignments
        || (a == 198 && (b == 18 || b == 19)); // benchmarks
    (!special).then_some(ip)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::{EvmNetworkConfig, PRODUCTION_PAYMENT_TOKEN, PRODUCTION_PAYMENT_VAULT};

    /// Long enough that a look-up which has its answer is never cut off, and
    /// far below what a test that waits for a dead resolver would take.
    const TEST_LIMIT: Duration = Duration::from_millis(300);

    fn id(n: u8) -> PeerId {
        PeerId::from_bytes([n; 32])
    }

    fn socket(address: &str) -> SocketAddr {
        address.parse().unwrap()
    }

    fn bare(address: &str) -> MultiAddr {
        MultiAddr::quic(socket(address))
    }

    fn peer(address: &str, n: u8) -> MultiAddr {
        bare(address).with_peer_id(id(n))
    }

    fn named(host: &str, port: u16, n: u8) -> NamedPeer {
        NamedPeer {
            host: host.to_string(),
            port,
            peer_id: id(n),
        }
    }

    /// The peer ID of the node the lists are made for, in none of them.
    const OWN: u8 = 0xEE;

    #[test]
    fn the_built_in_lists_parse() {
        let lists = BuiltInPeers::load().expect("the lists built in are valid");
        assert!(!lists.quic.is_empty());
        assert!(!lists.names.is_empty());
        assert!(!lists.image.is_empty());
    }

    #[test]
    fn a_fault_in_a_list_is_an_error_that_names_the_file() {
        let not_toml = parse_file::<PeersFile>(PEERS_FILE, "quic = [").err();
        let not_an_address =
            parse_file::<PeersFile>(PEERS_FILE, "quic = [\"nowhere\"]\nnames = []").err();
        let no_peer_id = with_peer_ids(PEERS_FILE, vec![bare("192.0.2.1:10000")]).err();
        for error in [not_toml, not_an_address, no_peer_id] {
            let error = error.expect("refused").to_string();
            assert!(error.contains(PEERS_FILE), "{error}");
        }
    }

    #[test]
    fn a_name_has_a_host_a_port_and_a_peer_id() {
        let hex = id(7).to_hex();
        assert_eq!(
            parse_name(&format!("/dns4/seed.example/udp/10000/quic/p2p/{hex}")).unwrap(),
            named("seed.example", 10000, 7)
        );
        for entry in [
            "/dns4/seed.example/udp/10000/quic".to_string(),
            "/dns4/seed.example/udp/10000/quic/p2p/".to_string(),
            "/dns4/seed.example/udp/10000/quic/p2p/abcd".to_string(),
            format!("/dns4//udp/10000/quic/p2p/{hex}"),
            format!("/dns4/seed.example/udp/0/quic/p2p/{hex}"),
            format!("/dns4/seed.example/udp/70000/quic/p2p/{hex}"),
            format!("/dns4/seed.example/tcp/10000/quic/p2p/{hex}"),
            format!("/ip4/192.0.2.1/udp/10000/quic/p2p/{hex}"),
            format!("/dns4/seed.example/udp/10000/quic/p2p/{hex}/more"),
        ] {
            assert!(parse_name(&entry).is_err(), "{entry}");
        }
    }

    #[test]
    fn the_configured_addresses_come_first_then_names_and_addresses_by_turns() {
        let list = final_list(
            &[socket("192.0.2.9:1"), socket("192.0.2.8:1")],
            &[
                peer("198.51.100.1:1", 1),
                peer("198.51.100.2:1", 2),
                peer("198.51.100.3:1", 3),
            ],
            &[peer("203.0.113.1:1", 11), peer("203.0.113.2:1", 12)],
            &[],
            &id(OWN),
        );
        assert_eq!(
            list,
            [
                bare("192.0.2.9:1"),
                bare("192.0.2.8:1"),
                peer("203.0.113.1:1", 11),
                peer("198.51.100.1:1", 1),
                peer("203.0.113.2:1", 12),
                peer("198.51.100.2:1", 2),
                peer("198.51.100.3:1", 3),
            ]
        );
    }

    #[test]
    fn an_address_appears_once_and_a_different_port_is_a_different_address() {
        let list = final_list(
            &[socket("192.0.2.1:1"), socket("192.0.2.1:1")],
            &[peer("198.51.100.1:1", 1), peer("198.51.100.1:2", 2)],
            &[peer("198.51.100.1:2", 2)],
            &[],
            &id(OWN),
        );
        assert_eq!(
            list,
            [
                bare("192.0.2.1:1"),
                peer("198.51.100.1:2", 2),
                peer("198.51.100.1:1", 1),
            ]
        );
    }

    #[test]
    fn a_configured_address_takes_the_peer_id_of_the_same_address_in_its_place() {
        let list = final_list(
            &[socket("198.51.100.2:1"), socket("192.0.2.1:1")],
            &[peer("198.51.100.1:1", 1), peer("198.51.100.2:1", 2)],
            &[],
            &[],
            &id(OWN),
        );
        assert_eq!(
            list,
            [
                peer("198.51.100.2:1", 2),
                bare("192.0.2.1:1"),
                peer("198.51.100.1:1", 1),
            ]
        );
    }

    /// A wrong answer for a name costs that name alone. The peers it points
    /// at keep the peer IDs of the lists, configured or not.
    #[test]
    fn a_name_at_a_listed_address_with_another_peer_id_is_left_out() {
        let list = final_list(
            &[socket("198.51.100.1:1"), socket("192.0.2.1:1")],
            &[peer("198.51.100.1:1", 1), peer("198.51.100.2:1", 2)],
            &[
                peer("198.51.100.1:1", 11),
                peer("198.51.100.2:1", 12),
                peer("192.0.2.1:1", 13),
                peer("203.0.113.1:1", 14),
            ],
            &[peer("192.0.2.1:1", 21)],
            &id(OWN),
        );
        assert_eq!(
            list,
            [
                peer("198.51.100.1:1", 1),
                peer("192.0.2.1:1", 21),
                peer("203.0.113.1:1", 14),
                peer("198.51.100.2:1", 2),
            ]
        );
    }

    #[test]
    fn the_image_list_gives_a_configured_address_its_peer_id_and_adds_none() {
        let list = final_list(
            &[socket("192.0.2.1:1"), socket("192.0.2.1:2")],
            &[],
            &[],
            &[peer("192.0.2.1:1", 21), peer("192.0.2.2:1", 22)],
            &id(OWN),
        );
        assert_eq!(list, [peer("192.0.2.1:1", 21), bare("192.0.2.1:2")]);
    }

    #[test]
    fn the_nodes_own_peer_id_is_left_out_wherever_it_is_from() {
        // By name, by address, and a configured bare address that is its own.
        let list = final_list(
            &[socket("198.51.100.1:1"), socket("192.0.2.1:1")],
            &[peer("198.51.100.1:1", OWN), peer("198.51.100.2:1", 2)],
            &[peer("203.0.113.1:1", OWN)],
            &[peer("192.0.2.1:1", OWN)],
            &id(OWN),
        );
        assert_eq!(list, [peer("198.51.100.2:1", 2)]);
    }

    /// A node of the production network, with the peers `bootstrap`.
    fn production(bootstrap: Vec<SocketAddr>) -> NodeConfig {
        let mut config = NodeConfig {
            bootstrap,
            ..NodeConfig::default()
        };
        config.payment.evm_network = paid_through(PRODUCTION_PAYMENT_VAULT);
        config
    }

    fn paid_through(vault: &str) -> EvmNetworkConfig {
        EvmNetworkConfig::Custom {
            rpc_url: "http://127.0.0.1:0".to_string(),
            payment_token_address: PRODUCTION_PAYMENT_TOKEN.to_string(),
            payment_vault_address: vault.to_string(),
            payment_vault_deployment_block: None,
            root_vault_address: None,
        }
    }

    /// Without any one of the conditions, a node dials exactly the peers its
    /// configuration gives: nothing added, joined or left out.
    #[tokio::test]
    async fn the_built_in_lists_are_for_the_production_network_alone() {
        assert!(uses_built_in(&production(Vec::new())));

        let image = BuiltInPeers::load().unwrap().image;
        let known = image
            .first()
            .and_then(MultiAddr::socket_addr)
            .expect("an address");
        let given = vec![known, socket("192.0.2.1:1"), socket("192.0.2.1:1")];
        let expected: Vec<MultiAddr> = given.iter().map(|a| MultiAddr::quic(*a)).collect();

        let mut switched_off = production(given.clone());
        switched_off.builtin_bootstrap = false;
        let mut testnet = production(given.clone());
        testnet.network_mode = NetworkMode::Testnet;
        let mut development = production(given.clone());
        development.network_mode = NetworkMode::Development;
        let mut other_vault = production(given.clone());
        other_vault.payment.evm_network =
            paid_through("0x5FbDB2315678afecb367f032d93F642f64180aa3");
        let mut preset = production(given);
        preset.payment.evm_network = EvmNetworkConfig::ArbitrumOne;

        for config in [switched_off, testnet, development, other_vault, preset] {
            assert!(!uses_built_in(&config), "{config:?}");
            assert_eq!(
                for_node(&config, &id(OWN)).await.unwrap(),
                expected,
                "{config:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_host_is_looked_up_once_for_all_its_ports() {
        let asked = std::sync::Mutex::new(Vec::new());
        let found = look_up_with(
            &[
                named("a.example", 10000, 1),
                named("b.example", 10000, 2),
                named("a.example", 10001, 3),
            ],
            TEST_LIMIT,
            |host: String| {
                asked.lock().unwrap().push(host.clone());
                async move {
                    if host == "a.example" {
                        // IPv6 first, then two IPv4 answers: the first is used.
                        vec![
                            "2001:4860:4860::8888".parse().unwrap(),
                            "9.9.9.9".parse().unwrap(),
                            "8.8.8.8".parse().unwrap(),
                        ]
                    } else {
                        vec!["1.1.1.1".parse().unwrap()]
                    }
                }
            },
        )
        .await;
        assert_eq!(
            found,
            [
                peer("9.9.9.9:10000", 1),
                peer("1.1.1.1:10000", 2),
                peer("9.9.9.9:10001", 3),
            ]
        );
        assert_eq!(*asked.lock().unwrap(), ["a.example", "b.example"]);
    }

    /// A name whose look-up never ends, or that has no answer or only a
    /// blocked one, is left out; the others are used, and the look-up ends.
    #[tokio::test]
    async fn a_name_with_no_usable_answer_is_left_out() {
        let names = [
            named("silent.example", 1, 1),
            named("unknown.example", 1, 2),
            named("blocked.example", 1, 3),
            named("good.example", 1, 4),
        ];
        let look_up = look_up_with(&names, TEST_LIMIT, |host: String| async move {
            match host.as_str() {
                "silent.example" => std::future::pending().await,
                "blocked.example" => vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)],
                "good.example" => vec!["9.9.9.9".parse().unwrap()],
                _ => Vec::new(),
            }
        });
        let found = tokio::time::timeout(Duration::from_secs(30), look_up)
            .await
            .expect("the look-up ends at its limit");
        assert_eq!(found, [peer("9.9.9.9:1", 4)]);
    }

    #[test]
    fn only_a_public_ipv4_address_is_an_answer() {
        for blocked in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "2001:4860:4860::8888",
        ] {
            assert_eq!(public_ipv4(blocked.parse().unwrap()), None, "{blocked}");
        }
        for public in ["9.9.9.9", "100.128.0.1", "169.58.220.66", "198.20.0.1"] {
            let ip: Ipv4Addr = public.parse().unwrap();
            assert_eq!(public_ipv4(IpAddr::V4(ip)), Some(ip));
        }
    }
}
