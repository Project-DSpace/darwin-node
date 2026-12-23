//! A starting peer is accepted by its identity, between real nodes on loopback.
//!
//! An entry of `bootstrap_peers` that carries a peer ID (`/p2p/<id>`) is
//! accepted only when the peer that answers proves that identity. A peer that
//! proves another one is refused: its connection is closed and it does not
//! stay in the routing table. An entry without a peer ID accepts any peer. The
//! same check runs when a peer that lost every connection dials its entries
//! again. The change is in the vendored saorsa-core
//! (`vendor/saorsa-core/VENDORED.md`); the order of a refusal and an admission
//! is tested in its own unit tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use saorsa_core::{MultiAddr, NodeConfig, NodeMode, P2PEvent, P2PNode, PeerId};
use std::time::Duration;
use tokio::sync::broadcast::Receiver;
use tokio::time::{sleep, timeout, Instant};

/// How many times a refusal is repeated: the connection event and the refusal
/// run in different tasks, so one run shows one order of the two.
const RUNS: usize = 20;

/// How long a peer may take to appear in a routing table or to be seen gone.
const SETTLE: Duration = Duration::from_secs(10);

/// The bound on one re-dial: an address that does not answer takes the
/// transport's whole connection attempt.
const REDIAL: Duration = Duration::from_mins(2);

fn config(mode: NodeMode, entries: Vec<MultiAddr>) -> NodeConfig {
    let mut builder = NodeConfig::builder()
        .local(true)
        .port(0)
        .ipv6(false)
        .mode(mode);
    for entry in entries {
        builder = builder.bootstrap_peer(entry);
    }
    builder.build().unwrap()
}

async fn started(config: NodeConfig) -> P2PNode {
    let node = P2PNode::new(config).await.unwrap();
    node.start().await.unwrap();
    node
}

/// A node that other peers start from.
async fn starting_node() -> P2PNode {
    started(config(NodeMode::Node, Vec::new())).await
}

/// A peer that answers at an address and is not the one its entry names. It
/// announces itself as a node, so an accepted connection puts it into the
/// routing table. It runs in client mode, so it does not dial back: a node that
/// does is found by ordinary discovery, which a refusal does not prevent.
async fn other_node() -> P2PNode {
    let mut config = config(NodeMode::Client, Vec::new());
    config.custom_user_agent = Some("node/other".to_string());
    started(config).await
}

async fn address(node: &P2PNode) -> MultiAddr {
    node.listen_addrs()
        .await
        .into_iter()
        .find(MultiAddr::is_ipv4)
        .expect("an IPv4 listen address")
}

/// The entry of a node, with the node's own peer ID.
async fn right_entry(node: &P2PNode) -> MultiAddr {
    address(node).await.with_peer_id(*node.peer_id())
}

/// The entry of a node, with the peer ID of a peer that does not exist.
async fn wrong_entry(node: &P2PNode) -> MultiAddr {
    address(node)
        .await
        .with_peer_id(PeerId::from_bytes([0xAB; 32]))
}

async fn in_table(node: &P2PNode, peer: &PeerId) -> bool {
    node.dht_manager().is_in_routing_table(peer).await
}

/// Waits until `peer` is connected to `node` and in its routing table.
async fn assert_joined(node: &P2PNode, peer: &PeerId) {
    let deadline = Instant::now() + SETTLE;
    while !(node.is_peer_connected(peer).await && in_table(node, peer).await) {
        assert!(
            Instant::now() < deadline,
            "the starting peer was not accepted"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until `node` has no connection.
async fn wait_until_alone(node: &P2PNode) {
    let deadline = Instant::now() + SETTLE;
    while !node.connected_peers().await.is_empty() {
        assert!(Instant::now() < deadline, "a connection is still open");
        sleep(Duration::from_millis(50)).await;
    }
}

/// Whether `peer` connected and proved its identity since `events` was read
/// last. Without this a peer that was never reached would pass for a refused
/// one.
fn answered(events: &mut Receiver<P2PEvent>, peer: &PeerId) -> bool {
    let mut found = false;
    while let Ok(event) = events.try_recv() {
        found |= matches!(&event, P2PEvent::PeerConnected(id, _) if id == peer);
    }
    found
}

/// Starts a peer in `mode` from one address where another peer answers, `RUNS`
/// times: it has no connection and an empty routing table each time.
async fn a_wrong_identity_is_refused(mode: NodeMode) {
    for run in 1..=RUNS {
        let other = other_node().await;
        let peer = P2PNode::new(config(mode, vec![wrong_entry(&other).await]))
            .await
            .unwrap();
        let mut events = peer.subscribe_events();
        peer.start().await.unwrap();

        assert!(
            answered(&mut events, other.peer_id()),
            "run {run}: the other peer was not reached, so nothing was refused"
        );
        assert!(
            peer.connected_peers().await.is_empty(),
            "run {run}: a peer with a wrong identity is connected"
        );
        assert_eq!(
            peer.dht_manager().get_routing_table_size().await,
            0,
            "run {run}: a refused peer is in the routing table"
        );
        peer.stop().await.unwrap();
        other.stop().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_refuses_a_wrong_identity() {
    a_wrong_identity_is_refused(NodeMode::Client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_refuses_a_wrong_identity() {
    a_wrong_identity_is_refused(NodeMode::Node).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_right_identity_joins() {
    let node = starting_node().await;
    for mode in [NodeMode::Client, NodeMode::Node] {
        let peer = started(config(mode, vec![right_entry(&node).await])).await;
        assert_joined(&peer, node.peer_id()).await;
        peer.stop().await.unwrap();
    }
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_without_an_identity_joins() {
    let node = starting_node().await;
    for mode in [NodeMode::Client, NodeMode::Node] {
        let peer = started(config(mode, vec![address(&node).await])).await;
        assert_joined(&peer, node.peer_id()).await;
        peer.stop().await.unwrap();
    }
    node.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_joins_through_the_right_entry_beside_a_wrong_one() {
    for mode in [NodeMode::Client, NodeMode::Node] {
        let node = starting_node().await;
        let other = other_node().await;
        let entries = vec![wrong_entry(&other).await, right_entry(&node).await];
        let peer = P2PNode::new(config(mode, entries)).await.unwrap();
        let mut events = peer.subscribe_events();
        peer.start().await.unwrap();

        assert_joined(&peer, node.peer_id()).await;
        assert!(answered(&mut events, other.peer_id()));
        assert_eq!(peer.connected_peers().await, [*node.peer_id()]);
        assert!(!in_table(&peer, other.peer_id()).await);
        for node in [&peer, &other, &node] {
            node.stop().await.unwrap();
        }
    }
}

/// Two entries name one address with different peer IDs. The peer that answers
/// proves one of them, and the other entry does not close its connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_with_a_right_and_a_wrong_entry_joins() {
    let node = starting_node().await;
    let right = right_entry(&node).await;
    let wrong = wrong_entry(&node).await;
    for mode in [NodeMode::Client, NodeMode::Node] {
        for entries in [
            vec![right.clone(), wrong.clone()],
            vec![wrong.clone(), right.clone()],
        ] {
            let peer = started(config(mode, entries)).await;
            assert_joined(&peer, node.peer_id()).await;
            peer.stop().await.unwrap();
        }
    }
    node.stop().await.unwrap();
}

/// A client that lost its only peer dials its entries again. The peer is gone
/// and another one answers at the second address: it is refused, and the
/// client has no connection rather than that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_dials_again_refuses_a_wrong_identity() {
    let node = starting_node().await;
    let other = other_node().await;
    let entries = vec![right_entry(&node).await, wrong_entry(&other).await];
    let client = started(config(NodeMode::Client, entries)).await;
    assert_joined(&client, node.peer_id()).await;

    node.stop().await.unwrap();
    client.disconnect_peer(node.peer_id()).await.unwrap();
    wait_until_alone(&client).await;

    let mut events = client.subscribe_events();
    timeout(REDIAL, client.dht_manager().maybe_rebootstrap())
        .await
        .expect("the re-dial ends");

    assert!(
        answered(&mut events, other.peer_id()),
        "the other peer was not reached, so nothing was refused"
    );
    assert!(client.connected_peers().await.is_empty());
    assert!(!in_table(&client, other.peer_id()).await);
    client.stop().await.unwrap();
    other.stop().await.unwrap();
}

/// A client that lost its connection dials its entry again and accepts the
/// right identity. The re-dial waits for the identity, so the peer is
/// connected when it returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_dials_again_accepts_the_right_identity() {
    let node = starting_node().await;
    let client = started(config(NodeMode::Client, vec![right_entry(&node).await])).await;
    assert_joined(&client, node.peer_id()).await;

    client.disconnect_peer(node.peer_id()).await.unwrap();
    wait_until_alone(&client).await;
    wait_until_alone(&node).await;

    timeout(REDIAL, client.dht_manager().maybe_rebootstrap())
        .await
        .expect("the re-dial ends");

    assert_eq!(client.connected_peers().await, [*node.peer_id()]);
    client.stop().await.unwrap();
    node.stop().await.unwrap();
}
