# darwin-node

**Quantum-proof storage nodes for the Darwin network.**

darwin-node is the node software for Darwin, our storage network. It is a fork
of [ant-node](https://github.com/WithAutonomi/ant-node)
(MIT/Apache-2.0), built on upstream's v0.24.0 (v0.23.0 until ds.22), and keeps upstream's crate and
binary name, `ant-node`. Most of this README is upstream's. Where it talks
about the "legacy" network, it means upstream's earlier network, which Darwin
never ran.

## What differs in this fork

- **Payments are in DARWIN on Robinhood Chain** (chain ID 4663): token
  `0x511f76A3De41F000EC11EA4fD212fb3587c6cef3` through the payment vault
  `0xE0f627986c0438De0E314B644f3C8aA21D3f4f6B`, at prices set by the
  curve in `vendor/ant-protocol`: 100 DARWIN per GB of full chunks on empty
  nodes, divisor 2,000 (Dan, 2026-10-28), the previous curve (Autonomi's
  × 32) still accepted; nodes quote the new curve from
  2026-10-29T00:00:00Z (a placeholder, set when ds.20 is tagged so it
  falls after ds.20 is on the nodes). The storage-node Docker
  image sets this with `ANT_EVM_RPC_URL`, `ANT_EVM_PAYMENT_TOKEN` and
  `ANT_EVM_PAYMENT_VAULT`. The bare binary still defaults to Arbitrum One
  (upstream's contracts): run it on Darwin only with those three set (see
  [Join the Network](#join-the-network)). `tests/darwin_network.rs` checks
  that the image sets DARWIN's token and vault, the block that vault was
  deployed in (which the binary has built in for them), Robinhood Chain's RPC,
  the starting peers and production mode, and that the binary reads every
  `ANT_*` variable the image sets, but for those it lists as given before
  the node reads them (the image marker, `ANT_IMAGE_VERSION`, which nodes
  ignore until then); tests in `src/bin/ant-node/cli.rs` check
  the three names, and that they override the `--evm-network arbitrum-one` the
  image's node manager passes. From ds.13 a node logs, as it starts, the
  token, vault and RPC host it is paid through, and never the rest of the
  RPC's URL, which can carry an API key, there or in the config it logs. The
  image's smoke test checks its settings, that its bootstrap file names no
  peers and that every node names DARWIN's token and vault, and the Build
  workflow that the release binary reads the three variables.
- **Batch payments are refused** (from ds.9). Nodes take per-chunk
  (single-node) payments and root payments (below), never merkle ones. A
  merkle candidate quote request, versioned
  or not, is answered `QuoteFailed("merkle (batch) payments are not
  accepted; pay per chunk")` before anything is signed: a batch is paid
  on-chain before any PUT, so refusing the quote is what keeps a client from
  paying for storage it won't get. A merkle proof on a PUT or a fresh
  replication offer, for a chunk or a pointer, is refused with the same
  message, and a pointer's final state is paid for before its close group is
  asked about it. Neighbour-sync repair carries no proof, so chunks already
  stored keep being repaired. Upstream's merkle code stays compiled, unused,
  so merges stay cheap. Tests in `src/replication/retention/census.rs` fail
  if production code reaches it (`the_merkle_payment_code_is_not_reached`),
  or if the vendored protocol gains a message or proof type nobody has
  reviewed (`the_wire_messages_are_the_reviewed_ones`).
- **A payment proof may hold a single quote, as upstream's may** (pinned
  from ds.23). Nodes accept a proof with between one and seven quotes and
  check the median-priced one, as upstream does: upstream rejects a
  minimum number of quotes on purpose (ADR-0006), this fork's client pays
  with as few as one witnessed quote when fewer nodes can be used, and
  every node from ds.19 on passes records to other nodes with slim proofs
  (`src/payment/slim.rs`) that normally hold one quote. A minimum would
  refuse honest uploads and all replication between releases. It also
  means a node near an address can pay itself for storing a record there,
  at the cost of gas, as on upstream's network; whether that should change
  is an open decision, and a change would be to how payments are split, not
  to this check. Tests in `src/payment/verifier.rs` show one-quote proofs,
  slim ones included, accepted in every context, and `tests/fork_pins.rs`
  (`quote_count`) fails if a later merge brings in a minimum or drops those
  tests.
- **Root payments are taken beside per-chunk payments.** A client can pay a
  wave of up to 512 chunks in one transaction through the root vault
  `0xf6675722f443132b045857546E57e35360Bb03b9`, which records the wave under
  one key, keccak256(0x02 ‖ vault ‖ root ‖ leaf count), from a tree whose
  leaves bind each paid quote's hash, its payee's whole address and the
  amount. A root proof (tag 0x03) carries a per-chunk proof's quotes, and the
  paid leaf's amount, place, leaf count and path. The node runs every check a
  per-chunk proof gets, rebuilds the leaf from the signed median quote, hashes
  it up the path to the key, and reads the vault's record under it
  (`records`), once more 1.5 seconds later if it reads empty; a recorded key
  is kept. A malformed or underpaid root proof is refused before anything is
  read. Root proofs settle in the root vault's records alone, and per-chunk
  proofs in the payment vault's alone; merkle proofs are still refused first.
  The address is built in for the production network (DARWIN through its
  payment vault), so a node whose binary was upgraded alone knows it too; a
  custom network gives one with `--evm-root-vault` (`ANT_EVM_ROOT_VAULT`),
  and with none, root proofs are refused. A production-network node whose
  setting gives a root vault other than the built-in one warns at start. The
  node's payment vault, which the image and browsers check, stays the
  payment vault. Settlement version 3 means root proofs are accepted: a node
  that knows a root vault quotes a version-3 request as a version-2 one,
  paid by size the same way, and the root proof's amount is held to the
  same weighted rule as a per-chunk proof's. A node with no root vault, like
  an older node, answers it `StorerUpdateRequired` naming version 2 before
  quoting, so an up-to-date client never pays through the root vault to a
  node that can't check the payment. The minimum stays version 1. A node
  that stores a root-paid chunk leaves out of the chunk's possession check a
  close-group peer that answers its fresh offer with a refusal at payment
  verification, as a node with no root vault does, whether or not the root
  proof holds a quote from that peer (a quote doesn't record the settlement
  version it was asked at, so a quote in a root proof may come from a node
  that can't check it); neighbour sync places the chunk with it later.
  Offers go one-way, and from ds.20 a node answers a one-way offer only to
  refuse a root-paid one; releases before ds.19 answered every one-way
  offer, and ds.19 answers none, so a ds.19 peer that refuses stays in the
  check. A root proof is forwarded to other nodes, as a per-chunk proof is,
  only in its slim form (`src/payment/slim.rs`): its median-priced quotes,
  the paid one among them, and the leaf whole. The offer's proof is that
  slim form, which usually holds no quote from most of the close group, so
  no excuse turns on holding one. A peer refusing for any other reason (out
  of range, out of space, a failed write) is checked and charged as a
  refusal of a single-node offer is, and the peer of the paid quote is
  always checked and charged, whatever its refusal says: a node paid for a
  chunk it then can't take is charged. What stays open: a peer other than
  the paid one can word any refusal as a payment-verification one and skip
  that offer's check, as the reason is its own word; it is still checked at
  any later possession check. The traffic
  lines count quote requests by settlement version and
  settled proofs by tag, and the record read as a kind of its own. Tests in
  `src/payment/verifier/root_tests.rs` check root proofs through the real
  reads against a stub chain with a root vault; `tests/fork_pins.rs` pins a
  root proof's bytes; the census lists the
  Root type, each place that decides by proof type (by `detect_proof_type`
  or a proof decoder), the record read, and the per-quote cache's single
  vault, and pins that the paid quote's peer is always charged.
- **Payment checks fall back across RPCs** (from ds.8). A node reads a
  storage payment (`completedPayments`) through its own RPC and, when that is one of
  Robinhood Chain's public RPCs, through the others, in up to 2 rounds half a
  second apart. The public RPCs built in are Tenderly's public gateway
  (`robinhood-chain.gateway.tenderly.co`, from 2026-11-24), PublicNode and
  Robinhood Chain's own, asked in that order after the node's own RPC.
  A node on `https://rpc.ordofi.network`, an earlier default that stopped
  answering in November 2026, reads
  through it first and then falls back to all three (no node falls back to
  it), while any other form of it (`http://`, a path or a query) is read alone,
  and the image points out an `RPC_URL` or `RPC_URLS` that still names it; a
  node on any other RPC reads through it alone. Only a failed call moves on: any answer, even that nothing
  was paid, settles the check. Upstream reads once, through one RPC, so a
  provider answering `-32005 the network is busy` made nodes refuse paid
  chunks. Reads of listings' payments have fallen back the same way since
  ds.4. From ds.14, when no median quote's payment checks out and a
  payment record read empty, with no amount and no rewards address, that
  record is read once more 1.5 seconds later, through the same RPCs: a
  client pays and stores at once, and the node's RPC can be a block or two
  behind the one it paid through. Upstream refuses such a store as a
  redirected payment. A store nobody paid for is still refused, after that
  one pause. A census test fails if the vault is read, or the node's RPC
  address taken, anywhere new; `a_settlement_read_survives_a_busy_rpc` reads
  a payment through a stub RPC that answers busy first, and
  `a_payment_record_read_empty_is_read_again_and_verifies` one that answers
  with an empty record first. `tests/fork_pins.rs` pins the same through the
  payment check's whole path (`verify_payment`), in every context a payment
  is checked in, against a stub RPC rather than a test override: a read that
  fails is made again half a second later and one that keeps failing is
  refused after two rounds, an empty record is read again 1.5 seconds later,
  a payment to another payee is refused, more than the amount due is taken
  and a wei less refused, and a merkle proof is refused before anything is
  read.
- **Payment checks spare chain reads, and answer a store in time** (from
  ds.16). The vault's record for a quote (`completedPayments`) stays the
  authority: every refusal comes from a read of it, as before. In front of
  it a node keeps payment facts by quote hash, and only payments the vault
  recorded: an amount and the payee it went to, never an empty record, a
  missing receipt, an error or a timeout. They come from the answers to
  record reads and from the receipts of the transactions a proof names, one
  read for each of its first 4 distinct transactions, counting only the
  vault's `DataPaymentMade` logs in a receipt whose transaction succeeded.
  The vault writes each record once and logs only that write, so a fact
  never goes stale. A fact that pays the quote settles it with no record
  read, and one receipt read settles a whole wave of payments; a quote with
  no fact, or one the fact doesn't pay (paid in another transaction, paid
  earlier, or taken first by someone else's payment), is read as before.
  Reads of one record at once share a call while it is in flight, and a
  caller that joined a read that came back empty, failed or was dropped
  reads for itself. Record reads made while one is in flight go together as
  one JSON-RPC batch of up to 32 calls; an RPC that refuses batches, or
  leaves calls out of its answer, is read a call at a time. Calls go through
  one pool of connections, starting at the RPC that answered last, and an
  RPC that answered busy or didn't answer in time is asked after the others
  for 30 seconds. A record that reads empty is read once more 1.5 seconds
  later, skipping the facts, on a fresh connection at the next RPC, and so
  is an envelope's receipt the RPC didn't know. A released client waits 10
  seconds for a store's answer, so a store's whole payment check, the
  envelope's lookup included, ends within 7 seconds: each call has 2.5
  seconds, and a call unanswered after 2 seconds goes to the next RPC as
  well. At the deadline the store is refused with the payment error, and
  the reads still in flight fill the facts for the client's next try. Reads
  for fresh offers, paid notices and listings give each call 15 seconds. A
  paid notice of a key the paid list holds is dropped before it is
  admitted, and the notices of one key are handled one at a time: one that
  waited checks the paid list again, and records the key itself if the
  first didn't. The RPC traffic figures count receipt reads, batches and
  block reads as kinds of their own. Tests in `src/payment/settlement/` and
  `src/payment/verifier/settlement_tests.rs` check each of these through
  the read path against a stub chain served over JSON-RPC, including that a
  node reading receipts reaches the verdict of one reading records alone;
  `tests/fork_pins.rs` pins what a receipt may do and the deadline, and the
  census lists the vault's reads.
- **Relay serving can be turned off** (from ds.10). saorsa-core gives every
  node a MASQUE relay server, on which any peer can open a session and have
  the node send UDP for it to any address. `ANT_RELAY_SERVING=false` (or
  `--relay-serving false`, or `relay_serving = false` in a config file)
  flips saorsa-core's switch for it, which nothing upstream calls, as the
  node starts: relay session requests are then answered 503, as by a full
  relay. The node can still use other peers' relays. Unset, nodes serve
  relays, as upstream's do. The Docker image passes the variable through to
  every node.
- **A verified direct address is dialled before a relay** (from ds.17). A
  node dials a peer's addresses in this order: a LAN address first when the
  peer is behind the node's own public IP address; then a verified direct
  address; then the peer's relay, skipped when the relay is behind the
  node's own public IP address; then an unverified address; and a LAN
  address only when nothing else is known. Upstream dials the relay first,
  so traffic to a reachable node passed through another node's relay. A
  node behind NAT has no verified direct address, so its relay is still
  dialled first, with no 1.25-second direct attempt before it. Lookups order
  a peer's addresses the same way (`AddressType::priority`), and the relay
  switch above is unchanged. Weighing one view of a peer against another
  keeps upstream's order (`AddressType::tag_rank`): a lookup's hint still
  can't re-tag a relay address as direct, and a lookup breaks ties between
  reports as upstream does. The change is a patch to saorsa-core 0.30.0,
  vendored in `vendor/saorsa-core`. Its own tests pin the order, and the
  Test workflow runs them (`cargo test --locked -p saorsa-core --lib`);
  `tests/fork_pins.rs` pins the address priority, that those tests stay and
  run, and that `Cargo.lock` holds one saorsa-core, the vendored copy, and
  one saorsa-transport, the vendored copy of a release that `Cargo.toml` and
  the vendored saorsa-core both accept.
- **A restarted node is dialled again once it signs a newer address
  record** (from ds.23). saorsa-core remembers a failed dial of an address
  for 30 minutes and skips that address meanwhile; an attempt to reach the
  peer in which every address failed or was skipped counts as one failed
  dial against it. Upstream clears the entry only
  on a successful dial, which can't happen while the address is skipped, or
  when the peer publishes a record in which the address is new. A node that
  restarts at the same address publishes the same addresses, so other nodes
  and long-running clients kept skipping it for up to 30 minutes after a
  short restart. A node signs a new address record only when its addresses
  change or when it starts; periodic re-publication reuses the same signed
  record. So in the vendored copy a newer signed record from a peer, whether
  the peer sent it or another peer relayed it in a lookup, clears the
  failures of the addresses in it, and the peer is dialled again the next
  time it is needed. A copy of the same record clears nothing, a relay IP
  suppressed after several dead sessions stays suppressed until a real dial
  succeeds, and the 30-minute limit itself is unchanged. Nodes and clients
  of earlier releases keep upstream's behaviour. The copy's tests pin it,
  and `tests/fork_pins.rs` (`the_dial_recovery_tests_stay_and_run`) pins
  that those tests and the patch's calls stay.
- **A peer reconnecting after a relay closed is answered again** (from
  ds.21). saorsa-transport 0.38.2 (and 0.39.0) recorded a connection that came in
  through a relay endpoint under the address that endpoint's socket gives
  an IPv4 peer, `[::ffff:a.b.c.d]:p`, while the node announced the
  connection under `a.b.c.d:p`, so the peer counted as announced under
  both. When the relay closed, only the first was cleared, and every later
  connection from that peer's socket, direct ones too, was accepted and
  never handed on (no reader, no event), so the peer's requests went
  unanswered. The vendored copy in `vendor/saorsa-transport` records the
  connections of both accept loops, the node's own endpoint's and a relay
  endpoint's, under `a.b.c.d:p`; removing a connection clears every form of
  its address that no connection is recorded under; and a connection from
  an address still announced with no live connection under any of its
  forms is announced in place of the one that is gone, with the INFO line
  `accept: <address> was announced for a connection that is gone;
  announcing the new one`. A second connection while one is live is still
  not announced and gets only a relay handler, as upstream's. The copy's
  own tests pin each of these and the Test workflow runs them (`cargo test
  --locked -p saorsa-transport --lib`); `tests/fork_pins.rs` pins the
  patch, the copy's release and upstream commit, that those tests stay,
  and that the workflow runs them.
- **Request routing survives falling behind** (from ds.10). The loop that
  hands chunk and listings requests to their handlers reads saorsa-core's
  event broadcast, which keeps 1,000 events. Upstream's loop stopped for good
  when it fell further behind than that, and the node then answered no
  request while it stayed connected and looked healthy. This one logs a
  warning, skips the events it missed and carries on, as the replication
  engine already did; only a closed stream ends it. A census test fails if
  the loop stops reading through it.
- **Requests wait their turn, as data** (from ds.23). A node answers
  storage (chunk) requests with at most 64 handlers at once, upstream's
  number, and listings requests with the listing service's own 16. Upstream
  starts a task for every message as it arrives, and the task then waits
  for one of the 64 slots, first come first served: the waiting tasks, each
  holding its message, have no bound, and one source sending faster than
  the node answers can hold every slot and grow everyone else's wait and
  the node's memory. In this fork a request waits as plain data in its
  topic's queue (`src/request_queue.rs`), and its handler task is started
  only once a slot is free. The sources that have something waiting are
  served in turn, one request each, and each source's requests in the
  order they came. A source is the address a request came from (an IPv4
  address, or an IPv6 /64, as the browser listener counts them), since
  peer ids cost nothing to make; a request with no address counts by its
  peer id. No source is capped: a source alone on a node, such as a
  gateway, still gets every slot. Each of the two queues (storage and
  listings) holds at most 1,000 waiting requests (`MAX_QUEUED_REQUESTS`),
  the size of saorsa-core's own event buffer in front of them. At the 5 MiB
  wire maximum that is at most about 10 GiB of waiting requests for both
  together, a bound ds.22 did not have at all. When one is full, the
  oldest request of the source with the most waiting is dropped unanswered,
  so a source with fewer waiting never loses one to a source with more;
  the node logs a
  warning on the first drop and each time the count doubles. The router
  decodes no listings message: it reads only the request id, and a message
  is decoded by its handler once a permit is held, so large listings
  messages can't hold up chunk requests. An answer to one of the node's
  own listings requests is still taken at once, without a permit.
  Nothing on the wire changes, and replication between nodes, which has
  its own admission, is not affected. A census test
  (`inbound_requests_wait_their_turn_for_a_slot`) and `tests/fork_pins.rs`
  (`request_turns`) fail if the loop goes back to a task per message, or the
  bound stops matching the event buffer.
- **Releases are signed with this repository's own tool** (from ds.23).
  A node installs a release by itself only once the archive's ML-DSA-65
  signature checks out against the key compiled into it
  (`src/upgrade/signature.rs`). The Release workflow used to download
  upstream's ant-keygen to sign; that download stopped answering on 14
  November 2026. Now the workflow builds `release-sign`
  (`src/bin/release-sign`) from the tagged commit and signs with it, fetching
  nothing from outside this repository: it checks the secret key, taken on
  standard input only, against the release's public key, signs, and writes
  the signature only once the node's own check accepts it; the workflow then
  checks it again with the key compiled into the release before writing the
  checksums. The Build workflow rehearses the same path on every build with
  a throwaway key. To check a release yourself, build it with `cargo build
  --release --locked --bin release-sign` and run `release-sign verify --key
  release-signing-key.pub --input ant-node-cli-linux-x64.tar.gz --signature
  ant-node-cli-linux-x64.tar.gz.sig`; ant-keygen 0.1.0's `verify` accepts the
  same files. `scripts/check-workflows.sh` and `tests/fork_pins.rs`
  (`release_signing`) fail if the workflow goes back to a download.
- **Nodes keep data while the disk has room** (from ds.11). A node keeps the records and
  pointers it holds after it stops being responsible for them, and goes on
  serving them and offering them to their close group. Its prune passes erase
  only when free space on the disk holding its data falls below 10%, and then
  only records out of range for three days and far from it (more than 10
  times the distance to its 7th-nearest peer), farthest first, each after the
  nodes now nearest to the record prove they hold it, until 15% is free again
  or nothing else qualifies. Upstream deletes such records once they have
  been out of range for three days, whether or not the disk needs the room. A
  test (`src/replication/retention/census.rs`) lists the calls in `src/` that
  delete files, directories or table entries, with the reason each is there,
  so a change that adds one fails the test suite until it is reviewed.
- **Upstream's pressure-gated retention (ADR-0028) is not taken** (ds.22).
  Upstream v0.24.0 rewrote the same erasure path its own way: new clock
  files, a 1 GiB paid list kept until it nears 15 million entries and then
  evicted by count, with no size class, and 1,024 prune audit requests a
  pass. This fork kept its own (the bullet above, ADR-0024), file by file,
  in the merge of v0.24.0; `docs/adr/ADR-0028-pressure-gated-retention.md`
  stays as upstream's record. `tests/fork_pins.rs` (`retention_design`)
  fails if a later merge swaps any of it in. What the merge did take from
  that change is the responsible-chunk audit sampling only the keys a node
  is in range for, so an audit asks peers about records they are likely
  to be responsible for.
- **Get-or-closer is answered, not announced** (ds.22). Upstream v0.24.0
  answers ADR-0020's get-or-closer request (a chunk, or the peers a
  FIND_NODE would name), and its nodes announce it with a token after their
  version (`... get-or-closer/1`). ds.22 nodes answer the request, reading
  the chunk through `get_or_quarantine` as a GET does (the browser listener
  refuses it, as ADR-0020 wants), but do not announce it: their agent is
  ds.21's form with the new version. Nodes before ds.22 read the whole agent
  as their release, so they would read an announcing node as no release,
  send it single neighbour-sync messages and charge their slow answers; the
  mixed-version harness showed this on 14 November 2026, and Claude held the
  token back that day under Dan's words "do not risk our data". Clients read
  ds.22 nodes with FIND_NODE and GET, as before. ds.22 is the first release
  that reads only the first word of a peer's agent
  (`sync_pages::agent_version`), so the token may be turned on
  (`ant_node::node::ANNOUNCES_GET_OR_CLOSER`, pinned off by
  `tests/fork_pins.rs`) once no node below ds.22 is left on the network. In a
  `test-utils` build a test can make nodes announce it: every node of a
  process with `ANT_TEST_SEAM_ANNOUNCE_GET_OR_CLOSER=1`, or one node of many
  by setting its agent to `ant_node::node::agent_for_tests(image, true)`.
- **Audits remove rotted chunk files, and the census lists every removal**
  (from ds.13). As upstream 0.23.0 does, digest audits, possession checks,
  prune audits and the recheck of chunks a storage audit found rotted remove a
  chunk file whose bytes don't match its name, after reading it again under its
  write lane: no peer is judged against the rotted copy, the node stops
  claiming the chunk, and replication restores it from other nodes. Reads that
  hand a chunk on have done the same since ds.11. Every such read calls
  `get_or_quarantine`, and the census lists each call with its reason. The
  plain read, `get`, never removes a file, so a read an upstream merge adds
  removes nothing until it has been reviewed.
- **Peers that don't hold their close-group chunks are penalised, as
  upstream's are** (from ds.14). ds.12 and ds.13 kept the legacy LMDB chunk
  store and the migration off it, reverting upstream's #218, and withheld
  that penalty until every node had moved its chunks into files. Every node
  has, so ds.14 takes #218 as upstream v0.23.0 has it: the LMDB store, the
  migration, the migration state in the user agent and the record of
  commitment deliveries are gone, and a peer is penalised on every lane that
  finds it missing a chunk it should hold. A node removes what an earlier
  migration left behind only once its chunk store has opened, and only a
  `chunks.mdb` directory marked as finished with, or empty; anything else
  stays and is named in a warning (upstream's ADR-0022). A census test
  checks that each lane charges the peer and that the switch which withheld
  the penalty is gone, `tests/fork_pins.rs` that nothing in the node or the
  image can withhold it but one bounded case (below), and a build whose
  trust weights are zero doesn't compile. A test of a built node
  (`src/node.rs`) checks that it announces `node/<version>` alone in its
  user agent. The listing store sizes its own LMDB map from the disk as
  before (`src/listings/map_size.rs`).
- **Full, not faulty** (from ds.17, [ADR-0024](docs/adr/ADR-0024-full-not-faulty-and-the-falling-floor.md),
  amending ADR-0003 and ADR-0022). Under disk pressure the erase floor
  falls with free space, from 10 times the distance to the node's
  7th-nearest peer at 10% free to the edge of its own range below 2.5%,
  each step also firing at the full line plus 4 MiB on small disks; free
  inodes count as free space; records are erased in two phases, named in
  no hint a whole sync cycle before; and their out-of-range clocks survive
  restarts (`{root}/out_of_range.mdb`). A node at the full line with
  nothing left it may erase is full: it prices and takes no new data (a
  chunk it holds is still answered as already stored, a pointer it holds
  still updated), keeps serving and proving what it holds, and tells its
  peers with a one-way notice, renewed every 10 minutes. They widen their
  windows around it (7 + f and 9 + f for f full peers, at most 20), erase
  near it only with 6 proofs from the 7 nearest not full, and waive the
  unheld-chunk penalty for it only when its notice is under 40 minutes old,
  it answered that it lacks the key, the check isn't pinned to its
  commitment, it was never seen proving the key (a record kept across
  restarts in `{root}/seen_holders.bin`), and, after a write, it
  wasn't paid for it. Every lane asks one function at one reviewed site
  (the census), and `tests/fork_pins.rs` pins the waiver's conditions on
  each lane.
- **Nodes keep listings** (from ds.2) of the files stored with an
  envelope: a node records the payment of each envelope chunk it stores,
  found from the proof that comes with a PUT or a fresh replication offer,
  keeping only the payment fields the envelope shows, and serves listings on
  `listings.v2` (see `vendor/ant-listings`). From ds.15 the listing store
  also keeps a change feed of the listings a node serves in the index: one
  numbered record per address, its digest entry or its removal, written in
  the same transaction as each change, with a count and set hash per 16-bit
  address prefix kept in memory (`src/listings/store.rs`). A start that
  finds the store written to by another version, which keeps no feed,
  numbers the feed afresh under a new epoch. The node answers a
  `ChangesRequest` with the feed's records in an address range (a page of
  256 at most, from at most 4,096 records read), the range's count and set
  hash, and a hash of its 20 nearest peers, and a `RangeListRequest` with
  the digest entries it holds in a range, in address order. A reader can
  watch a range: each new record in it is pushed to the reader as it is
  made, for 3 minutes or until the reader's next request, to at most 4
  readers at once (a fifth is answered, but not watched). A message of a
  kind the node doesn't know is answered `unsupported` at once, so request
  kinds added later cost their senders no wait. From ds.15 listing requests
  take permits of their own, 16, apart from the 64 storage requests share (ds.14
  answered them within those 64). When an envelope in the index still has no
  listing once its checks' schedule has run out, the chain can't be read for a
  copy, or the last check failed, as when the listing store or the chunk
  couldn't be read or written, the node checks again, each wait twice the last
  up to 6 hours, from ds.15 for at most 7 days (a restart keeps that end), and
  at most 60 such checks an hour, a minute apart (ds.14 checked again only while
  the chain couldn't be read, with no end); a
  provisional listing whose last check failed is served instead, as when its
  checks run out. It stops at once when at least 4 of the peers it asked serve
  copies and none of them can ever check out: one showing a block before the
  payment vault was deployed (the image gives the block in
  `ANT_EVM_PAYMENT_VAULT_DEPLOYMENT_BLOCK`), or one the chain shows, in blocks
  it has finalized, doesn't pay its quote. Fewer can't stop it: the peers that
  don't answer may be those that hold the listing, and a node that has just
  joined may know only a few peers near the address. From ds.15, without
  `ANT_EVM_PAYMENT_VAULT_DEPLOYMENT_BLOCK`, as under an older image after an
  upgrade of the binary alone, a node paid in the production network's token
  through its vault takes the block built in, 81,897,121, where that vault was
  deployed on Robinhood Chain; a node on any other network has none, and says
  so once as it starts (`src/config.rs`). From ds.15 a node takes the date a
  quorum of its close group gives a listing, when that is earlier than its own,
  only if at least 4 of the peers it asked serve that copy and date it then or
  earlier with dates that check out: just after it joins, a node can know only
  one, two or three peers near an address, and a majority of so few no longer
  moves a listing's date earlier, nor do fewer than 4 among more by sending
  dates that fail their check. Nor does a copy taken for now without a
  quorum, which fewer than 4 serve: it is dated no earlier than the node's
  own date, the hour it takes it, and while the node holds it, later rounds
  keep that date unless a peer dates it later. From ds.15
  (darwin-listings 0.3.1), dating a listing later takes less: where fewer of
  the peers' dates check out than a quorum needs, the latest of them counts,
  so one peer serving the copy can date it later with a date that checks out,
  up to an hour past the node's clock. Tests check the chunk handler's hook
  (`src/listings/hooks_tests.rs`), that a built node's handler and replication
  engine share one listing service (`src/node.rs`), and that a paid envelope
  stored on one node is served by at least 4 of its close group within 30
  seconds (`tests/e2e/listings.rs`), and the local devnet's nodes keep and
  serve listings (`tests/webrtc_direct_devnet.rs`). Over the network, a reader
  follows a node's change feed across a restart, and is sent to a new epoch
  after a wipe and after another version wrote to the store; a reader built on
  darwin-listings 0.2.1 is answered as before; and a request of a kind the
  node doesn't know is answered at once (`tests/e2e/listings.rs`).
  `the_change_feed_at_scale` (`src/listings/store.rs`, run by hand) times the
  feed with 100,000 or more listings.
  `golden_envelopes_list_as_the_client_writes_them` reads envelopes and a
  record exactly as darwin-client writes them, from constants
  (`src/listings/golden.rs`) darwin-client pins too.
  `scripts/test_e2e_listings.sh` runs darwin-client against a local devnet
  of these nodes: weekly in the Test workflow, against its main branch, and
  by hand.
- **Darwin's starting peers are built in, each with its peer ID** (after
  ds.23). `resources/bootstrap_peers.toml` lists nodes by address and by host
  name, and a node adds them to the peers it is given with `--bootstrap`. It
  looks up the names once as it starts, for 3 seconds at most, and leaves out
  a name with no public IPv4 address. A starting peer with a peer ID is
  accepted only when the peer that answers proves that ID, at the start and
  when a node that lost every connection dials again, so an address that
  passes to somebody else is refused (a patch to the vendored `saorsa-core`,
  tested in `tests/starting_peer_identity.rs`). Upstream dials a starting
  peer without that check. The images of ds.7 to ds.23 pass three bare
  addresses; a node dials those with the peer IDs in
  `resources/image_bootstrap_peer_ids.toml`. Both lists apply only in network
  mode production, with DARWIN's token and vault, and
  `ANT_BUILTIN_BOOTSTRAP=false` turns them off; in every other case a node
  dials exactly the peers it is given, so a test network never dials Darwin
  (`src/starting_peers.rs`). `tests/starting_peers.rs` pins the entries.
- **The shipped bootstrap peers file is empty.** `config/bootstrap_peers.toml`
  is empty on purpose, so an unconfigured node can't join upstream's network.
  The image passes two of Darwin's starting peers itself. From ds.13 the binary
  reads a bootstrap peers file only from `$ANT_BOOTSTRAP_PEERS_PATH` or beside
  itself, not from the `ant` folders it shares with upstream's programs (see
  [Bootstrap Peers File](#bootstrap-peers-file)). `tests/fork_pins.rs`
  checks that the shipped file and every preset name no peers.
- **Run nodes with the Docker image**: [docker/README.md](docker/README.md).
  The network runs in production mode, in which each node's routing table
  takes at most 2 nodes from one IP address, and 5 from one /24 subnet, in
  each bucket and among the 20 nodes nearest that node. More nodes on one IP
  are turned away from some of those places and add load for less storage,
  so run 2 nodes per IP. From ds.13 the image dates each node folder it
  retires, so the folder is kept 3 days from its retirement however long it
  sat unchanged before. The image's node manager is `darwin-nodes`, built by
  the Build workflow with `--locked` from the darwin-client commit
  `docker/manager-revision` pins, which must be on darwin-client's main
  (a change the image needs lands there first, then the pin follows it), in
  place of upstream's `ant` 0.3.9, which the images up to ds.15's
  downloaded. It deletes no node's data: upstream's
  deleted the data of the node holding the least at 500 MiB free on a disk
  shared by 2 or more nodes. It keeps the registry where `ant` did
  (`/data/manager/ant/node_registry.json`), and passes nodes the same
  arguments. At its first start the entrypoint dismisses, once, the nodes
  `ant` evicted, whose data `ant` deleted (anything left of it moves to
  `/data/unregistered/`), and new nodes take their places up to
  `NODE_COUNT`; node folders no registered node has move to
  `/data/unregistered/`, beside `/data/retired/`, which no image's sweep
  of retired folders reaches, ds.15's included, so nothing deletes them.
  Every node gets the image marker, the commit the image is built from, in
  `ANT_IMAGE_VERSION`, from the manager's environment only. The smoke test
  checks all of it: a node that exits as one does after installing an
  upgrade is started again at once on its new binary, and one that is
  killed is started again after a crash, each with its id, port and
  identity; on a nearly full 1.5 GB disk nothing is evicted or
  deleted, and the manager's health report keeps the fields the server
  watchdog reads; a `/data` written by ds.15's image keeps every node's id,
  port, data and identity, with what is left of an evicted node's folder set
  aside; and ds.15's image started again on a `/data` this image wrote
  keeps every folder set aside. `tests/darwin_image.rs` pins
  the manager's install, the registry's place, the marker's path, every
  deletion and every move the image's scripts make, each with its reason,
  and the set-aside folders' place beyond every sweep. Nodes after ds.15
  report the marker in their user agent, after the release
  (`node/<version>.image.<commit>`), where the node census still reads the
  release, and log a line at start when they have none; tests in
  `src/node.rs` pin both.
- **Releases are Linux x86_64 only**, built and signed by
  `.github/workflows/release.yml`. Auto-upgrade reads this repository's
  releases without credentials, and orders `+ds.N` builds by their number,
  so a node takes only a higher build or a newer upstream version (tests in
  `src/upgrade/monitor/ds_ordering.rs` and
  `src/upgrade/apply/ds_ordering.rs`). `tests/fork_pins.rs` pins the
  repository and the SHA-256 of the release key, and the Build workflow, as
  release.yml does for a tag, checks that the key compiled into the node is
  that key. The storage-node image's `:latest` moves when a release is
  published (from ds.10): release.yml then points it at the image the Build
  workflow made from the release's commit, forward only. Its `latest` job,
  which can be re-run without an approval, refuses unless `:latest`'s node
  is older than the release's, or `:latest` already has that image (a re-run
  after the move, which leaves it as it is), so a re-run can't undo an
  image release or a withdrawal. A push to main publishes the image as
  `:<commit>` only. Otherwise only the Latest workflow
  (`.github/workflows/latest.yml`) moves `:latest`, run by hand from main
  and approved in the `latest` environment: for an image release, a new
  image with the node release `:latest` already has (a new node manager,
  say), and to withdraw a release, taking `:latest` back to an image it held
  before. A withdrawal first deletes the withdrawn release on GitHub, so
  nodes still waiting to install it drop it and its Release run can't move
  `:latest` to it again, then runs the Latest workflow with `withdraw`. The
  workflow is given a commit on main, the digest of the image the Build
  workflow made from it, `withdraw` for a withdrawal, `node_code` when the
  node's code changed since its release, and, in a withdrawal alone,
  `allow_unmarked` to take `:latest` from an image with an image marker to
  one with none (below). Each run's title names
  the digest it moves `:latest` to, then the commit. Its `checks` job, which
  can write nothing, runs `scripts/check-workflows.sh` on the commit the
  workflow runs from (main's head when it was dispatched), and checks that
  the run is from main, that the `latest` environment asks for the
  approval of exactly one required reviewer, the user the job's `REVIEWER`
  names (no other user, no team), which administrators can't bypass, and
  admits only main (`prevent_self_review` is left unchecked, as that one
  reviewer also dispatches the runs) (GitHub makes an environment a job names, with no protection, when
  there is none), that the commit is on main, that the commit's Build run
  from its push to main succeeded, smoke test included, and so did its
  newest Test run (from the push, or one run by hand without the listings
  cross-test), and that the digest is the image that Build run pushed: by
  the build provenance attestation the run made for it (signed for
  build.yml on main at the commit, by a run a push started), by the run's
  `storage-node-digest` artifact while that is kept (30 days), or, for a
  withdrawal, by `docker/release-images`, which records for good the image
  each release put on `:latest` before the Build workflow attested its
  images (ds.13 to ds.15), as each Release run moved `:latest` to it. An
  image with none of these is refused, and a run without `withdraw` needs
  the attestation, so every image it puts on `:latest` has a record that
  doesn't expire for a later withdrawal. `:<commit>` in the registry is only
  noted: a later run by hand can push that tag again. The image's node must
  be a published release, which the `latest` job checks again after the
  approval, as a release can be withdrawn while a run waits for it. It is the Build workflow's own build of the
  commit, as in every release image, checked only by the version it
  reports, so node code changed since that release's tag without a version
  bump would ship under its version. So, unless the run is a withdrawal,
  any change since the tag to what the node is built from (`src`, `resources`,
  `vendor`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `rust-toolchain`,
  `rust-toolchain.toml` and `.cargo`) is refused unless `node_code` is the
  fingerprint the refusal prints: a SHA-256 of each of those paths' git
  objects at the tag and at the commit, which names that change and no
  other. The run's summary lists the changes (`git diff --stat`).
  `rust-toolchain.toml` pins the exact Rust release every workflow builds
  with (1.99.1, which built ds.15), so an image release's node is built
  with its release's compiler, and a compiler change is a node code change
  like any other. ds.15's tag predates the file, so the first image release
  after it shows that one change and needs its `node_code`. A
  withdrawal's image was on `:latest` before, a release's image, built from
  the release's own commit, or one a Latest run moved `:latest` to. A node
  takes the image's binary only when it is newer than its own, so an image
  release's binary goes only to new nodes, and existing nodes keep their
  signed release binary. For a withdrawal, the job also checks that
  `:latest` held the image before: an earlier Latest run from main moved
  `:latest` to that digest, by the run's title, or it is the image of a
  `v*+ds.*` tag on the commit whose Release run succeeded, which the digest
  the commit's Build run recorded names while that record is kept, or the
  tag's line in `docker/release-images`. Once the record has expired, for
  an image that file doesn't list, any image attested as built by the push
  of that commit is taken, as the summary says. It also reads, from the
  node's newest successful Release run and the successful Latest runs
  started after it, the images `:latest` held with the image's node, in
  order (a withdrawal drops the images after the one it goes back to). Its
  `latest` job then
  refuses an image whose node is newer than the one `:latest` has, which
  goes to `:latest` only with its release, and, unless the run is a
  withdrawal, one whose node is older, or that was built from a commit
  before the one `:latest`'s image was built from (the commit its image
  marker names, or, for an image with none, its release's tag): `withdraw`
  is needed for any move to an older image, not only to an older node. It
  refuses a move from an image with an image marker (`darwin-nodes` as its
  node manager) to one with none (upstream's manager, which deletes a
  node's data when its disk runs low) unless the run is a withdrawal and
  `allow_unmarked` is set, which only withdrawing the first image release
  needs, and the summary then says so in bold. A withdrawal goes back one
  step, never further: to an older node only once the withdrawn release is
  deleted (or a draft or a pre-release) and no other published release is
  newer than the image's, and to the same node only to the image `:latest`
  held before the one it has (for the release's own image, an image of its
  tag's commit). A floor from the root switch on, no withdrawal below the
  root release, is to be its own check once that release exists. A Release
  run's summary gives the command that withdraws the release only when the
  image `:latest` had has a record that doesn't expire, and says so when it
  has none. It writes the digest `:latest` had and the new one to the run's summary,
  with the command that moves it back when the image it had has a record
  that doesn't expire (an attestation, or a line in
  `docker/release-images`), then moves `:latest` and checks it. The
  approval is given in GitHub's interface by a required reviewer of the
  `latest` environment, which holds no secret and admits only main; the
  release environment, which holds the release signing key, admits only
  `v*+ds.*` tags. Release and Latest runs share one concurrency group,
  which keeps one run going and at most one waiting: a run queued while one
  is waiting cancels the waiting one, as it is queued, before any of its
  jobs starts, so nothing in the workflows can prevent it. So dispatch the
  Latest workflow only when `gh run list` shows no Release or Latest run
  queued, waiting or in progress, approve or reject a waiting Latest run
  before pushing a release tag, check after pushing a tag that its Release
  run is going (a cancelled one publishes nothing), and re-run a cancelled
  run (`gh run rerun <id>`). Operators get an image release only by pulling
  the image: the nodes' own upgrades replace only their binary. From ds.13
  a release publishes nothing until the tagged commit's newest Test run
  (from its push to main, or one run by hand) and its Build run from the
  push to main have succeeded: release.yml's `checks` job waits for both,
  and the release's approval is asked for only after that.
  `scripts/check-workflows.sh`, which the Build and Test workflows and the
  Latest workflow's `checks` job run, fails unless `.github/workflows`
  holds only build.yml, latest.yml, release.yml and test.yml, every action
  is pinned to a commit, release.yml keeps its tag trigger, empty default
  permissions, key check, release environment, that order of jobs and its
  forward-only move of `:latest`, latest.yml keeps its trigger by hand, run
  titles, empty default permissions, checks, approval, the values its jobs
  hand on and order of jobs, both stop a step at each refusal, only the
  `latest` jobs of the two write to the registry, each once, to move
  `:latest`, besides build.yml's push of `:<commit>`, only release.yml's
  publish job runs in the release environment and only latest.yml's
  `latest` job in the `latest` environment, `docker/release-images` keeps
  its lines, test.yml's test job runs every test: the library and
  binaries, the vendored crates' own tests and every target in `tests/`,
  and build.yml builds the image's node manager with `--locked` from the
  pinned darwin-client commit, once it has checked that the commit is on
  darwin-client's main, checks the binary, gives the image its marker and
  attests the image.
  A darwin-client change the image needs lands on darwin-client's main
  first, merged with its commits kept; the pin then names the commit as it
  is there. Both build.yml and release.yml build the node with exactly
  `cargo build --release --locked --bin ant-node`, and check it for test
  seams before packaging it.
- **Five crates are vendored**, each with a `VENDORED.md` saying what it is:
  `vendor/ant-protocol` is ant-protocol 6.0.0 with the changes its
  `VENDORED.md` lists, the price curve and the legacy curve still
  accepted, the functions that price a record by its size, and root
  payment proofs (tag `0x03`, settlement version 3); `vendor/webrtc` is webrtc
  0.14.0, whose `RTCDtlsTransport::stop()` cancels a DTLS handshake still
  in progress; `vendor/saorsa-core` is saorsa-core 0.30.0, which dials a
  verified direct address before a relay and checks a starting peer's peer
  ID; `vendor/saorsa-transport` is
  saorsa-transport 0.39.0, which answers a peer reconnecting after a relay
  closed; and `vendor/ant-listings` is darwin-listings 0.4.0 on ant-protocol
  6.0.0, unchanged otherwise:
  the envelope format, listings, their payment checks, the listings
  protocol and its change feeds. `[patch.crates-io]` puts the
  first four in place of the crates.io releases. `vendor/ant-listings`,
  `vendor/ant-protocol`, `vendor/saorsa-core` and `vendor/saorsa-transport`
  are workspace members, so their own tests run under this repository's
  `Cargo.lock` in the Test workflow (`cargo test --locked -p ant-listings`,
  `cargo test --locked --manifest-path vendor/ant-protocol/Cargo.toml`,
  `cargo test --locked -p saorsa-core --lib`, `cargo test --locked -p
  saorsa-transport --lib`), and the Build workflow checks the git objects
  of `vendor/ant-listings`, `vendor/saorsa-core` and
  `vendor/saorsa-transport` against their `VENDORED.md`.
- **Release builds link self_encryption** (GPL-3.0 with MaidSafe's linking
  exception), which upstream's don't: `vendor/ant-listings` reads the data
  maps in file envelopes with it. The exception lets the binary be
  distributed under its own licence; self_encryption stays under GPL-3.0.
  Release archives include `THIRD-PARTY-NOTICES.txt`, generated by
  `scripts/third_party_notices/` with the licences and notices of every
  crate in the build (self_encryption's in full), and the Rust standard
  library's `RUST-STD-COPYRIGHT.html`. The Docker image has them in
  `/usr/share/doc/storage-node/`, with the node manager's own, from
  darwin-client's generator, in `darwin-nodes/`, and a `NOTICE` saying what
  each program is and where its source is.
- **Rate limits**: browser (WebRTC Direct) sessions and requests are
  limited, and so are the replication requests nodes send each other: a
  node accepts only so many of each kind at once and turns the rest away.
  One IP address (or IPv6 /64) may open 12 new browser sessions at once,
  then 6 a minute (from ds.5; pinned by `tests/fork_pins.rs` and a test in
  `src/web_rtc.rs`).
  New connections over saorsa-core's rate per IP are only logged, and
  unpaid storage and quote requests aren't limited; see [Rate
  Limiting](#rate-limiting).
- **Neighbour sync is paged** (from ds.17). A node's hints for a neighbour,
  the keys it believes the neighbour should hold and the paid-list keys it
  should track, went in one message capped at 10 MiB and never split, about
  327,000 keys: a node with more could no longer build it, and its sync
  stopped. Between nodes of ds.17 and later, each side's hints go in pages of
  up to 256 KiB of keys (8,192), replica hints first, each page its own
  request and answer carrying the exchange's number and "page n of N", the
  next sent only once the last is answered, up to 256 pages a side, and one
  exchange at a time with each neighbour. Hints for a neighbour that come to
  more than one exchange carries (256 pages, or the 9 MiB of keys of a
  single message) go a window at a time: each exchange with that neighbour
  carries the next keys of each list, each list its share in proportion to
  its length, round and round, the node keeping one window as requester and
  another as responder, so two exchanges at once in both roles don't pass
  over each other's undelivered keys. The window moves
  on by the keys that arrived (the requester's on the pages the responder
  answered, the responder's on the pages the requester's later requests
  show arrived, and a single message's once it is answered or sent), so
  keys an exchange that ended part way didn't deliver go first in the next;
  after 3 exchanges in a row deliver none, the window moves on a few keys,
  so one stuck range can't hold it. A requester that gets a single answer of
  as many keys as a single message carries counts the neighbour as having
  more, not done. A side's pages
  announce every page its hints take, so the other side, having had the 256
  an exchange runs, knows more are to come. The responder builds its hints
  for the requester once, at the first page, from one snapshot of its
  routing table, keeps only the window it serves, and serves every page
  from them; what it holds for exchanges in progress comes to at most 64 MiB
  of keys, and one more exchange's (at most 256 pages) for each of its two
  workers, and is dropped after each exchange's last page, when its
  requester starts another, or once its requester stops asking. A requester
  takes at most 256 pages of 8,192 keys of a neighbour's answer in one
  exchange, however the neighbour cuts its pages, and holds at most 64 MiB
  of keys of answers across its exchanges in progress; past either it stops
  following the neighbour's pages, and the rest come in a later exchange. A page the responder can't take now,
  refused at admission (1 a peer, 8 in all, as before), left waiting
  15 seconds for a worker, or of an exchange whose hints it doesn't hold, is
  answered busy: the requester ends the exchange and syncs again in a later
  cycle. So is a single request refused at admission or left waiting 7.5
  seconds for a worker (half the requester's 15-second wait, so the answer
  reaches it while it waits), when the requester's agent names a release
  that reads pages (one falling back to a single message after an
  unanswered page); a requester of an older release gets no answer, as
  before, and its request is dropped only once it has waited 15 seconds. Pages go on the peer's connection without trust reporting, so
  silence, a timeout or an answer that doesn't decode never counts against
  the responder. A requester waits 30 seconds for each page, sync's own
  deadline, and an exchange runs at most 2 minutes in all
  (`NEIGHBOR_SYNC_EXCHANGE_DEADLINE`), so a slow neighbour can't hold a
  round, whose exchanges run one after another: past it the exchange
  stops, its window moving on by what was delivered. Only a complete
  exchange that carried all of the node's own hints puts the neighbour on
  the sync cooldown; one that ended part way, busy, failed or stopped, a
  single answer filled to the message from a neighbour of a paging release,
  or one that carried only a window of the node's own hints, leaves it to
  the next cycle. A record selected for erasure is named in no hint: it is
  left out when hints are built, and again as each page or single message
  goes out, since a responder's hints are held across an exchange's pages;
  repair proofs are recorded for the list sent. Repair proofs are recorded only for acknowledged delivery:
  the requester's for the pages the responder answered, the responder's once
  the requester's next request of the exchange shows the page arrived. The
  last page's keys get none from the exchange, so in a one-page exchange,
  today's usual one, the responder records none; it does where it hints the
  same keys as requester of its own exchanges with that neighbour, which
  neighbour selection doesn't promise for every pair. Accepted: fewer audits
  of such a pair, never a penalty for keys not known to have arrived; the
  mixed-version harness reports audits per exchange, so the drop is
  measured. A node
  bootstrapping counts a neighbour as done only once that neighbour's last
  announced page has arrived. A neighbour that answers its first page busy,
  or that another exchange holds, is tried again within the bootstrap sync,
  after 5, 10 and 20 seconds; one whose own last answer was still busy owes
  all its hints, and keeps bootstrap from draining until a later exchange
  delivers them or its record expires (110 seconds, as for a
  capacity-rejected source). One another exchange still held at its last
  try owes nothing here: that exchange accounts for it itself. A
  neighbour whose first page failed or timed out isn't known to be there,
  and is not waited for. A node pages to a peer whose user agent names
  ds.17 or later (`NEIGHBOR_SYNC_PAGES_FROM_RELEASE`), decided again for
  each exchange from the agent of the peer's connection. Any other peer, one
  that isn't connected or of unknown release among them, gets a single
  message, as before, which every release reads; sending it connects the
  peer, so its next exchange reads a fresh agent. So does a peer whose last
  exchange's first page got no answer because the send failed or the answer
  didn't decode, or timed out while its agent no longer names a paging
  release, so an agent left from a connection that has since ended pages it
  at most once. A first page that timed out while the agent still names a
  paging release is a slow peer that pages: it is paged again next cycle,
  not sent a single message that would count the same slowness against it.
  The Release workflow refuses a
  tag numbered below `NEIGHBOR_SYNC_PAGES_FROM_RELEASE` (a dotted tag,
  `+ds.17.1`, by its leading number; a tag with no number fails), or any earlier
  release tag at or past it without paged sync, and a unit test ties the
  constant to this tree's version. Scans of a node's keys, for hints and for
  the hourly rebuild of its storage commitment, compute close groups from one
  routing snapshot, off the async workers, instead of a routing-table lookup
  for every key. Tests: `tests/wire_format.rs` pins the two new messages'
  bytes, and `src/replication/protocol.rs` that a node of ds.15 refuses them
  whole; `tests/e2e/sync_pages.rs` runs paged exchanges between nodes: both
  lists over several pages from one scan, busy answers at admission and
  after a wait with the requester's trust in the responder unchanged (and a
  single request from a peer that reads pages, at admission), a
  page's repair proofs waiting for the requester's next page, paging chosen
  by the peer's agent, and nodes announcing ds.17 paging to each other.
- **Messages between nodes keep their bytes.** `tests/wire_format.rs` pins
  the bytes of every replication message, and of every variant of the
  replies, as ds.15 writes them, and fails when a message or a reply gains
  a variant without a sample of its own. The payment proofs inside fresh
  offers and paid notices are opaque bytes there; `tests/fork_pins.rs` pins
  them as encoded, with the quotes inside them and each quote's hash, which
  every node reads the vault by. A release that changes messages
  between nodes appends a new message type to `ReplicationMessageBody` and
  sends it only to a peer known to read it: one that has sent that type
  itself, or whose user agent names a release that reads it (an unknown
  agent counts as old). It never adds a field to an existing message,
  except one appended at the very end of a reply and read so that a reply
  without it decodes as before, with a test each way
  (`VerificationResponse::paid_classes`), nor a variant to a reply older
  nodes receive; never counts silence, a decode
  failure or a timeout on a new message type against a peer; and answers an
  older requester within its 15 seconds.
  `scripts/test_mixed_versions.py` runs this tree's nodes and the previous
  release's on one local network, each joining a network of the other, with
  paid uploads between, and fails on a message that didn't decode; on
  penalties, for any pair of roles and reason, more than 10 above the
  highest count in two runs of the previous release alone (the spread
  measured between such runs); on more than 3 penalties for a failure
  reason those runs never charged a role with; on a message family that
  stopped reaching nodes; or, of neighbour sync, on a node paging its hints
  to a node of the previous release, this tree's nodes not paging to each
  other, no single message from them to the previous release's nodes, or a
  requester charging its responder during an exchange the responder
  answered busy. In every run but the all-old and full ones, this tree's
  nodes put two keys on a sync page, and, until the release that reads pages
  is cut, announce that release in their user agent. With `--paged` it adds
  a run of this tree's nodes alone, their incumbents admitting one sync
  request at once, which must show both hint lists going over more than one
  page each way, each responder's hints built once per exchange, pages
  served in order, and pages answered busy, with no penalty for them; it is
  measured against the previous release's runs for new failure reasons only.
  With `--rollback` it adds a run in which one of this tree's nodes is
  started again on the previous release's binary with its data folder, then
  on this tree's again: while it ran the previous release, this tree's nodes
  must send it a single message and no page it answered, at most one page
  each left unanswered over the connection its earlier process left; once it
  came back, a page to it, answered. Run it before a node release's canary.
  Its report and summary.json list every count measured against those runs,
  with the excess over them and the limit, within the limit or not.
  The Test workflow tests what fails a run, on made-up results
  (`scripts/test_mixed_versions_verdicts.py`).
  Builds with the `test-utils` feature, which the harness uses, have test
  seams (`src/test_seams.rs`), such as one that makes a node's disk read as
  full, and four for paged sync: the page size, the release from which a
  node pages, the release a node announces in its user agent, and the sync
  requests a node admits at once; the Build workflow checks that the image's
  node has none, and the Release workflow that the node releases install has
  none, before it is packaged and signed.

---

## Table of Contents

1. [The Quantum Threat](#the-quantum-threat)
2. [Key Advantages Over Legacy ant-node](#key-advantages-over-legacy-ant-node)
3. [Post-Quantum Cryptography](#post-quantum-cryptography)
4. [NAT Traversal](#nat-traversal)
5. [Network Hardening](#network-hardening)
6. [Dual IPv4/IPv6 DHT](#dual-ipv4ipv6-dht)
7. [Migration from Legacy ant-node](#migration-from-legacy-ant-node)
8. [Development Status](#development-status)
9. [Auto-Upgrade System](#auto-upgrade-system)
10. [Running as a Service](#running-as-a-service)
11. [Architecture](#architecture)
12. [Quick Start](#quick-start)
13. [CLI Reference](#cli-reference)
14. [Configuration](#configuration)
15. [Security Considerations](#security-considerations)
16. [Related Projects](#related-projects)

---

## The Quantum Threat

### Harvest Now, Decrypt Later (HNDL)

Nation-state actors and sophisticated adversaries are already collecting encrypted network traffic today. When cryptographically relevant quantum computers (CRQCs) become available, they will decrypt this harvested data. This is known as the **Harvest Now, Decrypt Later (HNDL)** attack.

**Timeline:**
- NIST estimates CRQCs capable of breaking RSA-2048 and ECC in **10-15 years**
- Some researchers suggest it could be sooner
- Data stored today on decentralized networks must remain secure for **decades**

### Why Classical Cryptography Fails

| Algorithm | Type | Quantum Attack | Time to Break |
|-----------|------|----------------|---------------|
| RSA-2048 | Asymmetric | Shor's Algorithm | Hours |
| ECDSA/Ed25519 | Signatures | Shor's Algorithm | Hours |
| X25519/ECDH | Key Exchange | Shor's Algorithm | Hours |
| AES-256 | Symmetric | Grover's Algorithm | Still secure* |

*Symmetric algorithms remain secure with sufficient key sizes (256-bit), but key exchange and signatures are completely broken.

### The Legacy Network Risk

Legacy ant-node uses:
- **BLS signatures** - Quantum vulnerable (elliptic curve based)
- **Ed25519 signatures** - Quantum vulnerable (elliptic curve based)
- **X25519 key exchange** - Quantum vulnerable (elliptic curve based)

Even though self-encrypted data on the legacy network is secure, the legacy network has metadata (signatures, encrypted keys) that will be compromised by quantum computers. **The time to act is now.**

---

## Key Advantages Over Legacy ant-node

| Feature | Legacy ant-node | ant-node |
|---------|----------|-------------|
| **Digital Signatures** | BLS/Ed25519 (quantum-vulnerable) | ML-DSA-65 (FIPS 204, quantum-proof) |
| **Key Exchange** | X25519 (quantum-vulnerable) | ML-KEM-768 (FIPS 203, quantum-proof) |
| **NAT Traversal** | None (requires port forwarding) | Native QUIC traversal (100% success, no STUN/ICE) |
| **DHT Architecture** | IPv4-only | Dual IPv4/IPv6 with separate close groups |
| **Sybil Resistance** | Basic per-IP limits | Multi-layer: subnet, ASN, geographic, node age |
| **Node Limiting** | None | Prevents large actors spinning up millions of nodes |
| **Trust System** | Manual metrics | EigenTrust++ with data integrity & replica health |
| **Geographic Routing** | None | 7-region distribution (no entity holds multiple copies) |
| **Eclipse Protection** | Limited | Diversity scoring, ASN limits, detection algorithms |
| **Auto-Upgrade** | Manual | Staged rollout of signed releases (this fork: Linux x86_64 only) |
| **Rate Limiting** | Basic | Browser sessions and requests, and replication requests between nodes; new connections per IP are only logged (see [Rate Limiting](#rate-limiting)) |
| **Node Identity** | Ed25519 pubkey (unused, never signs data) | ML-DSA-65 pubkey (actively signs all operations) |
| **Legacy Data** | N/A | Full support for classical encrypted data |

The Sybil resistance, node limiting, geographic routing and eclipse
protection rows are upstream's design. What this code applies is in
[Routing-Table Admission](#routing-table-admission).

---

## Post-Quantum Cryptography

ant-node implements **pure post-quantum cryptography** with no hybrid fallbacks. All algorithms are NIST FIPS-approved standards.

### ML-DSA-65 (FIPS 204) - Digital Signatures

- **Security Level**: 128-bit quantum security (NIST Level 2)
- **Public Key Size**: 1,952 bytes
- **Signature Size**: 3,309 bytes
- **Use Cases**: Node identity, message authentication, upgrade verification

ML-DSA (Module-Lattice Digital Signature Algorithm), formerly known as CRYSTALS-Dilithium, is based on the hardness of lattice problems that remain intractable for quantum computers.

### ML-KEM-768 (FIPS 203) - Key Encapsulation

- **Security Level**: 128-bit quantum security (NIST Level 2)
- **Public Key Size**: 1,184 bytes
- **Ciphertext Size**: 1,088 bytes
- **Shared Secret**: 32 bytes
- **Use Cases**: Secure key exchange, encrypted communications

ML-KEM (Module-Lattice Key Encapsulation Mechanism), formerly CRYSTALS-Kyber, provides secure key exchange resistant to both classical and quantum attacks.

### ChaCha20-Poly1305 - Symmetric Encryption

- **Security Level**: 256-bit (quantum-resistant with Grover consideration)
- **Use Cases**: Data encryption, authenticated encryption

Symmetric algorithms remain quantum-resistant at sufficient key sizes. ChaCha20-Poly1305 provides high-performance authenticated encryption.

### No Hybrid Mode

Unlike some transitional implementations, ant-node uses **pure post-quantum cryptography**:

- No Ed25519 fallback
- No X25519 hybrid key exchange
- No classical signature chains

This ensures maximum security and eliminates the complexity of dual-algorithm systems.

### Backward Compatibility

saorsa-core fully supports **legacy classical encrypted data**:

- **Existing Data**: AES-256-GCM-SIV encrypted content from legacy ant-node remains readable
- **New Signatures**: All new signatures use ML-DSA-65 (quantum-proof)
- **New Key Exchange**: All new key exchanges use ML-KEM-768 (quantum-proof)
- **Gradual Migration**: Network can operate with mixed classical/quantum-proof data

This allows seamless migration without data loss while ensuring all new data is quantum-secure.

---

## NAT Traversal

### Everyone Can Run a Node

One of the most significant advantages of ant-node is **full native QUIC NAT traversal**. Unlike legacy ant-node, which requires manual port forwarding, saorsa-core implements NAT traversal directly within the QUIC protocol itself - **no ICE, no STUN, no external protocols**.

> **100% Success Rate**: In our testing, we have successfully traversed 100% of network connections using native QUIC NAT traversal.

### The Legacy ant-node Limitation

Legacy ant-node has **no native NAT traversal**:
- Requires manual router configuration or UPnP
- Excludes users behind carrier-grade NAT (CGNAT)
- Excludes most mobile and residential users
- Limits network participation to technically savvy operators

### Native QUIC NAT Traversal

Based on **draft-seemann-quic-nat-traversal-02** (Marten Seemann & Eric Kinnear, Apple Inc.), saorsa-core implements NAT traversal as a pure QUIC protocol extension.

**Why Not ICE/STUN?**

| Aspect | ICE/STUN | Native QUIC (Darwin) |
|--------|----------|----------------------|
| **External Dependencies** | Requires STUN/TURN servers | None - 100% within QUIC |
| **Protocol Complexity** | Separate signaling (SDP) | QUIC frames only |
| **Path Validation** | ICE connectivity checks | Native QUIC PATH_CHALLENGE |
| **Connection Migration** | Separate step after ICE | Automatic QUIC feature |
| **Amplification Protection** | STUN fingerprints | QUIC rate limits |

**Three Custom QUIC Frames:**

1. **ADD_ADDRESS** - Server advertises candidate addresses to peer
2. **PUNCH_ME_NOW** - Coordinates simultaneous hole punching
3. **REMOVE_ADDRESS** - Removes stale address candidates

### How It Works

```
1. Node starts -> enumerates local interfaces and addresses
2. Peers exchange addresses via ADD_ADDRESS frames
3. Client sends PUNCH_ME_NOW to coordinate timing
4. Both peers simultaneously send QUIC PATH_CHALLENGE packets
5. NAT bindings created -> PATH_RESPONSE packets received
6. QUIC connection migrates to direct path automatically
7. Application data flows directly (no relay needed)
```

**Key Innovation**: Uses QUIC's existing path validation mechanism (RFC 9000 Section 8.2) as the actual NAT traversal technique, eliminating external protocol dependencies entirely.

### Benefits

- **Universal Participation**: Anyone can run a node, regardless of network configuration
- **No Port Forwarding**: Works automatically on any network
- **No External Servers**: No STUN/TURN infrastructure required
- **CGNAT Support**: Works on mobile networks and carrier-grade NAT
- **Zero Configuration**: Just start the node - NAT traversal is automatic
- **Increased Decentralization**: More participants = more resilient network

This ensures that **everyone can contribute to the network**, democratizing participation beyond those with favorable network configurations or technical expertise.

---

## Network Hardening

> **Upstream's design, mostly not in this code.** Of what follows,
> saorsa-core applies only IP limits in each node's routing table and
> trust-based replacement, as described in [Routing-Table
> Admission](#routing-table-admission). Node IDs are not bound to IP
> addresses, and there are no ASN, VPN, node-age, resource-proof or
> geographic checks.

### Multi-Layer Sybil Resistance

Sybil attacks involve creating many fake identities to gain disproportionate influence. ant-node implements defense-in-depth:

#### Layer 1: IPv6 Node Identity Binding

```
NodeID = SHA256(IPv6_Address || PublicKey || Salt)
```

Each node's identity is cryptographically bound to its IPv6 address, making identity spoofing detectable.

#### Layer 2: Subnet Limits

Prevents concentration of nodes in single networks:

| Scope | Maximum Nodes |
|-------|---------------|
| Per /64 subnet | 1 |
| Per /48 subnet | 3 |
| Per /32 subnet | 10 |
| Per ASN | 20 |

VPN and hosting providers have **halved limits** to prevent abuse.

#### Layer 3: Node Age & Preference

The network **actively prefers older, more proven nodes**. This creates a natural barrier against attackers who would need to maintain nodes for extended periods before gaining significant influence.

| Status | Age Requirement | Trust Weight | Capabilities |
|--------|-----------------|--------------|--------------|
| **New** | 0-24 hours | 0.25x | Limited routing, no close group membership |
| **Young** | 1-7 days | 0.5x | Standard routing, limited replication |
| **Established** | 7-30 days | 1.0x | Full participation, all operations |
| **Veteran** | 30+ days | 1.5x | Trusted bootstrap, priority in close groups |

**Why Node Age Matters:**
- **Attack Cost**: Attackers must invest months to gain meaningful network influence
- **Proven Reliability**: Older nodes have demonstrated consistent uptime
- **Historical Trust**: Long-running nodes have accumulated positive EigenTrust scores
- **Priority Routing**: Veteran nodes receive routing preference, improving reliability

#### Layer 4: Node Limiting

Prevents **large actors from spinning up millions of nodes at once**:

- **Rate-limited Registration**: New nodes must wait before full participation
- **Resource Proof**: Nodes must demonstrate actual storage/bandwidth capacity
- **Progressive Trust**: Influence grows slowly with proven good behavior
- **Suspicious Pattern Detection**: Rapid node deployment triggers investigation

This makes **hostile takeover economically infeasible** - an attacker would need to:
1. Acquire millions of unique IP addresses across diverse subnets and ASNs
2. Maintain nodes for months to accumulate trust
3. Provide actual storage and bandwidth resources
4. Avoid triggering pattern detection algorithms

#### Layer 5: Geographic Distribution

Ensures close groups aren't dominated by nodes in single datacenters or regions.

### EigenTrust++ Reputation System

Automated reputation scoring based on observable behavior. This is a **foundational system** that we continue to build upon with additional integrity checks.

**Core Scoring Factors:**
- **Response Rate**: Percentage of valid responses to requests
- **Uptime**: Time node has been continuously available
- **Storage Reliability**: Successful data retrievals
- **Bandwidth Contribution**: Network throughput provided

**Advanced Integrity Checks (Building on EigenTrust):**
- **Data Integrity Verification**: Periodic challenges to verify nodes actually store the data they claim
- **Replica Health Monitoring**: Continuous verification that replicas are valid and accessible
- **Proof of Storage**: Cryptographic proofs that data exists without retrieving entire content
- **Cross-Node Validation**: Nodes verify each other's claims through random sampling

**Key Features:**
- **Time Decay**: Trust decays at 0.99x per hour (recent behavior matters more)
- **Pre-trusted Bootstrap**: Initial nodes have verified trust scores
- **Automatic Removal**: Nodes below threshold are automatically excluded
- **Convergence**: Iterative algorithm converges to stable trust values
- **Extensible Framework**: New verification methods can be added as the network evolves

**Trust Score Impact:**
| Trust Level | Multiplier | Effect |
|-------------|------------|--------|
| Very Low | 0.1x | Excluded from routing, data migrated away |
| Low | 0.5x | Reduced routing priority, monitored |
| Normal | 1.0x | Standard participation |
| High | 1.5x | Preferred for routing and storage |
| Very High | 2.0x | Priority close group membership, bootstrap eligible |

The EigenTrust++ system provides the foundation for **continuous network health monitoring**, ensuring that bad actors are detected and isolated before they can cause harm.

### Geographic Routing

7-region latency-aware distribution ensures **no single entity can hold more than one copy of any piece of data**:

1. **North America**
2. **South America**
3. **Europe**
4. **Africa**
5. **Asia Pacific**
6. **Middle East**
7. **Oceania**

**Data Distribution Rules:**
- Close groups are constructed with **geographic diversity requirements**
- Each replica of data is stored in a **different geographic region** where possible
- Nodes from the same ASN/organization cannot hold multiple replicas of the same data
- XorName-based addressing combined with geographic constraints ensures distribution

**Why This Matters:**
- **No Single Point of Failure**: Data survives regional outages or censorship
- **No Entity Concentration**: Even large operators cannot hold multiple copies
- **Regulatory Resilience**: Data exists across multiple legal jurisdictions
- **Attack Resistance**: Compromising data requires attacking nodes worldwide

**Benefits:**
- Prevents datacenter concentration in close groups
- Optimizes latency for data retrieval (nearest geographic replica)
- Ensures regulatory diversity (no single jurisdiction dominance)
- Makes coordinated data destruction practically impossible

---

## Dual IPv4/IPv6 DHT

ant-node implements a novel dual-stack DHT architecture that maximizes network connectivity.

### Separate Close Groups

Each XorName has **two** close groups:
- IPv4 close group (K=20 closest IPv4 nodes)
- IPv6 close group (K=20 closest IPv6 nodes)

### Cross-Replication

Data is replicated to **both** close groups:
- IPv4-only nodes can always retrieve IPv4-stored data
- IPv6-only nodes can always retrieve IPv6-stored data
- Dual-stack nodes can retrieve from either

### Happy Eyeballs (RFC 8305)

For connections, ant-node implements Happy Eyeballs:
1. Attempt IPv6 connection first
2. Start IPv4 connection after short delay
3. Use whichever completes first
4. Cache successful connection type for peer

### Benefits

- **Maximum Connectivity**: Works on IPv4-only, IPv6-only, or dual-stack networks
- **Future-Proof**: Ready for IPv6-only internet segments
- **Resilient**: Network partition in one IP version doesn't affect the other

---

## Migration from Legacy ant-node

> **Not in this code.** This section is upstream's design for moving data
> from upstream's legacy network. Neither upstream v0.23.0 nor this fork has
> the migration tool: there is no `--migrate-ant-data` flag, no `[migration]`
> config section and no legacy-network payment check. It does not apply to
> Darwin, which has no legacy network.

### Payment Model

Every new record is paid for on chain. In Darwin that is DARWIN on Robinhood
Chain (see [What differs in this fork](#what-differs-in-this-fork)).

Verification:
1. **LRU Cache**: Fast lookup of recently verified XorNames
2. **EVM Verification**: Verify on-chain payment for new data

### CRDT Data: The Identity Challenge

Mutable data types (Scratchpad, Pointer, GraphEntry) present a **fundamental challenge** for migration because they are owner-indexed and require valid signatures.

#### Why CRDT Data Cannot Be Directly Migrated

**ant-nodes are pure post-quantum** - they only understand ML-DSA-65 signatures:

```
User: "Here's my Scratchpad update, signed with Ed25519"
ant-node: "Invalid signature - rejected"
```

This is by design. Adding classical crypto verification would:
- Increase attack surface
- Defeat the purpose of quantum-proof security
- Create complexity that could introduce vulnerabilities

#### The Two-Network Reality

```
+---------------------------------------------------------------------+
|                     TWO SEPARATE NETWORKS                            |
+--------------------------------+------------------------------------+
|      LEGACY NETWORK            |         DARWIN NETWORK             |
|      (Classical Crypto)        |         (Quantum Crypto)           |
+--------------------------------+------------------------------------+
|  Nodes: legacy ant-node        |  Nodes: ant-node                   |
|  Signatures: Ed25519/BLS       |  Signatures: ML-DSA-65 ONLY        |
|  Key Exchange: X25519          |  Key Exchange: ML-KEM-768          |
|                                |                                    |
|  Scratchpad address:           |  Scratchpad address:               |
|  hash("scratchpad:" ||         |  hash("scratchpad:" ||             |
|       Ed25519_pubkey)          |       ML-DSA_65_pubkey)            |
|           |                    |           |                        |
|    0x7a3f...                   |    0xb2c8...                       |
|                                |                                    |
|  DIFFERENT ADDRESSES - SAME USER, DIFFERENT IDENTITY                |
+--------------------------------+------------------------------------+
```

#### What This Means for Users

| Data Type | Legacy -> Darwin | Notes |
|-----------|-------------------|-------|
| **Chunk** | Migratable | Content-addressed, no signature needed |
| **Scratchpad** | New identity | Different address on PQ network |
| **Pointer** | New identity | Different address on PQ network |
| **GraphEntry** | New identity | Different address on PQ network |

**Users don't "migrate" their CRDT data - they establish a new quantum-safe identity on the Darwin network.**

#### The HybridClient Architecture

The HybridClient connects to **both networks simultaneously**:

```rust
// HybridClient talks to TWO different networks
let hybrid = HybridClient::new(config)?;

// Read from the legacy network (via legacy ant-node peers)
let legacy_data = hybrid.legacy().get_scratchpad(&ed25519_owner).await?;

// Write to the Darwin network (via ant-node peers)
let new_scratchpad = hybrid.quantum().put_scratchpad(
    &mldsa_keypair,
    content_type,
    legacy_data.payload().to_vec(),
).await?;

// Note: These have DIFFERENT addresses!
// legacy_data.address() != new_scratchpad.address()
```

#### Migration Strategies for CRDT Data

**Strategy 1: Data Snapshot + New Identity**
```
1. Read final state from the legacy network (LegacyClient)
2. Generate new ML-DSA-65 keypair (new identity)
3. Create equivalent Scratchpad on PQ network (QuantumClient)
4. Update applications to use new address
5. Old legacy data becomes a read-only archive
```

**Strategy 2: Identity Registry**
```
1. Create a public "migration registry" on PQ network
2. Users register: Ed25519_pubkey_hash -> ML-DSA_pubkey_hash
3. Applications can resolve old addresses to new ones
4. Provides continuity for social/reputation systems
```

**Strategy 3: Parallel Operation (Transition Period)**
```
1. The legacy network continues running for existing CRDT data
2. Users gradually create new identities on PQ network
3. Applications support both networks during transition
4. Eventually deprecate legacy access
```

#### Chunk Migration: The Easy Case

Chunks are content-addressed and immutable - they can be directly migrated:

```rust
// Chunks have the SAME address on both networks
let chunk = hybrid.legacy().get_chunk(&xorname).await?;
hybrid.quantum().store_chunk(chunk.data()).await?;

// Address is hash(content) - identical on both networks
```

#### Security Implications

| Aspect | Legacy network | Darwin |
|--------|-------------------|--------------|
| **Signatures** | Ed25519 | ML-DSA-65 |
| **Quantum Safe** | Vulnerable | Protected |
| **CRDT Updates** | Via legacy network only | Via Darwin only |
| **Identity** | Ed25519 pubkey | ML-DSA-65 pubkey |

**Critical**: Users cannot update their legacy CRDT data through PQ ant-nodes. To update legacy data, they must connect to the legacy network directly (which continues to run legacy ant-nodes).

#### Long-Term Vision

```
Phase 1 (Now):     Both networks operate, HybridClient bridges them
Phase 2 (Transition): Users migrate to PQ identities, legacy read-only
Phase 3 (Future):  Legacy deprecated, PQ network is the primary network
```

The goal is not to maintain classical crypto forever, but to provide a **clean migration path** where users can:
1. Access their existing data (read-only eventually)
2. Establish new quantum-safe identities
3. Transition at their own pace

---

## Development Status

### Current Implementation Status

| Component | Status | Description |
|-----------|--------|-------------|
| **Core Library** | Complete | Full node implementation with client APIs |
| **Data Types** | Complete | Chunk, Scratchpad, Pointer, GraphEntry |
| **Payment Verification** | Complete | EVM verification + LRU cache |
| **Auto-Upgrade** | Complete | ML-DSA-65 signature verification; this fork releases Linux x86_64 only |
| **E2E Test Infrastructure** | Complete | Real P2P testnet with 25+ nodes |

### Test Coverage

Run `cargo test --features test-utils` (the EVM tests need Foundry's
`anvil`). The library alone has about 1,400 tests. CI runs the suite on
every push to main, weekly and by hand (`.github/workflows/test.yml`), and
weekly, or by hand when asked, `scripts/test_e2e_listings.sh` against
darwin-client. Every file under `tests/` is listed in a census
(`every_test_file_is_reviewed` in `tests/fork_pins.rs`), with the upstream
test files this fork removed and where their checks live now, so a merge
can't add a test file or bring a removed one back unreviewed.

### Data Types Supported

| Type | Size Limit | Addressing | Mutability | Use Cases |
|------|------------|------------|------------|-----------|
| **Chunk** | 4 MB | Content-addressed (SHA256) | Immutable | Files, documents, media |
| **Scratchpad** | 4 MB | Owner public key | Mutable (CRDT counter) | User profiles, settings |
| **Pointer** | 32 bytes | Owner public key | Mutable (counter) | Mutable references, DNS-like |
| **GraphEntry** | 100 KB | Content + owner + parents | Immutable | Version control, social feeds |

### Migration Capability

None in this code: there is no `src/migration`, and `src/client/` only
re-exports the shared protocol types from `ant_protocol` (the client is
[darwin-client](https://github.com/Project-DSpace/darwin-client)). Payment
verification (`src/payment/`) checks the LRU cache, then the payment on chain.

### E2E Test Infrastructure

The test infrastructure spawns real P2P networks for integration testing:

```rust
// Spawn a 25-node testnet
let harness = TestHarness::setup().await?;

// Store and retrieve data across nodes
let chunk_addr = harness.node(5).store_chunk(&data).await?;
let retrieved = harness.node(20).get_chunk(&chunk_addr).await?;

// With EVM payment verification
let harness = TestHarness::setup_with_evm().await?;
assert!(harness.anvil().is_healthy().await);
```

For the direct-browser testnet, where every node exposes WebRTC Direct and a
default immutable file is published at startup, see
[Browser-enabled local testnet](docs/WEBRTC_DIRECT_TESTNET.md).

### Roadmap

| Phase | Target | Status |
|-------|--------|--------|
| **Phase 1** | Core implementation | Complete |
| **Phase 2** | E2E test infrastructure | Complete |
| **Phase 3** | Darwin production network | Running since 2026-10-06 |

---

## Auto-Upgrade System

ant-node automatically stays up-to-date with secure, verified upgrades. Upstream releases for Windows, macOS and Linux; this fork releases **Linux x86_64 only** (`ant-node-cli-linux-x64`), so nodes on other platforms don't upgrade themselves. Nodes read the releases of `Project-DSpace/darwin-node` without credentials.

### Cross-Platform Support (upstream)

| Platform | Architecture | Binary |
|----------|--------------|--------|
| **Linux** | x86_64, aarch64 | `ant-node-linux-*` |
| **macOS** | x86_64, aarch64 (Apple Silicon) | `ant-node-darwin-*` |
| **Windows** | x86_64 | `ant-node-windows-*.exe` |

The auto-upgrade system automatically detects the current platform and downloads the correct binary.

### How It Works

1. **Monitor**: Periodically check GitHub releases for new versions
2. **Download**: Fetch the correct binary for the current platform
3. **Verify**: Validate ML-DSA-65 signature against embedded public key
4. **Stage**: Download completes before any changes are made
5. **Apply**: Replace current binary and restart
6. **Rollback**: Automatic rollback if new version fails health checks

### Network-Safe Staged Rollout

To prevent **network collapse** from simultaneous upgrades, ant-node implements **randomized staged rollout**:

**How Staged Rollout Works:**
- Each node adds a **random delay** (0-24 hours) before applying upgrades
- Delay is deterministically derived from node ID (consistent but distributed)
- In this fork the delay counts from the release's publication, by GitHub's
  clock (the `Date` of its answer), so a node that restarts while waiting
  keeps its time; a release without a publication time, or with one in the
  future, counts from when the node first sees it. A node's first check
  comes 1 to 5 minutes after it starts, then one every check interval.
- Critical security updates can override with shorter delay windows
- Network maintains minimum online node threshold during rollout

**Why This Matters:**
- **No Mass Restart**: Nodes don't all restart simultaneously
- **Network Continuity**: DHT maintains routing capability throughout upgrade
- **Data Availability**: Close groups retain quorum during transition
- **Rollback Safety**: Problems detected early before full network deployment

```
Upgrade Timeline (example):
Hour 0:  Release published
Hour 1:  ~4% of nodes upgrade (random delay 0-1h)
Hour 6:  ~25% of nodes upgraded
Hour 12: ~50% of nodes upgraded
Hour 24: ~100% of nodes upgraded
```

### Security Guarantees

**Embedded Public Key:**
The ML-DSA-65 verification key is compiled into the binary at build time. It cannot be changed by:
- Configuration files
- Environment variables
- Network messages
- Remote commands

The only way to change the signing key is a manual upgrade with a new binary.

**Signature Verification:**
- Every release is signed with the project's ML-DSA-65 private key
- Signature size: 3,309 bytes
- Failed verification = upgrade rejected
- Tampered binaries cannot be installed

### Unattended Operation

ant-node is designed for **true unattended operation**:

- **Zero Intervention**: Nodes upgrade themselves without human action
- **Self-Healing**: Failed upgrades automatically rollback
- **Health Monitoring**: Post-upgrade health checks verify functionality
- **Notification**: Optional alerts for upgrade events (success/failure)

This enables node operators to deploy and forget, knowing their nodes will stay current and secure.

### Release Channels

| Channel | Description | Rollout Speed |
|---------|-------------|---------------|
| **stable** | Production releases, thoroughly tested | 24-hour staged |
| **beta** | Pre-release versions for early testing | 6-hour staged |

```bash
# Use stable channel (default)
ant-node --upgrade-channel stable

# Use beta channel for testing
ant-node --upgrade-channel beta
```

### Configuration

```toml
[upgrade]
channel = "stable"
check_interval_hours = 1
github_repo = "Project-DSpace/darwin-node"
stop_on_upgrade = false  # Set true when running under a service manager
# staged_rollout_hours = 24  # For staged rollout
```

---

## Running as a Service

For production deployments, run ant-node under a service manager so it restarts automatically after upgrades.

In Darwin, use the Docker image ([docker/README.md](docker/README.md)) instead. If you run the binary under a service manager anyway, add the settings from [Join the Network](#join-the-network) to the command line, since the examples below would start a node with no peers that checks payments on Arbitrum One. This fork releases Linux x86_64 only, so the macOS and Windows examples apply to builds from source.

### systemd (Linux)

Create a service file at `/etc/systemd/system/ant-node.service`:

```ini
[Unit]
Description=Darwin Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/ant-node --stop-on-upgrade
Restart=always
RestartSec=5s

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ant-node
```

Key settings:
- `--stop-on-upgrade` tells the node to exit cleanly after applying an upgrade
- `Restart=always` ensures systemd restarts the node after the upgrade exit

### launchd (macOS)

Create a plist at `~/Library/LaunchAgents/com.autonomi.node.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.autonomi.node</string>
    <key>ProgramArguments</key>
    <array>
        <string>/usr/local/bin/ant-node</string>
        <string>--stop-on-upgrade</string>
    </array>
    <key>KeepAlive</key>
    <true/>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
```

```bash
launchctl load ~/Library/LaunchAgents/com.autonomi.node.plist
```

### Windows Service

Use [WinSW](https://github.com/winsw/winsw) or [NSSM](https://nssm.cc/) to wrap ant-node as a Windows service.

With WinSW, create `ant-node-service.xml`:

```xml
<service>
  <id>ant-node</id>
  <name>Darwin Node</name>
  <executable>C:\ant-node\ant-node.exe</executable>
  <arguments>--stop-on-upgrade</arguments>
  <onfailure action="restart" delay="5 sec"/>
</service>
```

The node exits with code 100 on upgrade, which WinSW treats as a failure and restarts.

### Standalone Mode (No Service Manager)

Without `--stop-on-upgrade`, the node spawns the upgraded binary as a new process before exiting. This is the default behavior and requires no service manager.

---

## Architecture

ant-node follows a **thin wrapper** design philosophy, adding minimal code on top of saorsa-core.

### Component Responsibilities

| Component | Provider | Description |
|-----------|----------|-------------|
| **P2P Networking** | saorsa-core | QUIC transport, connection management |
| **DHT Routing** | saorsa-core | Trust-weighted Kademlia |
| **Reputation** | saorsa-core | EigenTrust++ engine |
| **Security** | saorsa-core | Rate limiting, blacklisting, diversity scoring |
| **Content Storage** | saorsa-core | Local chunk storage |
| **Replication** | saorsa-core | Data redundancy management |
| **Auto-Upgrade** | ant-node | Binary update system |
| **Migration** | ant-node | Legacy ant-node data import |
| **CLI** | ant-node | User interface |

### Code Size

ant-node adds approximately **1,000 lines** of new code:
- Easy to audit
- Minimal attack surface
- Clear separation of concerns

### Dependency Chain

```
ant-node
    +-- saorsa-core
            +-- saorsa-pqc (ML-DSA, ML-KEM)
```

---

## Quick Start

### Prerequisites

- Rust 1.95+ (for building from source)
- Linux, macOS, or Windows

### Build from Source

```bash
# Clone the repository
git clone https://github.com/Project-DSpace/darwin-node
cd darwin-node

# Build release binary
cargo build --release

# Binary location
./target/release/ant-node --version
```

### Run with Defaults

```bash
# Start node with default settings
./target/release/ant-node
```

### Join the Network

The binary has Darwin's starting peers built in ([Starting Peers](#starting-peers)),
and uses them once it has Darwin's payment settings on Robinhood Chain (it
otherwise checks payments on Arbitrum One). Set a fixed `--port` as well: the
default, 0, picks a random port, which a node behind a router can't have
forwarded (UDP):

```bash
./target/release/ant-node \
    --rewards-address 0xYOUR_WALLET_ADDRESS \
    --port 10000 \
    --ipv4-only \
    --evm-rpc-url https://rpc.mainnet.chain.robinhood.com \
    --evm-payment-token 0x511f76A3De41F000EC11EA4fD212fb3587c6cef3 \
    --evm-payment-vault 0xE0f627986c0438De0E314B644f3C8aA21D3f4f6B
```

To dial peers of your choice first, add them with `--bootstrap`, for example
`--bootstrap "169.58.220.66:10000"`.

The Docker image does all of this for you ([docker/README.md](docker/README.md)).

### Full Configuration

```bash
./target/release/ant-node \
    --root-dir ~/.ant-node \
    --port 12000 \
    --upgrade-channel stable \
    --enable-logging \
    --log-level info
```

---

## CLI Reference

```
ant-node [OPTIONS]

Options:
    --root-dir <PATH>
        Node data directory
        [default: ~/.ant-node]

    --port <PORT>
        Listening port (0 for automatic selection)
        [default: 0]

    --ipv4-only
        Force IPv4-only mode (disable dual-stack).
        Use on hosts without working IPv6.

    --relay-serving <BOOL>
        Serve MASQUE relay sessions for other peers: true or false
        [default: true]

    --bootstrap <ADDR>
        Bootstrap peer socket addresses (can be specified multiple times)
        Example: 1.2.3.4:10000

    --builtin-bootstrap <BOOL>
        Add the starting peers built into the binary, on the production
        network only: true or false
        [default: true]

    --upgrade-channel <CHANNEL>
        Release channel: stable, beta
        [default: stable]

    --network-mode <MODE>
        production, testnet or development
        [default: production]

    --rewards-address <ADDRESS>
        Wallet that receives storage fees

    --evm-rpc-url <URL>, --evm-payment-token <ADDRESS>, --evm-payment-vault <ADDRESS>
        Custom EVM network; all three together replace --evm-network
        (default: arbitrum-one). Darwin: Robinhood Chain, DARWIN token and vault

    --evm-payment-vault-deployment-block <BLOCK>
        The block the custom network's vault was deployed in; listings showing
        an earlier one are never taken. Without it, a node paid in DARWIN
        through its vault takes 81897121, when that vault was deployed

    --evm-root-vault <ADDRESS>
        The custom network's root vault, which records waves of root payments.
        Without it, a node paid in DARWIN through its vault takes
        0xf6675722f443132b045857546E57e35360Bb03b9; other networks refuse
        root proofs

    --enable-logging
        Turn on log output; the other --log-* options need it

    --log-level <LEVEL>
        Log verbosity: trace, debug, info, warn, error
        [default: info]

    -h, --help
        Print help information

    -V, --version
        Print version information
```

Run `ant-node --help` for the full list.

---

## Configuration

Configuration sources (highest to lowest priority):

1. **Command-line arguments** (e.g., `--bootstrap`)
2. **Environment variables** (`ANT_*`)
3. **Configuration file** (`--config path/to/config.toml`)
4. **Bootstrap peers file** (auto-discovered `bootstrap_peers.toml`)

### Starting Peers

The starting peers are the nodes a node dials first, to join. A node on the
production network dials, in this order:

1. The peers you configure ([Bootstrap Peers File](#bootstrap-peers-file) has
   the precedence of the sources).
2. The peers built into the binary from
   [resources/bootstrap_peers.toml](resources/bootstrap_peers.toml): nodes by
   host name and nodes by address, by turns.

Each address is dialled once. Every built-in peer has a peer ID, and the node
refuses a peer that answers with another. A host name whose answer is the
address of a different built-in peer is left out. A configured `ip:port`
address that a built-in peer has, or that an image up to ds.23's passes, is
dialled with the peer ID built in for it; any other configured address is
dialled without that check.

The built-in peers are used only when all three of these are true. In every
other case the node dials exactly the configured peers.

- The network mode is `production` (the default).
- The payment token and vault are Darwin's ([Join the Network](#join-the-network)).
- `--builtin-bootstrap` (`ANT_BUILTIN_BOOTSTRAP`, or `builtin_bootstrap` in a
  config file) is not `false`.

At its start the node logs how many peers were configured, how many are built
in and how many host names gave an address (`Starting peers: ...`).

### Bootstrap Peers File

The `bootstrap_peers.toml` file provides initial peers for joining the network.
It is shipped alongside the binary in release archives and auto-discovered on startup
when no `--bootstrap` CLI argument is provided. In this fork the shipped file
is empty (`peers = []`): Darwin's peers are built into the binary instead
([Starting Peers](#starting-peers)), and `--bootstrap` or `ANT_BOOTSTRAP` adds
others.

**Format:**
```toml
peers = [
    "10.0.0.1:10000",
    "10.0.0.2:10000",
]
```

**Search order** (first match wins):

| Priority | Source | Path |
|----------|--------|------|
| 1 | `$ANT_BOOTSTRAP_PEERS_PATH` env var | Explicit path to file |
| 2 | Executable directory | `<exe_dir>/bootstrap_peers.toml` |

Upstream also searches the platform config directory (`~/.config/ant/` on
Linux, `~/Library/Application Support/ant/` on macOS, `%APPDATA%\ant\` on
Windows) and `/etc/ant/`. This fork doesn't (from ds.13): those folders are
shared with upstream's own programs, and upstream's installer writes its
network's bootstrap peers to the first, so a node started there without
`--bootstrap` would join upstream's network.

**Bootstrap peer precedence** (highest wins):
1. `--bootstrap` CLI argument or `ANT_BOOTSTRAP` env var
2. `bootstrap = [...]` in a `--config` file
3. Auto-discovered `bootstrap_peers.toml`
4. Empty (the node dials the built-in [starting peers](#starting-peers) alone;
   where those are off, it cannot join an existing network)

### Environment Variables

```bash
export ANT_ROOT_DIR=~/.ant-node
export ANT_PORT=12000
export ANT_UPGRADE_CHANNEL=stable
export ANT_NETWORK_MODE=production
export ANT_IPV4_ONLY=true
export ANT_RELAY_SERVING=true   # the default; false refuses relay sessions
export ANT_BUILTIN_BOOTSTRAP=true   # the default; false dials only the peers you configure
export ANT_REWARDS_ADDRESS=0xYOUR_WALLET_ADDRESS
export ANT_EVM_RPC_URL=https://rpc.mainnet.chain.robinhood.com
export ANT_EVM_PAYMENT_TOKEN=0x511f76A3De41F000EC11EA4fD212fb3587c6cef3
export ANT_EVM_PAYMENT_VAULT=0xE0f627986c0438De0E314B644f3C8aA21D3f4f6B
export RUST_LOG=info   # log level, with ANT_ENABLE_LOGGING=true
```

Every option has an `ANT_*` variable; `ant-node --help` lists them.
Upgrades are always on: there is no switch to turn them off.

### Configuration File

`~/.ant-node/config.toml`:

```toml
root_dir = "~/.ant-node"
port = 0  # Auto-select
relay_serving = true  # false: refuse MASQUE relay sessions
bootstrap = [
    "10.0.0.1:10000",
    "10.0.0.2:10000",
]

[upgrade]
# Upgrades are always enabled; configure behavior here
channel = "stable"
check_interval_hours = 1
github_repo = "Project-DSpace/darwin-node"
stop_on_upgrade = false
```

The file can't set payments: the command line (or its `ANT_*` variables)
always sets the rewards address, the EVM network and the cache, and replaces
any `[payment]` section. The same goes for `network_mode` and the upgrade
channel. There is no `[migration]` section.

---

## Security Considerations

### Rate Limiting

What is limited:

| Limit | Where | Value |
|-------|-------|-------|
| Browser (WebRTC Direct) sessions and requests | `WebRtcDirectConfig` in `src/config.rs` | per IP, per session and in total |
| Storage requests handled at once | `start_protocol_routing` in `src/node.rs` | 64 per node, from all peers together; sources waiting are served in turn |
| Requests waiting for a handler | `MAX_QUEUED_REQUESTS` in `src/request_queue.rs` | 1,000 per topic (storage, listings); when full, the oldest of the source with the most waiting is dropped |
| Listings requests handled at once | `ListingService::request_permits` in `src/listings/service.rs`, taken in `src/node.rs` | 16 per node, from all peers together, apart from the storage requests' 64 |
| Watches on a node's listing change feed | `ListingService::changes` in `src/listings/service.rs` | 4 at once, each for 3 minutes or until its reader's next request; a fifth is refused, its request answered |
| Records read for one change feed request | `ListingService::changes` in `src/listings/service.rs` | 4,096, of which at most 256 are sent |
| Listing checks after their schedule has run out | `ListingService::recheck_slot` in `src/listings/service.rs` | 60 an hour per node, a minute apart; each envelope's for at most 7 days |
| Replication requests from other nodes: chunk fetches, verification, neighbour sync, paid notifications, fresh offers and audits | `src/replication/mod.rs`, and `src/replication/config.rs` for audits | for each kind, in all and per peer; any more are turned away, a neighbour-sync page with a busy answer |
| Pointer requests from other nodes | `src/replication/pointer.rs` | fetch and state requests: 128 admitted in all and 16 from one peer, 32 of them served at once, any more dropped; fresh offers: 16 verified at once, any more dropped |

Logged only: saorsa-core's transport counts new connections, per IP and in
total, against 1,000 per 60 s with bursts of 100. A connection over the
limit gets a `Rate-limited incoming connection` warning in the log, but
stays open, and its messages are handled like any other's.

Not limited (a known gap): unpaid chunk PUTs and quote requests over the
storage protocol. A peer holding quotes can send unpaid PUTs, and each one
costs the node chain RPC calls. Requests beyond the 64 being handled wait
their turn, with no limit on how many wait or on any one peer's share.

### Routing-Table Admission

A node's ID is the BLAKE3 hash of its ML-DSA-65 public key, so anyone can
make as many as they like. When saorsa-core adds a peer to a node's routing
table, it applies:

- **IP diversity**, in production mode: at most 2 peers with one IP
  address, and 5 from one /24 (IPv4) or /48 (IPv6) subnet, in each bucket
  and among the 20 peers nearest the node. A closer peer over a limit takes
  the place of the farthest one on that address or subnet, unless that one
  has a trust score of 0.7 or more and was seen recently. Testnet and
  development mode lift both limits. The limits apply within each node's
  own routing table: they don't cap how many nodes from one IP are among
  the 7 that store a chunk.
- **Trust**: when a bucket is full, the peer with the lowest trust score
  below saorsa-core's swap threshold gives way to a newcomer above it.

Nothing else is checked: there is no blacklist, no ASN or geographic check,
no eclipse detection and no node-age or resource proof. [Network
Hardening](#network-hardening) above describes upstream's design, not this
code.

### Relay Serving

Unless relay serving is off, a node accepts MASQUE relay sessions from any
peer and sends UDP for them, from its own address, to any address. Replies
reach it on a port it binds at random for each session, so where a firewall
drops traffic to those ports, only the sending half works.
`ANT_RELAY_SERVING=false` turns relay serving off (see [What differs in this
fork](#what-differs-in-this-fork)).

### Logs

Logging is off unless `--enable-logging` (or `ANT_ENABLE_LOGGING=true`) is
set. `--log-level` and `RUST_LOG` take one level for every module:
`error`, `warn`, `info`, `debug` or `trace`. A directive such as
`ant_node=debug` is refused, and the node exits at start. For debug output:

```bash
RUST_LOG=debug ./ant-node --enable-logging
```

At `info`, the log shows rate-limited connections (as warnings), each change
to the 20 peers nearest the node (`K-closest peer swap completed`) and each
relay session the node serves. It also shows one line per prune pass, about
every neighbour-sync cycle: `Prune pass complete: …` for chunks and `Pointer
prune pass complete: …` for pointers. `disk_pressure=1` means the node may
erase records (free space fell below 10% and is not yet back to 15%),
`beyond_floor=` counts the records far enough from it to be erased, and the
`pruned=` before `; paid` counts the records erased in that pass; the one
after `paid` counts payment bookkeeping entries, which are dropped whatever
the disk. After `pruned=` come `floor_step=` (0 without pressure, then 1 for
10 times the distance to the node's 7th-nearest peer, 2 for 5 times, 3 for 2
times, 4 for the edge of its own range), `being_erased=` (records selected
for erasure, named in no hint, and erased a whole sync cycle later),
`near_full_peers=` (held records with a peer marked full among their nearest
nodes), `few_holders=` (keys whose verification since the last pass found
fewer than 4 holders), `seen_fill=` and `seen_false=` (how full the node's
record of keys peers were seen proving is, and its estimated share of false
"seen" answers, which charge a full peer) and `full=` (1 while the node is
full: at the full line with nothing left it may erase). `Disk pressure:` and `Disk pressure over:`
mark when erasing may start and when it stops, `Disk pressure: the erase
floor moves to step` each step down, and `Free space on the record store's
partition could not be measured` that it stopped because the disk could not
be read. `Node full: since <unix seconds>` and `Node full: no longer` mark a
node entering and leaving "full" ([ADR-0024](docs/adr/ADR-0024-full-not-faulty-and-the-falling-floor.md));
they are logged under `ant_node::replication::full_state`, which the log
writer keeps at the full line, where other INFO lines are dropped.

---

## Related Projects

| Project | Description | Repository |
|---------|-------------|------------|
| **saorsa-core** | Core networking and security library | [github.com/WithAutonomi/saorsa-core](https://github.com/WithAutonomi/saorsa-core) |
| **saorsa-pqc** | Post-quantum cryptography primitives | [github.com/WithAutonomi/saorsa-pqc](https://github.com/WithAutonomi/saorsa-pqc) |
| **darwin** | Client CLI for file and chunk operations with EVM payments | [github.com/Project-DSpace/darwin-client](https://github.com/Project-DSpace/darwin-client) |

---

## License

This project is dual-licensed under MIT and Apache-2.0.

---

## Contributing

Contributions are welcome! Please follow these guidelines:

1. Fork the repository
2. Create a feature branch
3. Run tests and clippy before submitting
4. Submit a pull request

### Development

```bash
# Run tests
cargo test

# Run with debug logging
RUST_LOG=debug cargo run -- --enable-logging

# Check for issues
cargo clippy -- -D warnings

# Format code
cargo fmt
```

---

**darwin-node**: Securing the future of decentralized data, one quantum-proof node at a time.

### Shared browser application protocol

WebRTC Direct HELLO advertises `chunk_protocol`. A request with this type carries
an encoded `ant_protocol::ChunkMessage` in its binary body; the response uses the
same type and native encoding. Requests use the existing ANT storage handler,
including quote signing, payment proofs, commitment validation and chunk checks.
The authenticated session and per-source resource limits apply as usual. Encoded
messages may be at most 5 MiB; stored records still have the native 4 MiB limit.

`cargo test --test webrtc_direct_devnet --features test-utils seeded_public_file_downloads_and_paid_uploads_over_direct_node_endpoints -- --ignored`
exercises this path over real local WebRTC endpoints and an Anvil payment chain.

Browser transport decisions and startup policy: [ADR-0015](docs/adr/ADR-0015-direct-browser-clients-over-webrtc-direct.md).
