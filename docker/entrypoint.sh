#!/usr/bin/env bash
# Runs our storage nodes with our node manager, darwin-nodes (built from
# darwin-client: /usr/share/doc/storage-node/NOTICE names the commit), set up
# the way Autonomi's operators run theirs: the operator picks how many nodes,
# and nodes use the free space where /data lives. The manager deletes no
# node's data: when that disk is nearly full, nodes take no new data and the
# manager reports the low disk. Added on top: our network's settings and fixed
# browser (WebRTC Direct) ports, so home routers can forward them.
#
# On every start: check the settings, clear process files left by the last
# run, take over nodes from the previous image's layout, move nodes onto a
# newer node binary if the image has one, dismiss nodes an earlier node
# manager evicted, retire nodes above NODE_COUNT, bring the manager's registry
# in line with these settings (moving nodes if the ports changed), add nodes
# up to NODE_COUNT, set aside node folders no node is registered for, then
# start the manager and the nodes and stream their logs. docker stop stops the
# nodes before the manager.
set -euo pipefail

STATE=/data/manager/ant              # the manager's registry and process files
REGISTRY=$STATE/node_registry.json
NODES=/data/nodes                    # node-<id>: one node's data (its --root-dir)
LOGS=/data/logs                      # node-<id>/logs: one node's log files
RETIRED=/data/retired                # nodes removed by lowering NODE_COUNT, kept 3 days
UNREGISTERED=/data/unregistered      # node folders no node is registered for, never deleted
MIN_FREE_PER_NODE=$((20 * 1024 ** 3)) # Autonomi's recommended minimum disk per node

fail() { echo "$*" >&2; exit 1; }
as_user() { setpriv --reuid="$PUID" --regid="$PGID" --clear-groups "$@"; }
manager() { as_user darwin-nodes "$@"; }
# Move a folder into $RETIRED, dated now: mv keeps its modification time, which
# the cleanup below reads, so a folder unchanged for days would otherwise be
# deleted at the next start instead of kept 3 days from its retirement.
retire() { mv "$1" "$2" && touch "$2"; }

# ---------- settings ----------

: "${REWARDS_ADDRESS:?set REWARDS_ADDRESS to the wallet that should receive storage fees}"
[[ "$REWARDS_ADDRESS" =~ ^0x[0-9a-fA-F]{40}$ ]] || fail "REWARDS_ADDRESS is not a wallet address: $REWARDS_ADDRESS"
# Whole numbers only, read as base 10 (bash would read a leading 0 as octal).
for name in NODE_COUNT PORT_START BROWSER_PORT_START MANAGER_PORT; do
    [[ "${!name}" =~ ^[0-9]+$ ]] || fail "$name must be a whole number"
    printf -v "$name" '%d' "$((10#${!name}))"
done
(( NODE_COUNT >= 1 )) || fail "NODE_COUNT must be at least 1"
# Every chunk is stored on 7 nodes. In testnet mode nothing keeps all 7 off
# one machine, so at most 6 per machine keeps a copy of everything elsewhere.
if (( NODE_COUNT > 6 )) && [[ "$ANT_NETWORK_MODE" == testnet ]]; then
    fail "NODE_COUNT is limited to 6 per machine while the network is in testnet mode"
fi
# In production mode each node's routing table takes at most 2 nodes from one
# IP address in each bucket and among the 20 nodes nearest it (saorsa-core's
# IP diversity limits), so nodes beyond 2 on one IP are turned away from some
# of those places and add load for less storage.
if (( NODE_COUNT > 2 )) && [[ "$ANT_NETWORK_MODE" == production ]]; then
    echo "WARNING: NODE_COUNT is $NODE_COUNT, but in production mode each node's routing table takes at most 2 nodes from one IP address" \
        "in each bucket and among the 20 nodes nearest it; nodes beyond 2 add load for less storage. Set NODE_COUNT to 2."
fi
(( PORT_START >= 1024 && PORT_START <= 65536 - NODE_COUNT )) \
    || fail "PORT_START must leave room for $NODE_COUNT UDP ports between 1024 and 65535"
if (( BROWSER_PORT_START != 0 )); then
    (( BROWSER_PORT_START >= 1024 && BROWSER_PORT_START <= 65536 - NODE_COUNT )) \
        || fail "BROWSER_PORT_START must leave room for $NODE_COUNT UDP ports between 1024 and 65535, or be 0 to turn browser access off"
    (( BROWSER_PORT_START >= PORT_START + NODE_COUNT || PORT_START >= BROWSER_PORT_START + NODE_COUNT )) \
        || fail "The browser ports ($BROWSER_PORT_START on) overlap the storage ports ($PORT_START on)"
fi
[[ -z "$PUBLIC_IP" || "$PUBLIC_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "PUBLIC_IP must be an IPv4 address"
if [[ -n "${STORAGE_LIMIT_GB:-}" && "${STORAGE_LIMIT_GB:-0}" != 0 ]]; then
    echo "STORAGE_LIMIT_GB is no longer used: nodes use the free space where /data lives."
fi
# An operator's own RPC_URL replaces the image's RPC_URLS. One of only spaces
# counts as unset.
read -ra rpc_urls <<<"${RPC_URL:-}"
(( ${#rpc_urls[@]} > 0 )) || read -ra rpc_urls <<<"${RPC_URLS:-}"
(( ${#rpc_urls[@]} > 0 )) || fail "Set RPC_URL or RPC_URLS"
# The default before 2026-10-06, which older compose files still set.
if [[ "${RPC_URL:-}" == *robinhood-rpc.publicnode.com* ]]; then
    echo "RPC_URL is PublicNode, the old default, which refuses some of the chain reads nodes make:" \
        "delete RPC_URL to use the image's RPCs."
fi
# One of the image's RPC_URLS before 2026-10-26, which older compose files
# still set. A node on exactly https://rpc.ordofi.network (trailing slashes
# aside) still falls back to its built-in public RPCs, but reads through it
# first; one on any other form of it reads through it alone. No node falls
# back to it.
ordofi_exact=false ordofi_other=false
for url in "${rpc_urls[@]}"; do
    if [[ "${url%"${url##*[!/]}"}" == https://rpc.ordofi.network ]]; then
        ordofi_exact=true
    elif [[ "$url" == *rpc.ordofi.network* ]]; then
        ordofi_other=true
    fi
done
if $ordofi_exact; then
    echo "https://rpc.ordofi.network is no longer one of the image's RPCs: a node on it reads payments through it first," \
        "then falls back to the image's built-in public RPCs. Delete RPC_URL and RPC_URLS to use the image's RPCs."
fi
if $ordofi_other; then
    echo "An RPC names rpc.ordofi.network other than as https://rpc.ordofi.network: a node on it reads payments through" \
        "it alone, with no fallback. Delete RPC_URL and RPC_URLS to use the image's RPCs."
fi
read -ra bootstrap <<<"$BOOTSTRAP_PEERS"
# Two switches reach every node as they are: ANT_RELAY_SERVING=false turns
# relay serving off, and with ANT_BUILTIN_BOOTSTRAP=false a node dials only
# BOOTSTRAP_PEERS to join, not the starting peers built into it. true or unset
# leaves the node's default (on). Empty or only spaces counts as unset, since
# nodes refuse it.
for name in ANT_RELAY_SERVING ANT_BUILTIN_BOOTSTRAP; do
    value=${!name:-}
    if [[ -z "${value//[[:space:]]/}" ]]; then
        unset "$name"
    elif [[ "$value" != true && "$value" != false ]]; then
        fail "$name must be true or false"
    fi
done

# An operator's own node config file, mounted read-only at $NODE_CONFIG,
# reaches every node in ANT_CONFIG (the node's --config). Any browser limit in
# its [webrtc_direct] can be lowered there. The settings this script passes
# to the nodes (ports, rewards address, RPC, bootstrap peers and the rest)
# still take precedence over the file's.
# Docker makes a missing host file mounted with the short syntax an empty
# directory: that is refused with what to do, never read as no file, which
# would drop the operator's limits without a word.
NODE_CONFIG=/etc/storage-node/node.toml
if [[ -d "$NODE_CONFIG" ]]; then
    fail "$NODE_CONFIG is a directory; create node.toml next to docker-compose.yml before mounting it"
elif [[ -e "$NODE_CONFIG" ]]; then
    [[ -f "$NODE_CONFIG" ]] || fail "$NODE_CONFIG must be a regular file"
    as_user test -r "$NODE_CONFIG" || fail "$NODE_CONFIG must be readable by user $PUID"
    export ANT_CONFIG="$NODE_CONFIG"
    echo "Nodes read $NODE_CONFIG"
fi

# The image marker: the darwin-node commit this image was built from
# (docker/Dockerfile). Every node gets it in ANT_IMAGE_VERSION, so a node can
# tell that the manager it runs under deletes no node's data. It reaches the
# nodes only from the manager's environment, never from the registry: an
# older image started on this /data reads the same registry and would pass a
# marker kept there on to its nodes. A node that doesn't read the variable
# ignores it.
image_marker=$(cat /opt/ant/image-version)
[[ "$image_marker" =~ ^[0-9a-f]{40}$ ]] || fail "/opt/ant/image-version does not name the commit this image was built from"

# Settings every node inherits from the manager's environment.
export ANT_EVM_RPC_URL="${rpc_urls[0]}" ANT_METRICS_PORT=0 ANT_IMAGE_VERSION="$image_marker"
[[ "$IPV4_ONLY" == true ]] && export ANT_IPV4_ONLY=true
(( BROWSER_PORT_START == 0 )) && export ANT_DISABLE_WEBRTC_DIRECT=true

# The settings that differ per node, kept in the manager's registry. Node with
# storage port P gets browser port P - PORT_START + BROWSER_PORT_START, and the
# RPC providers in RPC_URLS are shared out over the nodes in equal blocks.
node_env() {
    local port=$1 index=$(($1 - PORT_START)) env=()
    if (( BROWSER_PORT_START != 0 )); then
        env+=("ANT_WEBRTC_DIRECT_PORT=$((BROWSER_PORT_START + index))")
        [[ -n "$PUBLIC_IP" ]] && env+=("ANT_WEBRTC_DIRECT_ADVERTISED_ADDR=$PUBLIC_IP:$((BROWSER_PORT_START + index))")
    fi
    env+=("ANT_EVM_RPC_URL=${rpc_urls[index * ${#rpc_urls[@]} / NODE_COUNT]}")
    (IFS=,; echo "${env[*]}")
}

# A node's bootstrap peers, one per line: BOOTSTRAP_PEERS without the node's
# own address, so a seed node never dials itself.
node_bootstrap() {
    local peer
    for peer in "${bootstrap[@]}"; do
        [[ -n "$PUBLIC_IP" && "$peer" == "$PUBLIC_IP:$1" ]] || echo "$peer"
    done
}

# ---------- disk layout ----------

# Like Autonomi's node manager, every node runs its own copy of the node
# program from its folder (so it can upgrade itself), which needs a data
# folder where programs can run.
if [[ ",$(findmnt -no OPTIONS --target /data 2>/dev/null || true)," == *,noexec,* ]]; then
    fail "The data folder is on a file system mounted noexec, but nodes run their own copy of the node program from it. Use a data folder where programs can run."
fi

mkdir -p "$STATE" "$NODES" "$LOGS" "$RETIRED" "$UNREGISTERED"
chown "$PUID:$PGID" /data /data/manager "$STATE" "$NODES" "$LOGS" "$RETIRED" "$UNREGISTERED"

# The previous image kept node n in /data/node-<port>. Take those over in
# port order as node-1, node-2, ... so every node keeps its identity, data and
# browser certificate, then register them on the same ports below.
if [[ ! -s "$REGISTRY" ]] && compgen -G "/data/node-[0-9]*" >/dev/null; then
    id=0
    for dir in $(ls -d /data/node-[0-9]* | sort -t- -k2 -n); do
        id=$((id + 1))
        echo "Taking over $(basename "$dir") as node-$id"
        mv "$dir" "$NODES/node-$id"
    done
fi

# Process files from a previous run: process IDs start again from 1 in a new
# container, so a stale one could match an unrelated process.
rm -f "$STATE/daemon.pid" "$STATE/daemon.port" "$NODES"/node-*/node.pid
# Folders retired by lowering NODE_COUNT are deleted 3 days after their
# retirement. Earlier images sweep $RETIRED with this same command, so
# folders set aside as unregistered are kept beside it, in $UNREGISTERED,
# where no image's sweep reaches them.
find "$RETIRED" -mindepth 1 -maxdepth 1 -mtime +3 -exec rm -rf {} +

# Nodes keep the data they hold while the disk has room, so a disk they have
# filled is normal: the space their own data takes counts as theirs.
avail=$(df -B1 --output=avail /data | tail -n 1 | tr -d ' ')
held=$(du -sb "$NODES" 2>/dev/null | cut -f1) || held=0
usable=$((avail + ${held:-0}))
if (( usable < NODE_COUNT * MIN_FREE_PER_NODE )); then
    echo "WARNING: only $((usable / 1024 ** 3)) GiB free under /data, counting what the nodes already hold, below the $((NODE_COUNT * 20)) GiB recommended for $NODE_COUNT node(s)." \
        "Each node needs at least 20 GB of disk space; with less, the disk fills sooner, and nodes on a nearly full disk take no new data."
fi

# A node runs its own copy of the binary (and may upgrade it itself), so give
# it the image's binary only when that is newer than the copy it has.
image_node_version=$(/opt/ant/ant-node --version | awk '{print $NF}')
for copy in "$NODES"/node-*/ant-node; do
    [[ -x "$copy" ]] || continue
    current=$("$copy" --version 2>/dev/null | awk '{print $NF}') || current=0
    if [[ "$current" != "$image_node_version" && "$(printf '%s\n%s\n' "$current" "$image_node_version" | sort -V | tail -n 1)" == "$image_node_version" ]]; then
        echo "$(basename "$(dirname "$copy")"): node binary $current -> $image_node_version"
        install -m 755 -o "$PUID" -g "$PGID" /opt/ant/ant-node "$copy"
    fi
done

# ---------- registry: NODE_COUNT, then the settings ----------

registered() { if [[ -s "$REGISTRY" ]]; then jq -r "$1" "$REGISTRY"; fi; }

# The lowest storage port in PORT_START..PORT_START+NODE_COUNT-1 that no
# registered node has.
free_port() {
    local used=" $(registered '[.nodes[].node_port] | map(tostring) | join(" ")') " index
    for ((index = 0; index < NODE_COUNT; index++)); do
        [[ "$used" == *" $((PORT_START + index)) "* ]] || break
    done
    echo $((PORT_START + index))
}

# The node manager of earlier images, Autonomi's `ant` 0.3.9, evicted a node
# when the disk was nearly full: it marked the node evicted in the registry,
# then deleted the node's data folder. The mark stays when that delete fails
# (`ant` logs "Disk space was NOT reclaimed") or stops partway, so an evicted
# node's folder can still be there. This image's manager never starts such a
# node, so each is dismissed once, here: taken out of the registry, and
# replaced by a new node below while NODE_COUNT asks for one. Its logs are
# retired, and whatever is left of its data folder is set aside with the
# unregistered folders at the end, so no node takes it over.
for id in $(registered '.nodes | to_entries | map(select(.value.eviction != null)) | .[].key'); do
    if [[ -d "$NODES/node-$id" ]]; then
        echo "Dismissing node-$id, which an earlier node manager evicted when the disk was nearly full; its data folder was not fully deleted and is set aside in $UNREGISTERED"
    else
        echo "Dismissing node-$id, which an earlier node manager evicted when the disk was nearly full, deleting its data"
    fi
    manager dismiss "$id" >/dev/null
    if [[ -d "$LOGS/node-$id" ]]; then retire "$LOGS/node-$id" "$RETIRED/$(date -u +%Y%m%dT%H%M%S)-node-$id-logs"; fi
done

# Lowering NODE_COUNT removes nodes from the registry, from the highest port
# down. Their data is kept in $RETIRED for 3 days in case the change is undone.
for id in $(registered '.nodes | to_entries | sort_by(-(.value.node_port // 0)) | .[].key'); do
    (( $(registered '.nodes | length') > NODE_COUNT )) || break
    port=$(registered ".nodes[\"$id\"].node_port")
    echo "Retiring node-$id (port $port): NODE_COUNT is $NODE_COUNT"
    manager dismiss "$id" >/dev/null
    stamp=$(date -u +%Y%m%dT%H%M%S)
    if [[ -d "$NODES/node-$id" ]]; then retire "$NODES/node-$id" "$RETIRED/$stamp-node-$id"; fi
    if [[ -d "$LOGS/node-$id" ]]; then retire "$LOGS/node-$id" "$RETIRED/$stamp-node-$id-logs"; fi
done

# Every node takes these settings. A node whose port is outside
# PORT_START..PORT_START+NODE_COUNT-1 (PORT_START was changed) moves to the
# lowest free port in it, keeping its identity and data. The image marker is
# never kept in the registry (see ANT_IMAGE_VERSION above).
if [[ -s "$REGISTRY" ]]; then
    tmp=$(mktemp)
    jq --arg rewards "$REWARDS_ADDRESS" --argjson boot "$(printf '%s\n' "${bootstrap[@]}" | jq -R . | jq -s 'map(select(. != ""))')" \
        '.nodes |= with_entries(.value.rewards_address = $rewards | .value.bootstrap_peers = $boot)' \
        "$REGISTRY" > "$tmp"
    install -m 644 -o "$PUID" -g "$PGID" "$tmp" "$REGISTRY"
    for id in $(registered '.nodes | to_entries | sort_by(.value.node_port) | .[].key'); do
        port=$(registered ".nodes[\"$id\"].node_port")
        if ! [[ "$port" =~ ^[0-9]+$ ]] || (( port < PORT_START || port >= PORT_START + NODE_COUNT )); then
            new=$(free_port)
            echo "Moving node-$id from UDP port $port to $new: PORT_START is $PORT_START"
            port=$new
        fi
        jq --arg id "$id" --argjson port "$port" --arg env "$(node_env "$port")" \
           --argjson boot "$(node_bootstrap "$port" | jq -R . | jq -s .)" '
            .nodes[$id].node_port = $port
          | .nodes[$id].bootstrap_peers = $boot
          | .nodes[$id].env_variables |= (with_entries(select(.key
                | IN("ANT_WEBRTC_DIRECT_PORT", "ANT_WEBRTC_DIRECT_ADVERTISED_ADDR", "ANT_EVM_RPC_URL", "ANT_IMAGE_VERSION") | not))
              + ($env | split(",") | map(split("=") | {key: .[0], value: (.[1:] | join("="))}) | from_entries))' \
            "$REGISTRY" > "$tmp"
        install -m 644 -o "$PUID" -g "$PGID" "$tmp" "$REGISTRY"
    done
    rm -f "$tmp"
fi

# Raising NODE_COUNT (or a first start) adds nodes on the lowest free ports.
while :; do
    registered_nodes=$(registered '.nodes | length')
    (( ${registered_nodes:-0} < NODE_COUNT )) || break
    port=$(free_port)
    args=(--count 1 --rewards-address "$REWARDS_ADDRESS" --node-port "$port" --path /opt/ant/ant-node
          --data-dir-path "$NODES" --log-dir-path "$LOGS" --env "$(node_env "$port")")
    peers=$(node_bootstrap "$port" | paste -sd, -)
    if [[ -n "$peers" ]]; then args+=(--bootstrap "$peers"); fi
    manager add "${args[@]}" >/dev/null
    echo "Added node on UDP port $port"
done

# Node folders no registered node has (taken over from the old layout beyond
# NODE_COUNT, or left of a node an earlier manager evicted) are set aside in
# $UNREGISTERED, which neither this image nor an earlier one deletes: such a
# folder can hold a node's identity and data, and only the operator knows
# whether it is needed.
for dir in "$NODES"/node-*; do
    [[ -d "$dir" ]] || continue
    id=${dir##*/node-}
    if [[ "$(registered ".nodes | has(\"$id\")")" != true ]]; then
        echo "Setting aside $(basename "$dir"), which no registered node has, in $UNREGISTERED"
        mv "$dir" "$UNREGISTERED/$(date -u +%Y%m%dT%H%M%S)-$(basename "$dir")"
    fi
done

# ---------- run ----------

# Log files as they were before this start, so their old lines aren't replayed.
declare -A log_start
for f in "$LOGS"/*.log "$LOGS"/node-*/logs/*.log; do
    if [[ -f "$f" ]]; then log_start[$f]=$(stat -c %s "$f"); fi
done

# Started as a plain command, not through as_user: bash runs a function put in
# the background in a subshell, and $! would be that subshell, not the manager.
setpriv --reuid="$PUID" --regid="$PGID" --clear-groups \
    darwin-nodes daemon run --listen-addr 127.0.0.1 --port "$MANAGER_PORT" --log-path "$LOGS/manager" &
manager_pid=$!
# Ready once its API answers (`darwin-nodes daemon status` succeeds even before).
for attempt in $(seq 1 60); do
    curl -fsS -o /dev/null "http://127.0.0.1:$MANAGER_PORT/api/v1/status" 2>/dev/null && break
    kill -0 "$manager_pid" 2>/dev/null || fail "The node manager failed to start; see $LOGS/manager.*.log"
    (( attempt < 60 )) || fail "The node manager did not answer on 127.0.0.1:$MANAGER_PORT within a minute"
    sleep 1
done
# Another container on the same host network may already use the port.
sleep 2
kill -0 "$manager_pid" 2>/dev/null || fail "The node manager failed to start (is MANAGER_PORT $MANAGER_PORT already in use?); see $LOGS/manager.*.log"


# Stream the newest log file of every node (a new one starts each hour or at
# 50 MiB; daily up to ds.15) and of the manager to the container log,
# checking for new files every 10 seconds. Files that existed before this
# start are streamed from where they ended.
follow_logs() {
    declare -A tails following
    while :; do
        for dir in "$LOGS" "$LOGS"/node-*/logs; do
            newest=$(ls -t "$dir"/*.log 2>/dev/null | head -n 1 || true)
            [[ -n "$newest" && "${following[$dir]:-}" != "$newest" ]] || continue
            if [[ "$dir" == "$LOGS" ]]; then label=manager; else label=$(basename "$(dirname "$dir")"); fi
            if [[ -n "${tails[$dir]:-}" ]]; then kill "${tails[$dir]}" 2>/dev/null || true; fi
            tail -c "+$(( ${log_start[$newest]:-0} + 1 ))" -F "$newest" 2>/dev/null > >(sed -u "s/^/[$label] /") &
            tails[$dir]=$!
            following[$dir]=$newest
        done
        sleep 10
    done
}
follow_logs &
logs_pid=$!

shutdown() {
    echo "Stopping nodes"
    manager stop >/dev/null 2>&1 || true
    # The manager exits on SIGINT. The nodes are stopped by now, so if it
    # hasn't exited 10 seconds later, kill it rather than run out docker
    # stop's timeout.
    kill -INT "$manager_pid" 2>/dev/null || true
    { sleep 10; kill -KILL "$manager_pid" 2>/dev/null; } &
    watchdog=$!
    wait "$manager_pid" 2>/dev/null || true
    kill "$watchdog" "$logs_pid" 2>/dev/null || true
    pkill -x tail 2>/dev/null || true
    exit 0
}
trap shutdown TERM INT

result=$(manager start --json 2>&1) || true
if started=$(jq -er '(.started // [] | length) + (.already_running // [] | length)' <<<"$result" 2>/dev/null); then
    failed=$(jq -r '(.failed // [])[] | "  node-\(.node_id): \(.error)"' <<<"$result")
else
    started=0 failed="  $result"
fi
if [[ -n "$failed" ]]; then
    echo "WARNING: $((NODE_COUNT - started)) of $NODE_COUNT node(s) did not start:"
    echo "$failed"
fi
if (( BROWSER_PORT_START == 0 )); then browser=off; else browser="UDP $BROWSER_PORT_START-$((BROWSER_PORT_START + NODE_COUNT - 1))"; fi
echo "Running $started node(s) on UDP ports $PORT_START-$((PORT_START + NODE_COUNT - 1)); browser access: $browser; storage fees go to $REWARDS_ADDRESS"
manager status || true

wait "$manager_pid" || true
echo "The node manager stopped unexpectedly; stopping the nodes" >&2
manager stop >/dev/null 2>&1 || true
exit 1
