![The TauNet logo](/docs/images/TauNet_banner.png)

# Tau Testnet Alpha Blockchain

A live, working blockchain whose state transitions and consensus rules are governed by **Tau formal logic**. A Python host handles networking, storage, and cryptography (BLS12-381 signatures); a separate Tau logic program — run via native bindings or the bundled Docker image — is the ultimate arbiter of block validity, proposer eligibility, transfers, and fees.

- **Tau-driven consensus** — block validity (`o6`) and proposer eligibility (`o7`) come from living, governance-votable Tau rules.
- **On-chain PoA validator set** — proposers must be in the active validator set; the set changes only through governance with a configurable vote quorum.
- **Native fee model** — fees are emitted by the consensus rules (`o9` + optional user `o8`), charged on inclusion, credited to the block proposer.
- **Multi-node ready** — libp2p P2P, header/block sync, fork choice + reorgs, genesis-hash handshake gate, NAT-friendly announce addresses.

> **Status: Alpha.** Under active development, for testing and experimentation.
>
> ⚠️ **This alpha network has no economic finality, no slashing, and limited DoS protection, and it may reorg. Do not use it with real funds.** Specifically: tokens have **no real value**; there is **no finality** (PoA with possible deep reorgs); **no validator slashing**; the cryptography and consensus are **not audited**; sustained Tau use can hit a **native segfault** that stops the node process; and a **bad governance update can halt the chain** until corrected. See [Security & risk model](#security--risk-model).

> **Platforms:** Linux and macOS run the node natively. **Windows is supported via Docker Desktop or WSL2** — the node is not supported on *native* Windows (it relies on Unix-only process control and a bash/cmake Tau build). See [Windows](#windows).

---

## Quickstart (Docker, ~2 commands)

The standalone Docker image bundles the node **and** the Tau engine — no separate Tau install needed.

```bash
# 1. Build (compiles tau-lang inside the image; one-time, slow)
docker build -f Dockerfile.standalone -t tau-testnet-standalone .

# 2. Run a local node (isolated, no mining) with persistent data in ./data
docker run --rm -it \
  -p 65432:65432 -p 65433:65433 -p 4001:4001 \
  -v "$(pwd)/data:/data" \
  tau-testnet-standalone
```

The node exposes three ports: **65432** (RPC/TCP + CLI), **65433** (WebSocket, for the web wallet), **4001** (libp2p P2P). The `-v` mount keeps the database, identity, and keys across restarts.

> ⚠️ **Bind RPC/WS to localhost, not all interfaces.** `-p 65432:65432` publishes the port on **every** host interface (`0.0.0.0`). The RPC/WS API has no authentication beyond a loopback gate on `createblock`; anyone who can reach the port can read chain state, submit transactions, and (over plaintext WS) interact with the wallet. P2P (`4001`) is meant to be public; **RPC (`65432`) and WS (`65433`) are not.** For local use, bind them to loopback:
>
> ```bash
> docker run --rm -it \
>   -p 127.0.0.1:65432:65432 -p 127.0.0.1:65433:65433 -p 4001:4001 \
>   -v "$(pwd)/data:/data" tau-testnet-standalone
> ```
>
> To expose RPC/WS deliberately, put them behind a TLS-terminating reverse proxy and set `TAU_WS_ALLOWED_ORIGINS`. See [RPC / WebSocket exposure](#rpc--websocket-exposure).

Talk to it from another terminal:

```bash
pip install -e .                       # installs the `tau-testnet` CLI
tau-testnet status                     # node health + chain tip
tau-testnet keys new                   # generate a BLS keypair
```

To **join a network** instead of running isolated, jump to [Join the Tau Testnet](#join-the-tau-testnet). To run **without Docker**, see [Run from source](#run-from-source).

---

## Ways to run a node

| Path | Best for | Tau engine |
| --- | --- | --- |
| **Docker standalone** (above) | Fastest start, operators | Bundled (compiled in image) |
| **From source + native bindings** | Development, contributors | You build `tau-lang` locally |
| **`tau-testnet node run`** | Either of the above, ergonomic flags | Whatever the env provides |

### Node roles

- **Read / RPC node** — syncs the chain, serves queries, relays gossip. No keys, mining off. Anyone can run one.
- **Validator** — additionally proposes blocks. Needs a BLS keypair **and** membership in the on-chain active validator set (granted at genesis or via governance).

### Windows

The node does **not** run on native Windows: the watchdog uses `SIGKILL`/`pgrep`, the Tau engine reads `/proc` and loads a `.so`, and tau-lang builds with bash/cmake/clang. Use one of:

- **Docker Desktop (recommended).** Run the exact same image as everyone else. The only difference from the Linux/macOS commands is the volume-mount path. In **PowerShell**:

  ```powershell
  docker build -f Dockerfile.standalone -t tau-testnet-standalone .
  docker run --rm -it -p 65432:65432 -p 65433:65433 -p 4001:4001 -v "${PWD}/data:/data" tau-testnet-standalone
  ```

  In **cmd.exe** use `-v "%cd%/data:/data"`. PowerShell has no `\` line continuation — keep `docker run` on one line, or use a backtick `` ` `` to continue.

- **WSL2 (for development / from source).** Install WSL2 with a Linux distro (Ubuntu), open the Linux shell, and follow the [Run from source](#run-from-source) steps verbatim — inside WSL it is Linux, so every bash command works as written.

The `tau-testnet` CLI is pure Python and runs under native Windows Python to query a remote node (`tau-testnet --host <ip> --port 65432 status`); only *running a node* needs Docker/WSL2.

---

## Run from source

> On Windows, run these inside **WSL2** (see [Windows](#windows)). On Linux/macOS, run them directly.

**Prerequisites:** Python **3.15+**, and the tools `pip` needs to build the dependencies that publish no Python 3.15 wheel:

- **A C compiler and the GMP headers.** Debian/Ubuntu: `sudo apt-get install build-essential cmake pkg-config libgmp-dev libffi-dev`. macOS: `xcode-select --install` and `brew install gmp`.
- **A Rust toolchain** (`cargo`, `rustc`), wherever `py_arkworks_bls12381` has no Python 3.15 wheel. At the pinned version only glibc Linux on x86 (64- and 32-bit) has one.

```bash
python3 -m venv venv && source venv/bin/activate
./scripts/install_coincurve.sh         # coincurve has no Python 3.15 wheel, and pip cannot build its sdist unpatched
pip install -e .                       # installs deps + the `tau-testnet` CLI
```

On macOS, point the build at Homebrew's GMP: `CFLAGS="-I$(brew --prefix)/include" LDFLAGS="-L$(brew --prefix)/lib" pip install -e .`

**Option A — quick mock node (no Tau build).** `--test` sets `TAU_ENV=test` + `TAU_FORCE_TEST=1` and implies `--miner --isolated`: a self-mining single node using the deterministic mock validator path. With a non-empty `TAU_BOOTSTRAP_PEERS` list in the shell, `--test` does not isolate the node, except with `--open-governance`. Great for trying the CLI/API without compiling tau-lang.

```bash
tau-testnet node run --test
```

**Option B — real Tau engine.** Build the `tau-lang` native bindings once, then run **without** `--test` (real evaluation is the default — see [Tau execution mode](#tau-execution-mode)):

```bash
# clone tau-lang as a SIBLING of this repo (../tau-lang is auto-discovered)
git clone https://github.com/IDNI/tau-lang.git ../tau-lang
git -C ../tau-lang checkout 0cfd91ba33fe18dea006c3196131216fff1f81e1   # pinned; matches Dockerfile.standalone
( cd ../tau-lang && ./dev dep-cvc5 && ./dev dep-boost \
  && TAU_PYTHON=/path/to/venv/bin/python ./dev build Release -DTAU_BUILD_BINDING_PYTHON_NANOBIND=ON -DTAU_PYTHON_VERSION=3.15 )   # → build-Release/bindings/python/nanobind/tau*.so
# set -DTAU_PYTHON_VERSION to the major.minor of that python (tau-lang defaults to 3.14; the Docker image uses 3.15)

# only needed if auto-discovery of ../tau-lang fails:
export PYTHONPATH=../tau-lang/build-Release/bindings/python/nanobind

tau-testnet node run --miner --isolated        # real-Tau isolated dev chain
```

`tau-testnet node run` wraps `server.py` (you can also run `python server.py` directly with the same `TAU_*` env vars). Useful flags: `--miner/--no-miner`, `--isolated/--no-isolated`, `--listen <multiaddr|host:port>`, `--ephemeral-identity`, `--fresh`, `--open-governance` (isolated dev only), `--port`, `--host`. An `--isolated` node also does not dial the peers stored in its database.

---

## Join the Tau Testnet

The public network is **`tau-testnet-v2`**. Everything needed to join is **already committed to this repo** under [`networks/tau-testnet-v2/`](networks/tau-testnet-v2/) (`genesis.json`, the bootnode address, and the network id); `genesis.tau` and `genesis_consensus.tau` sit at the repo root. You do **not** need to obtain anything from the operator.

> Every node must advertise the **same `genesis_hash` and `TAU_NETWORK_ID`** or it is rejected at the P2P handshake (fork protection). Using the committed profile guarantees a match.

Pick the path for your machine. **Docker is the quickest** and works the same on all three OSes; **from source** is for development.

### Option 1 — Docker · Windows / macOS / Linux (no toolchain to build)

Install [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows, macOS) or Docker Engine (Linux). The image compiles `tau-lang` for you — nothing else to set up.

```bash
# 1. clone, then build the image once (slow: compiles tau-lang inside the image)
git clone https://github.com/IDNI/tau-testnet.git && cd tau-testnet
docker build -f Dockerfile.standalone -t tau-testnet-standalone .

# 2. join — loads the committed genesis profile; chain data persists in the `tau_data` volume
docker run --rm -it -p 65432:65432 -p 65433:65433 -p 4001:4001 \
  -v tau_data:/data \
  -e TAU_NETWORK_ID=tau-testnet-v2 \
  -e TAU_BOOTSTRAP_PEERS='[{"peer_id":"12D3KooWDpWEYxBy8y84AssrPSLaq9DxC7Lncmn5wERJnAWZFnYC","addrs":["/ip4/34.251.82.246/tcp/4001"]}]' \
  -e TAU_MINING_ENABLED=false \
  tau-testnet-standalone \
  bash -c 'mkdir -p data && cp networks/tau-testnet-v2/genesis.json data/genesis.json && python server.py'
```

> **Windows:** run the above in **PowerShell** or **Git Bash**. In PowerShell, put the `docker run` on one line (or break lines with a backtick `` ` `` instead of `\`); keep the single quotes around the `TAU_BOOTSTRAP_PEERS` and `bash -c` values.

RPC is exposed on `localhost:65432`, WebSocket on `65433`.

### Option 2 — From source · macOS / Linux / Windows-WSL2

For development, or to run without Docker. **On Windows, run these inside [WSL2](#windows)** — the node is Unix-only.

```bash
# 1. clone + install the CLI (Python 3.15+; build prerequisites: see "Run from source")
git clone https://github.com/IDNI/tau-testnet.git && cd tau-testnet
python3 -m venv venv && source venv/bin/activate
./scripts/install_coincurve.sh
pip install -e .

# 2. build the tau-lang native engine once (prerequisites: see "Run from source")
git clone https://github.com/IDNI/tau-lang.git ../tau-lang
git -C ../tau-lang checkout 0cfd91ba33fe18dea006c3196131216fff1f81e1   # pinned; matches Dockerfile.standalone
( cd ../tau-lang && ./dev dep-cvc5 && ./dev dep-boost \
  && TAU_PYTHON=/path/to/venv/bin/python ./dev build Release -DTAU_BUILD_BINDING_PYTHON_NANOBIND=ON -DTAU_PYTHON_VERSION=3.15 )
# only if auto-discovery of ../tau-lang fails:
# export PYTHONPATH=../tau-lang/build-Release/bindings/python/nanobind

# 3. join — copies the genesis profile into data/, loads the network env, starts the node
./networks/tau-testnet-v2/join.sh
```

`join.sh` simply does:

```bash
cp networks/tau-testnet-v2/genesis.json data/genesis.json
set -a; . networks/tau-testnet-v2/env; set +a   # TAU_NETWORK_ID + bootnode + listen addr
tau-testnet node run --no-isolated
```

The node dials the bootnode (with retry/backoff), handshakes, syncs headers + block bodies, and rebuilds state by replaying from genesis. Known peers persist across restarts. Remote clients cannot trigger block production (`createblock` is loopback-only unless `TAU_ALLOW_REMOTE_CREATEBLOCK=true`).

### Verify you joined

Both join commands run the node in the **foreground**, so sync progress (`Header sync …`, `Added block #N …`) streams live in your terminal. To query state, use the CLI from **another terminal** (it talks to the node's TCP port `65432`):

```bash
tau-testnet status                       # node started from source
tau-testnet --host localhost status      # node started via Docker (CLI installed on the host)
```

> The Docker image ships only the node, not the `tau-testnet` CLI. To query a Docker node, install the client on the host with `pip install -e .` (no `tau-lang` build needed — the CLI is a thin RPC client), or just read the container's foreground logs.

A rising `head_number` means you are syncing. If it stays at 0, the handshake was rejected — confirm `TAU_NETWORK_ID=tau-testnet-v2` and that `data/genesis.json` matches the committed profile (`block_0.hash` = `03f96531…7f77`). The node logs the exact reason for any mismatch.

### Run as a validator

A validator additionally **proposes** blocks and must already be in the active set (granted at genesis or via governance — see [Operating a network](#operating-a-network-genesis-keys-validators)). Add a BLS keypair on top of either path above:

```bash
export TAU_MINING_ENABLED=true
export TAU_MINER_PUBKEY=<96-hex-pubkey>
export TAU_MINER_PRIVKEY=<64-hex-privkey>     # or TAU_MINER_PRIVKEY_PATH=/path/to/key
tau-testnet node run --no-isolated
```

For a **Docker** node, pass the same as `-e` flags (and mount the key, e.g. `-v "$(pwd)/test_miner.key:/data/test_miner.key:ro"` with `-e TAU_MINER_PRIVKEY_PATH=/data/test_miner.key`).

A validator whose key is removed from the active set stops proposing, and its blocks are rejected by peers.

### Behind NAT / on a public host

Advertise a reachable address (the node still binds `TAU_NETWORK_LISTEN` locally):

```bash
export TAU_ANNOUNCE_ADDRS='/ip4/<YOUR_PUBLIC_IP>/tcp/4001'   # Docker: -e TAU_ANNOUNCE_ADDRS=...
```

> **Must be identical on every node, or the network forks:** `TAU_NETWORK_ID` and the three genesis artifacts (which pin the validator set, the `vote_quorum` policy, and the base fee). Keep `TAU_GOVERNANCE_OPEN_ADMISSION=false` on a public network. The `vote_quorum` policy is read from **genesis, not per-node config**, and is bound into the state hash — a misconfigured node surfaces as a hash mismatch, not a silent fork.

### Rebuilding the Docker image against a specific tau-lang

```bash
TAU_LANG_REF=$(git ls-remote https://github.com/IDNI/tau-lang.git refs/heads/main | awk '{print $1}')
docker build --pull -f Dockerfile.standalone \
  --build-arg TAU_LANG_REF="$TAU_LANG_REF" --build-arg TAU_BUILD_JOBS=4 \
  -t tau-testnet-standalone:latest .
```

The image is pinned to the SHA in `Dockerfile.standalone` (`TAU_LANG_REF`); overriding it (e.g. to tau-lang main as above) builds an untested engine, and every node on a network must run the same engine.

`TAU_LANG_REF` accepts a branch, tag, or commit SHA. Keep `TAU_BUILD_JOBS` ≥ 1.

---

## Using the node

The `tau-testnet` CLI is the primary interface; it speaks the RPC over TCP (default `127.0.0.1:65432`). Use `--host`/`--port` to target a remote node and `--json` for machine-readable output.

```bash
# keys (stored under ~/.tau-testnet/keys, chmod 0600)
tau-testnet keys new                              # print a fresh keypair
tau-testnet keys save --name alice                # generate + save under a name
tau-testnet keys list

# query chain state
tau-testnet status
tau-testnet balance <pubkey>
tau-testnet sequence <pubkey>
tau-testnet history <pubkey>      # queued (mempool) transactions only
tau-testnet blocks --limit 10
tau-testnet blocks                # the whole chain, read in pages
tau-testnet mempool
tau-testnet governance

# send a transfer (expiry 600s). Without --fee the CLI signs a draft, asks the
# node with `checktx estimate`, and signs again with the estimate as fee_limit.
# This applies to every fee-bearing command (tx, rule, approval request,
# retractable send). With no estimate the CLI stops and asks for --fee.
tau-testnet tx send --key alice --to <recipient_pubkey> --amount 10
tau-testnet tx send --key alice --transfer <pk1>:5 --transfer <pk2>:3 --fee 10

# governance (sender must be an active validator; fee-exempt, no --fee)
tau-testnet gov propose --key alice --file consensus_update.json
tau-testnet gov vote --key alice --update-id <update_id_hex>

# rule sharing (send a rule to another user; they review, then accept or reject)
tau-testnet rule offer --key alice --to <recipient_pubkey> --rule-file policy.tau
tau-testnet rule list --key bob --role in
tau-testnet rule show <offer_id>
tau-testnet rule check <offer_id>
tau-testnet rule accept --key bob <offer_id>
tau-testnet rule reject --key bob <offer_id>

# retractable transfers (escrowed until a release point; the sender can take it back first)
tau-testnet retractable send --key alice --to <recipient_pubkey> --amount 10 --release-in 20
tau-testnet retractable list --key alice --role out
tau-testnet retractable show <retractable_id>
tau-testnet retractable retract --key alice <retractable_id>

# target a remote node
tau-testnet --host testnet.tau.net --port 65432 status
```

Full CLI reference, validator-setup recipe, and the governance update lifecycle: [docs/developer_cli.md](docs/developer_cli.md) — which also covers the raw TCP/WebSocket command grammar and JSON envelopes under [Raw protocol](docs/developer_cli.md#raw-protocol).

### Web wallet

A browser wallet lives in [`web-wallet/`](web-wallet/) (static client; connects to the node's **WebSocket** port, 65433 by default). It is not auto-served — open it with a static server:

```bash
cd web-wallet && python3 -m http.server 8000
# then browse http://localhost:8000 and point the wallet at ws://<node-host>:65433
```

The wallet asks the node to check each rule. The label under the rule shows the answer:

- "Checked by the node": the node accepts the rule. It checks the rule again at the send.
- The error text of the node: the node refuses the rule. The wallet does not send it.
- "Not checked: <reason>": the node did not check the rule. The send is still possible.

For this check, the wallet sends a draft with no signature. It signs the transaction
one time, after you confirm the send. When the wallet key changes before that, the
send stops, and the wallet signs nothing. A node that does not take a draft gives
"Not checked".

### Console wallet (legacy)

`python wallet.py` provides the original command-line wallet (`new`, `balance`, `history`, `send`); see [WALLET_USAGE.md](WALLET_USAGE.md). The `tau-testnet` CLI above is the preferred path.

---

## Operating a network (genesis, keys, validators)

A network is defined by its genesis artifacts. Generate them once and distribute the **identical** files to every node.

```bash
# 1. validator keypair (writes test_miner.key + test_miner.pub)
python scripts/generate_miner_keys.py        # or: tau-testnet keys new

# 2. genesis (pre-funds accounts, pins validator set + vote quorum + base fee)
python scripts/gen_genesis.py \
  --validator-key <96-hex-pubkey> \
  --account <addr1>:1000000 --account <addr2>:500000 \
  --network-id tau-testnet-v2 \
  --base-fee 10 \
  --faucet-amount 100000 \
  --genesis-rules-path genesis.tau \
  --genesis-consensus-path genesis_consensus.tau \
  --out data/genesis.json
```

The command below builds `networks/tau-testnet-v2/genesis.json` again, byte for byte:

```bash
python scripts/gen_genesis.py \
  --validator-key a1fe40d5e4f155a1af7cb5804ec1ecba9ee3fb1f594e8a7b398b7ed69a6b0ccfd5bb6fd6d8ff965f8e1eb98d5abe7d2b \
  --validator-key 9689f5f8ffe6b73bb549e4058e54a3fc6a96ef2e784c415adeffd83d9488c9b435f075b59a778308f86226074f8b09b0 \
  --validator-key 916b92be0561ee21d042d033cabdf58d1c2f9ed110b2e173ab9cdd2a585442bec6232ffe0d97b779976a1dfd6a9d38fc \
  --validator-key b9e4b8fbe06a12f4702617f71ef031206426c4205ca0bc3436d2e0cb047fd18473ad125ceefc7ef18b851a19af2f370b \
  --validator-key 8df32da800ad4b0657e333774889e6b08f768ab055ffb964d5935bbc8460aa8f91fa60a6a042f64ec144c7ec18ae02a3 \
  --account 838d089401687e4ba5fe844f1241b2f6cf63cf73a7f8fb6aa0e45b3c6b85454f4e7ca19960b71d847655486495b64cb4:100000 \
  --account 93da919aed3b83e517190b8362528b35cbd51beb754289c5d99db12a306ac7f4980fbb96108a9cb812a46aede0c5f9ca:100000 \
  --account 8a39b9d9498535492290c52b44959b5a6e9177dc85ae6a1d97f54462f03c15a38052a85c7ace5cd81858e343a3b789d0:100000 \
  --account b1337fcdf8d713a53518f0d6289c70bec2a09a7d6ec84548aac208988391cd66a9b627d03c07d922cd6ad15ebecf3ad7:100000 \
  --account b3566dd294833030380d74b39fdb0bf214e9c64906b175f8822c3d4386602b1a9340231e553f9c299d6d8a82b9d441da:100000 \
  --account af1d997703d7c0a86a5988762bb9ac2642890b5f0599f9821372684487d580a5f211ec160c038c073cda604c3c646487:100000 \
  --account 9689f5f8ffe6b73bb549e4058e54a3fc6a96ef2e784c415adeffd83d9488c9b435f075b59a778308f86226074f8b09b0:100000 \
  --account 916b92be0561ee21d042d033cabdf58d1c2f9ed110b2e173ab9cdd2a585442bec6232ffe0d97b779976a1dfd6a9d38fc:100000 \
  --account b9e4b8fbe06a12f4702617f71ef031206426c4205ca0bc3436d2e0cb047fd18473ad125ceefc7ef18b851a19af2f370b:100000 \
  --account 8df32da800ad4b0657e333774889e6b08f768ab055ffb964d5935bbc8460aa8f91fa60a6a042f64ec144c7ec18ae02a3:100000 \
  --vote-quorum count:2 \
  --approval-slots --base-fee 10 --faucet-amount 100000 \
  --out data/genesis.json
```

- Validator and account addresses are **96 lowercase hex chars** (48-byte BLS pubkeys, no `0x`). Private keys are 64 hex chars (32 bytes). Use `--validator-privkey` to derive the pubkey automatically.
- **Faucet** — `--faucet-amount N` puts the faucet amount into the genesis. Each new account gets N one time, at the first applied transaction that touches it, as sender or as recipient. An account that spends down to 0 gets nothing more. The amount is fixed for the life of the network. No node setting and no vote changes it. The default 0 turns the faucet off. `tau-testnet-v2` uses 100000. A node ignores the old `TAU_AUTO_FAUCET` and `TAU_AUTO_FAUCET_AMOUNT` settings. You can also fund accounts at genesis with repeatable `--account ADDR:BALANCE`, or by transfer afterward.
- Transfer amounts are `bv[24]` → capped at **16,777,215** per step; `--base-fee` likewise (0–16777215).
- **Adding a validator after launch:** an existing validator proposes a `consensus_rule_update` with `host_contract_patch.validator_additions`; once it reaches the vote quorum (`supermajority` = ⌈2N/3⌉ by default, or `majority`) it activates. Removal works symmetrically.

### Updating a chain that exists

An update can change the result of some blocks. Its entry in `CHANGELOG.md` starts with `Breaking:`. All nodes of the network must take such an update together. Nodes with different versions can give different results for the same block, and the network then splits.

This version is such an update. It judges some rules and some input values in another way than an older version. Check the chain before you update its nodes.

**Step 1: replay a copy of the database before the update.**

1. Stop the block production, so that the chain that you check is the chain that you update.
2. Install the new version with the native engine in a separate folder. Do not start a node there.
3. Run the replay tool in that folder. It opens the database of the node read-only and works on a copy. `TAU_DB_PATH` names the database. In the Docker image it is `/data/node.db`.

```bash
TAU_FORCE_TEST=0 python scripts/audit_authority_cutover.py <node.db> \
    --work-dir <empty folder> --genesis <genesis.json of the chain>
```

| Output | Meaning | Next step |
| --- | --- | --- |
| `result: PASS` | Each block has the same result in the new version. | Update all nodes together. The chain needs no reset for this change. |
| `replay: FAILED at block N:` with `state_hash invariant mismatch`, `header verification failed` or `fee rule failure: ...` | The new version refuses block N. In rare cases, a fault of this node or a damaged database gives the same text. | Run the tool again, on the database of another node if there is one. When it stops at the same block with the same text, reset the chain. |
| `replay: FAILED at block N:` with any other reason, for example `evaluation failed: ...`, `header check stopped by a node-local error: ...` or `commit failed: ...` | The tool could not judge the chain. This says nothing about the chain. | Run the tool again. When the same text stays, run it on the database of another node. Do not update the nodes and do not reset the chain before the tool gives another result. |
| `audit cannot run: ...` | The tool could not finish its check. There is no result. | Remove the cause that the line names. Run the tool again. |

`result: FAIL` after a line `replay: ok through block N` comes from another check of the tool. [Cutover](docs/approvals.md#cutover) describes these checks and the other options.

**Step 2: start each node with the new version.** At the start, the node replays its journal. The journal is the record of the rules and steps that its Tau engine ran. When the journal is good, the node starts as usual. Else it stops, and its error message holds `the committed journal does not reconstruct:`. One of these two texts can follow:

- `the stored plan does not serve the rule of entry N: input streams [...]`. The older version ran a rule in a wrong form on this node. The blocks can still be good.
  1. Stop the node. Make a copy of the database file, and of the files with the same name and the end `-wal` or `-shm`, if they exist. A rebuild with no error replaces the journal, and only the copy keeps the old one.
  2. Start the node one time with `TAU_REBUILD_JOURNAL=discard`. The node makes a new journal from its stored blocks and checks each block.
  3. When each block has the right result, the node starts at the same head. Remove the variable for the next start.
- `the replay refused a recorded step, entry N: ...`. The journal of this node holds an input value that its stream cannot hold. The value usually comes from a block of the chain. Make the copy and start the node one time with `TAU_REBUILD_JOURNAL=discard`, as above. When each block has the right result, the node starts. Else the rebuild stops at a block, as the next part says.

When a rebuild finds a block with a wrong result, it stops with `journal rebuild stopped at block N:` and one of the reasons `state_hash invariant mismatch`, `header verification failed` or `fee rule failure: ...`. It changes nothing in the database, so the old journal stays. Each later start without the variable then shows the first message again, which names `TAU_REBUILD_JOURNAL=discard`. Another `discard` stops at the same block. Two cases are possible:

- Step 1 gave `result: PASS`, or a node that joined the same chain with the new version and an empty database shows a `head_number` of N or more in `tau-testnet governance`. The chain is good, and the fault is on this node. The chain needs no reset.
  1. Do the next steps only when another node has the chain. When no other node has it, keep the database in its place and run the tool of step 1 on it again. When the tool gives `result: PASS`, check that the node uses the same Tau engine and the same `genesis.json` as the tool.
  2. Stop this node. Move its database file and its `-wal` and `-shm` files to another folder.
  3. Join again as in [Join the Tau Testnet](#join-the-tau-testnet). For another network, use its own `genesis.json`, network id and bootstrap peers. The node gets all blocks from its peers and checks each one.
  4. The new database does not have the waiting transactions of the old one. Send your own transactions again if they are not in a block.
- Step 1 stopped at the same block with the same text, also on the database of another node if there is one. Only a chain reset helps.

When you do not know which case it is, run the tool of step 1 on the database of another node. Do not reset the chain before that.

A rebuild can also stop with `journal rebuild stopped at block N: evaluation failed: ...`. This says nothing about the chain, and it changes nothing in the database. Start the node again with `TAU_REBUILD_JOURNAL=discard`. The same applies to each other reason, for example `header check stopped by a node-local error: ...`, `genesis re-commit failed: ...`, `commit failed: ...` or `the swap failed: ...`. When the same text stays, remove the cause that it names. If you find no cause and another node has the chain, move the database and join again, as in the first case above. Do not reset the chain for such a text. Only after `the rebuild is committed, but the switch failed: ...` is the new journal already in the database. The next start then uses it.

**Chain reset.** A reset starts a new chain from a new genesis. All balances, rules and blocks of the old chain are gone.

- The operator of the network makes a new genesis with another genesis hash and gives it to every node. For the hosted testnet, this is a new `networks/tau-testnet-v2/genesis.json` in this repository.
- On each node, stop the node and update the repository or the Docker image. Move the database file and its `-wal` and `-shm` files to another folder. Then join again as in [Join the Tau Testnet](#join-the-tau-testnet).
- A node does not start with the database of another genesis, and it refuses a peer with another genesis hash.

---

## Configuration reference (`TAU_*` env vars)

Defaults shown; set via environment or `tau-testnet node run` flags. **Bold** vars must match across all peers on a network.

**Core**

| Var | Default | Meaning |
| --- | --- | --- |
| `TAU_ENV` | `development` | Profile: `development` / `test` / `production`. |
| **`TAU_NETWORK_ID`** | `tau-local` | Consensus network identifier. |
| `TAU_HOST` | `127.0.0.1` | TCP API bind address. |
| `TAU_PORT` | `65432` | TCP API port (WebSocket = `+1` = 65433). |
| `TAU_DB_PATH` | `node.db` | SQLite database path. |
| `TAU_PROGRAM_FILE` | `genesis.tau` | Application Tau rules program. |
| `TAU_FORCE_TEST` | `0` | `1` = mock Tau (test only; refused in `production`). |
| `TAU_USE_DIRECT_BINDINGS` | — | `1` = use native tau-lang bindings (default in Docker). |

**Networking**

| Var | Default | Meaning |
| --- | --- | --- |
| `TAU_NETWORK_LISTEN` | `/ip4/0.0.0.0/tcp/0` | libp2p bind multiaddr(s); use a fixed port (e.g. `/ip4/0.0.0.0/tcp/4001`) to be reachable. |
| `TAU_ANNOUNCE_ADDRS` | _(empty)_ | Multiaddrs advertised to peers (set to your public addr behind NAT). When empty, the node advertises only the bound addrs that `TAU_ALLOW_PRIVATE_PEER_ADDRS` accepts. A node on `0.0.0.0` on a public network then advertises no addr. Only libp2p identify then sends the bound addrs, and peers do not store them. |
| `TAU_BOOTSTRAP_PEERS` | `[]` | JSON `[{"peer_id":…,"addrs":[…]}]` for discovery. |
| `TAU_ALLOW_PRIVATE_PEER_ADDRS` | `auto` | `true` = store and dial loopback, private and `0.0.0.0` addrs that peers advertise, and send such addrs to peers. `auto` allows them only when the node listens on a loopback or private IP, or a bootstrap peer has such an IP. `auto` resolves each `/dns`, `/dns4` and `/dns6` bootstrap name at start and uses the resolved IPs. The lookups have 5 seconds in total. The node logs the decision and its reason at start, and logs a warning for a name that does not resolve. A configured bootstrap addr is always dialed. On a LAN or Docker chain, set `true` on the bootnode that listens on `0.0.0.0`, and on each node whose bootstrap name does not resolve at start. |
| `TAU_IDENTITY_KEY_PATH` | `<TAU_DATA_DIR>/identity.key` | Persistent libp2p identity (`--ephemeral-identity` to skip). |
| `TAU_PEERSTORE_PATH` | `<TAU_DATA_DIR>/peerstore` | Persisted known-peer store. |
| `TAU_DATA_DIR` | `data` | Node state folder: status file, watchdog log, and the default peerstore and identity key. |
| `TAU_NETWORK_ISOLATED` | `false` | Dial no peer: ignore the bootstrap lists, the stored peers and the addresses learned from peers. Inbound peers can still connect. When an inbound peer disconnects, the node forgets its addresses. The `peers` table stays unchanged. `--isolated` sets it. |

**Mining / validator**

| Var | Default | Meaning |
| --- | --- | --- |
| `TAU_MINING_ENABLED` | `true` | Run the internal block proposer. Set `false` for read nodes. **The standalone Docker image overrides this to `false`**, so the quickstart node does not mine; pass `-e TAU_MINING_ENABLED=true` to mine. |
| `TAU_MINER_PUBKEY` | _(test key)_ | 96-hex validator public key. |
| `TAU_MINER_PRIVKEY` / `_PATH` | — / `data/test_miner.key` | 64-hex signing key (direct value wins over path). |
| `TAU_ALLOW_REMOTE_CREATEBLOCK` | `false` | Allow non-loopback `createblock` RPC (leave off). |

**Governance / consensus** (network-wide)

| Var | Default | Meaning |
| --- | --- | --- |
| `TAU_VALIDATOR_VOTE_QUORUM` | `supermajority` | Default `vote_quorum` baked into genesis by `gen_genesis.py` (`supermajority` = ⌈2N/3⌉, or `majority` = N/2+1). **Runtime nodes read the policy from genesis, not this var.** Set it at genesis with `gen_genesis.py --vote-quorum`. |
| **`TAU_BLOCK_SIGNATURE_SCHEME`** | `bls_g2` | Block signature algorithm. |
| `TAU_GOVERNANCE_OPEN_ADMISSION` | `false` | Allow non-validators into governance (keep off in public). |

Operational extras: `TAU_MAX_MEMPOOL_TXS` (5000), `TAU_MEMPOOL_RULE_LANE_MAX_FRACTION` (0.1; slow-lane share of the mempool), `TAU_BLOCK_MAX_RULE_TXS` (8; proposer-side rule budget, never above the consensus ceiling), `TAU_MAX_CONNECTIONS` (200), `TAU_RATE_LIMIT_PER_PEER` (2.0/s), `TAU_COMM_TIMEOUT` (60s; watchdog kills a stalled in-process interpreter; also the limit on each advisory worker request), `TAU_MINING_BUDGET` (60s; per Tau request while this node builds a block; an overrun defers that transaction), `TAU_VALIDATION_CEILING` (600s; per Tau request while applying a received block; an overrun leaves the block for a later retry), `TAU_WORKER_REQUEST_CEILING` (unset: three times `TAU_VALIDATION_CEILING`, at least 1800s; a set value must not be below `TAU_VALIDATION_CEILING`; per request to a Tau worker that has no other limit, such as genesis, a replay or block-level work, for the write of the request and the read of the answer together; an overrun stops the worker as a lost worker, and the log line names the setting), `TAU_WS_ALLOWED_ORIGINS`, `TAU_WS_CERT_PATH`/`TAU_WS_KEY_PATH` (WSS), `TAU_FORCE_FRESH_START` (crash recovery), `TAU_REBUILD_JOURNAL` (see [Updating a chain that exists](#updating-a-chain-that-exists)). See `config.py` for the full list.

---

## Tau execution mode

Real Tau evaluation is **enabled by default**. Setting `TAU_FORCE_TEST=1` bypasses the real engine and uses a deterministic mock validator path — for development/CI only (the test suite sets it automatically). Booting with `TAU_FORCE_TEST=1` **and** `TAU_ENV=production` is refused.

When native bindings are active (`TAU_USE_DIRECT_BINDINGS=1`, default in Docker), the node holds a single `tau::interpreter` instance and reads state updates from its output streams. The interpreter is process-global and Tau calls are serialized; a watchdog (`TAU_COMM_TIMEOUT`) kills a stalled in-process evaluation, while block evaluation runs in worker processes bounded per request by `TAU_MINING_BUDGET` and `TAU_VALIDATION_CEILING`, and each other worker request by `TAU_WORKER_REQUEST_CEILING`. A native segfault inside a block-evaluation worker is contained: the worker is lost and the attempt is operational, never a verdict on a transaction or a block. The in-process interpreter, which holds the consensus rules and answers the header and eligibility fallbacks, can still take the node process down (see [Security & risk model](#security--risk-model)).

Per-account `o5` policy clauses are evaluated in separate policy worker processes, one pool for block apply, one for admission and one for the `getruleconflict` check. A worker is replaced after 500 builds or 20 000 steps, or once its memory passes 1 GiB, and a worker lost during a call is replaced and the call retried once. A worker that reports an internal error counts as lost. A timeout is a lost worker too. A build or a step that fails on a used worker runs once more on a fresh worker, with the same retry. So a policy request can wait up to three times its limit. Before the request, a memory check of the worker can wait up to `TAU_WORKER_REQUEST_CEILING`. A worker is also dropped after a clause that does not build, because the failed build keeps its stream widths in the worker process.

The node pins the engine configuration at startup (`tau_engine_profile.py`): engine option variables (`TAU_<option>`) are ignored, and the node refuses to start when the engine does not match the tested profile.

---

## Consensus boundary

"Tau-driven" means the Tau program is the **arbiter of the consensus verdict**, but the Python host performs all the cryptography, encoding, and state mechanics the verdict depends on. The split is fixed:

**Tau decides** (verdict output streams):
- `o6` — block validity. The genesis rule is `o6 = i10` — "valid iff the host's cryptographic proof check passed" (see below).
- `o7` — proposer eligibility.
- `o9` — consensus base fee (strict); `o8` — optional user fee (lenient).
- `o5` — user policy on a transfer (`0` = block, `1`/absent = allow). A user's `o5` rule is registered as that account's own policy clause and judges only that account's transfers; **consensus-enforced** at both admission and block apply. A block on any transfer rejects the whole `user_tx`. Lets users express recipient whitelists (`i4`), time-locks (`i5`), and spending limits (`i1`). See [WALLET_USAGE.md](WALLET_USAGE.md).
  Tiered co-signature approvals build on `o5`: a sender requires an approver's signature above an amount threshold, and the transfer parks on-chain until the rule is satisfied. See [docs/approvals.md](docs/approvals.md).
  Changes to the policy itself can be guarded by co-signers too (the rule-change guard), and guards can be stacked into an authority chain of up to four levels, each protecting the one below. See [Guarding policy changes](docs/approvals.md#guarding-policy-changes) and [Authority chains](docs/approvals.md#authority-chains).
  **An `o5` rule is a per-account clause.** A user rule (`operations["0"]`) that writes `o5` is registered as the sender's clause in a per-account registry, replacing the one already registered, and never joins the shared specification. A clause carries no `i12` guard (a reference to `i12` is refused, `CLAUSE_SHAPE`): it is evaluated on its own, only for transfers sent by its owner. See [Rule sharing](#rule-sharing).
  **Fee rules (`o8`) are scoped to the sender** (`UNSCOPED_USER_RULE`, enforced at admission and at block apply): `o8` rules accumulate in one shared specification, so a rule writing `o8` must have exactly the top-level form `always ( (i12[t]:bv[384] = { #x<your pubkey> }:bv[384]) -> ( ... ) ).`, with the submitting account's own sender pubkey (case and leading zeros are ignored). Without that fence, one unconditional or total-form `o8` rule would levy its fee on every account, or override other accounts' fee rules. A rule whose guard names a different account is refused.
  **Rule syntax** (`RULE_FRAGMENT`, `TEMPORAL_REFERENCE`): every user rule, clause body and consensus revision is exactly one `always ( ... ).` unit, checked at admission and again at block apply, including for rules offered, accepted or routed as clauses.
  - Statements are comparisons (`=`, `!=`, `<`, `<=`, `>`, `>=`, `!<`, `!<=`, `!>`, `!>=`; not chained) of bitvector expressions, combined with `!`, `&&`, `^^`, `||`, `<-`, `->`, `<->` and `cond ? a : b` (loosest). Chains of `->`, `<-`, `<->` and nested conditionals take parentheses.
  - Expressions use `+ - * / % & | ^ !| !^ !& << >>` and a postfix `'`. Different operators in one expression take parentheses, `*`, `/` and `%` need a constant operand, and a chain is allowed only for `+ * & | ^`.
  - A stream is written `i<N>[t]:bv[W]` or `o<N>[t]:bv[W]`: no spaces before `[`, no spaces inside `[t]`, the current step only (`i1[t-1]` or `i1[0]` is `TEMPORAL_REFERENCE`), no leading zeros in `N`.
  - A constant is `{ 10 }:bv[W]`, `{ #xF0 }:bv[W]` or `{ #b101 }:bv[W]` and must fit `W`; `0` and `1` may omit the type. `W` is 1 to 384 and one stream keeps one width within a rule.
  - Definitions, quantifiers, other streams (`u`, `this`) and every other construct are refused.

  **Shared rule budget** (`RULE_BUDGET`): every accepted `user_tx` rule that joins the shared specification counts against a budget, repeats included (the same text accepted three times counts three times); `o5` clauses, offers, accepts and governance revisions are excluded. The usage counters never decrease. A rule is refused, at admission and again at block apply, when it exceeds any of six limits: `occurrences` (default 10 rules since genesis), `total_nodes` (80 nodes across those rules), `rule_nodes` (32 nodes in one rule), `rule_depth` (8 levels), `rule_bytes` (1024 bytes of normalised text) and `width` (384, the widest `bv[N]`). Parentheses do not count as nodes. Governance changes the limits through a `host_contract_patch` carrying a complete `shared_rule_limits` object with all six keys; a patch never touches the counters, and a limit lowered below current usage only refuses further rules. The limits and both counters are bound into the state hash.

**Python host enforces _before_ Tau** (the inputs Tau trusts):
- Transaction BLS signature verification + canonical decoding (`commands/sendtx.py` at admission, and again for every transaction at block apply).
- **Block proposer signature** — `Block.verify_consensus_proof()` verifies the proposer's BLS signature over the canonical header and feeds the result to Tau as `i10`; the `o6 = i10` rule then rejects an unsigned/forged block. Validator-set membership alone proves only that the named proposer is _listed_, not that the sender holds its key — the signature check is what binds them.
- Proposer ∈ active validator set (`consensus/engine.py`).
- Per-account sequence, expiration, `fee_limit` admission estimate, and DoS size bounds (`consensus/admission.py`).
- Canonical Tau input-stream construction (heights, timestamps, ids).

**Python host enforces _after_ Tau** (applying the verdict):
- Account balance/sequence updates and fee charging as a single staged overlay, committed only if the tx stays accepted (all-or-nothing).
- Supply-conservation invariant (no mint/burn) — a mismatch raises, it does not silently continue.
- Governance lifecycle: quorum tally, **activation-delay floor**, and height transitions.
- `state_hash` computation and **exact-match** comparison against the block header.

**If Tau and Python disagree:**
- The host **may reject a Tau-valid block** — a wrong `state_hash`, a supply violation, a proposer not in the set, or a failed signature reject the block regardless of the Tau verdict.
- The host does **not** accept anything the Tau verdict failed: `o6 == 0` (with no `require_bls_sig` escape clause) ⇒ rejected.
- An invalid consensus fee (`o9`) raises `FeeRuleError`: the proposer aborts the round and validators **defer** the block — it is simply not committed and can be re-offered later (there is no negative cache; a persistently-bad voted-in rule can therefore halt progress at that height until governance corrects it).

**Non-consensus local policy** (may differ per node without forking): mempool size/eviction, rate limits, gossip/DHT discovery, log verbosity, RPC bind address.

---

## State hash & canonical encoding

Every block commits to its full post-state via `state_hash` and to its body via `merkle_root`. Both must be reproduced bit-for-bit by every node, so the encodings are fixed.

**State hash** (`consensus/state.py::compute_consensus_state_hash`):

```
state_hash = BLAKE3(
    consensus_rules_text  ||   # active consensus Tau program (UTF-8)
    application_rules_text ||   # active application Tau program (UTF-8)
    accounts_hash         ||   # SHA-256(canonical_json({"balances":…,"sequences":…}))
    consensus_meta_hash        # BLAKE3(encode_consensus_meta(…))
)
```

`consensus_meta_hash` binds the **active validator set, pending governance updates, votes, the activation schedule (with heights), and the resolved `vote_quorum` policy**. So `state_hash` commits to: account balances, sequence numbers, both rule programs (hence the fee policy, which the rules emit), the validator set, all in-flight governance, and the quorum policy. All collections are canonically sorted before hashing.

**Deliberately _not_ in `state_hash`:**
- `network_id` / `genesis_hash` — bound separately: the genesis hash is fixed by the `previous_hash` chain back to block 0, and both are enforced at the P2P handshake.
- `state_locator` — a DHT lookup hint, not consensus data.
- `consensus_proof` (the block signature) and the mempool — not state.

> **Breaking change:** the `vote_quorum` policy is now folded into `state_hash` (previously it was not, which allowed two nodes with different quorum config to agree on the hash while computing different governance outcomes). Genesis artifacts and chains created before this change are incompatible — regenerate with `scripts/gen_genesis.py`.

**Canonical identifiers:**

| Identifier | Function → hash | Encoding |
| --- | --- | --- |
| Block hash | `BlockHeader.canonical_bytes` → SHA-256 | Fixed big-endian binary: `block_number`(8B) ‖ `previous_hash`(32B) ‖ `timestamp`(8B) ‖ `merkle_root`(32B) ‖ `proposer_pubkey`(48B, omitted if empty) ‖ `state_hash`(32B). Excludes `state_locator`, `consensus_proof`. |
| `tx_id` | `compute_tx_hash` → SHA-256 | Compact sorted-key JSON of the **whole transaction, including `signature`**. |
| `merkle_root` | `compute_merkle_root` → SHA-256 | Leaves = `tx_id`s; odd levels duplicate the last node; empty tree = `SHA-256("")`. |
| `update_id` | `compute_update_id` → BLAKE3 | Length-prefixed binary over `(rule_revisions, activate_at_height, host_contract_patch)`; excludes signature/sequence/fee. |

**Determinism caveats — clients must match the host byte-for-byte:**
- Token amounts and `fee_limit` travel as **decimal strings**, and `tx_id`/signatures are computed over the raw JSON **without type-normalization**. A client that sends `100` instead of `"100"`, or uppercase hex, produces a different `tx_id` and signature. **Always send amounts as strings and pubkeys/hashes as lowercase hex.**
- Hashed JSON is always `sort_keys=True, separators=(",",":")`. Timestamps are integer seconds (no timezone, no float). No floats appear in any hashed payload.

---

## Cryptography & signatures

- **Scheme:** BLS12-381 **`G2Basic`** (IETF basic scheme, DST `…G2_XMD:SHA-256_SSWU_RO_NUL_`). Public keys are **G1, 48 bytes / 96 lowercase hex**; signatures are **G2, 96 bytes**; private keys are 32 bytes / 64 hex. `TAU_BLOCK_SIGNATURE_SCHEME=bls_g2` is descriptive metadata — the scheme is fixed in code.
- **Validation:** transaction signatures and block header proofs are verified by `consensus/bls.py` on `py_arkworks_bls12381`, which rejects non-canonical point encodings and the **point at infinity** and runs public-key and signature **subgroup checks**. Transaction ingest additionally requires `sender_pubkey` and both transfer addresses to be valid G1 public keys (`TX_INVALID` otherwise). Malformed keys/signatures fail closed (`INVALID_SIGNATURE`).
- **Verified twice:** every transaction signature is checked at admission and again at block apply, for every transaction type. At apply a bad signature rejects only that transaction (receipt reason `invalid_signature`) and the block stays valid.
- **Signed payloads:**
  - Transaction → `SHA-256` of canonical JSON of `{sender_pubkey, sequence_number, expiration_time, expire_at_height, fee_limit, tx_type, …type-specific}`. `tx_type` **is** signed, so a `user_tx` signature cannot be replayed as a governance vote. `expire_at_height` is signed whenever present, and required on anything new: the wall-clock `expiration_time` is rechecked at apply against the block **timestamp**, which the proposer picks, so the height is the deadline a proposer cannot move.
  - Block header → `SHA-256` of `BlockHeader.canonical_bytes()`, verified by `Block.verify_consensus_proof()`.

> ⚠️ **No cross-network / version domain separation (replay risk).** Signed payloads do **not** include `network_id`, `genesis_hash`, or a protocol version, and there is no explicit `tx`-vs-`block` domain tag (they are separated only implicitly by incompatible encodings). A transaction signed for one Tau network is cryptographically valid on any other network where the same keypair is funded. **Do not reuse account/validator keys across networks.** Adding explicit domain tags (e.g. `TAU_TESTNET_TX_V1 | network_id | genesis_hash | tx_type | body`) is planned and will be a breaking signature-format change.

---

## Transaction fees

Fees are sourced from the Tau consensus rules and votable by validators — no separate fee machinery.

- **Consensus fee (`o9`, strict).** Active consensus rules emit the base fee on stream `o9` (genesis default `always (o9[t]:bv[24] = { #x00000a }:bv[24]).` → 10/step). Change it via a `consensus_rule_update` carrying the full new consensus spec, voted to its activation height. Absent `o9` → fee model inactive (0). A present-but-invalid `o9` is a consensus failure: proposers abort the round and validators defer the block rather than guess.
- **User custom fee (`o8`, lenient).** User application rules may add a per-transfer fee on `o8`. Absent → 0 silently; invalid → 0 with a node-side warning. **Must be fenced to the sender's own key**, as `always ( (i12[t]:bv[384] = { #x<your pubkey> }:bv[384]) -> (o8[t]:bv[24] = { #x000003 }:bv[24]) ).`, enforced at admission and block apply as `UNSCOPED_USER_RULE`: `o8` rules accumulate in one shared specification, so a flat unconditional rule would levy a fee on every user_tx on the network, not just the author's.
- **Total:** `total_fee = Σ over the tx's Tau steps of (o9 + o8)` — one step per transfer; a transfer-less `user_tx` is charged one fee-query step. Multi-transfer txs pay N× by design.
- **`fee_limit` is a cap.** Rejected (at admission and in-block) if `total_fee > fee_limit`; the sender pays `total_fee`, not the cap. Every tx carries a valid `fee_limit`; **only `user_tx` is charged** (validators never need funds to govern).
- **Credited to** `block.header.proposer_pubkey`, or to a governance-set `fee_beneficiary` when one is active — a `host_contract_patch` carrying `"fee_beneficiary": "<96-hex>"` routes the levy to a fixed account (e.g. a treasury); `"proposer"` reverts to the default. Pinnable at genesis with `--fee-beneficiary`, readable from `getgovernance`. A patch activating at height H governs H+1 onward, because height transitions run after transactions execute. **Charge-on-inclusion:** a fee-rejected tx pays nothing (no writes, no nonce bump). Sender must cover `Σ transfers + total_fee`.
- **Determinism note:** during block application the node feeds real values on `i1` (amount), `i3`/`i4` (from/to pubkeys `bv[384]`), `i5` (block timestamp), `i12` (sender pubkey) and the tx's custom inputs. The node refuses a step when a value is no number that its stream can hold. The accepted rules give the width of the stream. This applies also when no rule needs the value. **`i2` (balance) is the sender's balance at the parent block**, frozen for the whole block, so proposer and verifier agree and a balance-reading **policy** (`o5`) rule is deterministic — a min-balance floor is expressible (issue #20). Two transfers from one sender in a block see the same pre-block balance, so a floor does not compound within it. Admission evaluates `i2` against the current head, which is advisory in the same sense as `i5`; that drift only matters for fees, so rule text reading `i2` is rejected when it also writes `o8`, and consensus `o9` revisions reading `i2` stay rejected. `i3`/`i4`/`i5` are immutable-per-transfer / consensus-injected, hence identical at admission and apply, and may be read freely. A fee rule fences on its author's `i12`; a policy clause needs no scope, so it gates on `i4`/`i5` and tiers on `i1`. Admission error `FEE_LIMIT_TOO_LOW` returns the computed `required_fee`.
- **Mempool priority** is by admission-time estimate (`estimated_fee DESC, fee_limit DESC, received_at ASC`); inflating `fee_limit` does not buy priority.
- **Limitations:** percentage fees are **not yet confirmed expressible** — flat fees and comparison-ladder tiers are what this node has actually exercised. The long-standing claim was that the deployed tau-lang does not verify multiplication, but `bf_mul`/`bf_div`/`bf_shl`/`bf_shr` are all in the grammar, so that premise is unverified rather than established. `tests/test_o9_arithmetic_probe_native.py` settles it against the real engine; it needs native bindings built for the interpreter running the suite. Note a computed `o9` needs no width change — the live rule is already `bv[24]`, and Tau arithmetic unifies operands within one bv family. User rule text referencing `o6`/`o7`/`o9` is rejected at admission, as is a **fee** rule reading `i2`.

---

## Governance

Consensus rules and the validator set change **only** through on-chain governance. A `consensus_rule_update` carries the full new consensus spec (plus an optional `host_contract_patch` for validator add/remove); `consensus_rule_vote`s approve it. Update identity is `update_id = BLAKE3(rule_revisions, activate_at_height, host_contract_patch)` (signature / sequence / fee excluded), so the id is canonical and collision-resistant. A revision that mentions `o5` or `o8` must type every mention `bv[24]`; admission refuses it with `WIDTH_MISMATCH`, and block apply does not record it.

**Lifecycle:**

```
submitted ──(quorum reached)──> scheduled ──(height ≥ activate_at_height)──> active ──> archived
    │
    └──(activate_at_height passes while still pending)──> expired (archived)
```

- **Quorum** — promotion to `scheduled` needs votes ≥ `approval_threshold` = ⌈2N/3⌉ (`supermajority`) or N/2+1 (`majority`), where N is the **current** active validator set and the policy comes from genesis (bound into the state hash). A validator cannot vote twice (votes are a set); only active validators count — a non-validator vote inside a block is a deterministic no-op, and a forged one is rejected at apply.
- **Activation delay** — enforced at admission **and** at block application: `activate_at_height ≥ inclusion_height + N`. A crafted block cannot reach quorum and activate in the same block.
- **Expiry** — a pending update whose `activate_at_height` arrives before quorum is archived, not activated.
- **Safety** — a revision that fails to compile is rejected at admission (isolated staging compile) and again at activation; an activated rule emitting an invalid `o9` halts progress until further governance (see [Security & risk model](#security--risk-model)). Governance txs still require a valid signature, sequence, and expiration; they carry fee 0 and therefore sort **below** any paid user tx.

## Rule sharing

A user can send a Tau rule to another user, who reviews it and either accepts it as their own policy clause or rejects it. Three transaction types carry the lifecycle:

| type | fields beyond the common five | lane |
|---|---|---|
| `rule_offer` | `recipient_pubkey`, `rule_text`, `expire_at_height` | slow |
| `rule_offer_accept` | `offer_id`, `rule_text` (repeated verbatim) | slow |
| `rule_offer_reject` | `offer_id` | fast |

Offer identity is `offer_id = BLAKE3(offerer, recipient, rule_text, expire_at_height)` — sequence, fee and signature excluded, so the id is a property of the offer rather than of the transaction that carried it. All three types **pay fees** (governance's exemption exists so validators never need funds to govern, which does not apply here; the alternative is free rule spam).

```
                       ┌──────────────────────────────────────────┐
   rule_offer          │                                          │
  ────────────────▶ offered ──rule_offer_accept──▶ accepted ───────┤
                       │                                          │ resolved set
                       ├──rule_offer_reject──────▶ rejected  ──────┤ (bound into
                       │                                          │  the state hash)
                       └──height ≥ expire_at_height──▶ expired ────┘
```

### Where an accepted rule lives

An accepted rule does not join the shared specification. The node keeps a registry `(account, target stream) -> clause body`; accepting an offer registers the offered rule as the acceptor's clause, and a user rule that writes `o5` (`operations["0"]`) is registered as the sender's clause in the same way. Each account holds one clause per stream, and a new one replaces the registered one. Nothing limits how many accounts hold a clause.

A clause is judged on its own rather than guarded and appended to the shared specification, for two reasons measured on the real engine (pinned by `tests/test_rule_scoping_native.py`):

1. An output stream that no rule constrains for a given input still **materializes**, with an arbitrary witness — observed as `0`, which for `o5` is exactly `USER_POLICY_BLOCK_VALUE`. So `always ( (i12[t]:bv[384] = A) -> (o5[t]:bv[24] = 1) ).` gives A its intended value and gives **everyone else** a materialized block.
2. Two total-form rules on the same stream do not compose: conjoined the spec is unsatisfiable and the interpreter fails to build; fed sequentially through `i0` the later one silently **supersedes** the earlier.

**How a clause judges a transfer.** The clause is evaluated as `always ( <body> ).`, in a policy worker, and only for transfers sent by its owner, so it carries no sender guard. A transfer is blocked when the main interpreter yields `o5 = 0` (the consensus rules) or the sender's registered clause yields `o5 = 0` on the same transfer inputs; an account with no clause adds nothing. The check runs at admission, at block apply (ordinary and parked approval transfers alike) and in the approval preview. If the engine refuses to evaluate a registered clause for particular inputs — for example a value that does not fit the width the clause declared for that stream — the transfer is blocked.

**What a clause must satisfy.** The same screens run at admission and at block apply, for offered, accepted and self-submitted clauses:

- exactly one `always ( ... ).` unit in the admitted rule syntax (see **Rule syntax** under Tau-driven consensus);
- no reference to `i12`;
- no reference to any step but `[t]`;
- every stream mention written `xN[t]:bv[W]` with an explicit width, and one width per stream within the body; `o5` at `bv[24]`, approval slots (`i18`–`i25`) at `bv[384]`;
- writes `o5` and no other stream; consensus-owned streams (`o0`–`o4`, `o6`–`o9`) are refused;
- no reference to the reserved input streams `i13`–`i15`;
- at most 32 comparisons and 32 levels of parentheses, and at most 8 KiB of rule text.

A clause may read `i1` (amount), `i2` (sender balance at the parent block), `i3`/`i4` (from/to pubkeys), `i5` (block timestamp), the approval slots and custom inputs. Custom inputs for a clause start at `i26`; a parked approval request takes its custom inputs from key 26 up.

Registration also needs the engine to build the clause and step it once. A clause that does not build, or that reads no input stream (a constant such as an unconditional block), is refused: `TX_REJECTED` at admission, a hard reject with receipt reason `rule_not_applied` at block apply. To block everything, test a condition on an input, such as amount above zero.

**Revoking.** Submitting the neutral clause `always ( (o5[t]:bv[24] = { #x000001 }:bv[24]) ).` removes the sender's clause. An `o5` rule cannot share a transaction with transfers (`RULE_WITH_TRANSFERS`), and changing or revoking a policy fails the sender's open approval requests.

**Cost.** Per transfer from an account that has a clause, one clause evaluation: about 3 ms for a small clause and about 10 ms at the 32-comparison limit. Building a clause on first use takes about 0.07 s at 8 comparisons and about 0.4 s at 32. These figures were measured on one reference engine build and do not depend on how many accounts hold clauses.

**Caveats.** Offer caps are frozen constants, not config, because a per-node value would let honest nodes disagree about admissibility: 8 KiB per rule, 32 pending offers per recipient, 16 per offerer, and a 100 000-block maximum offer window. Rule transactions count against the per-block rule budget (see [Mempool policy](#mempool-policy)).

### Checking conflict status

`getruleconflict <offer_id>` returns a layered report. It is **advisory and node-local** and never gates a transaction: it depends on process-local state (per-stream bitvector typing is process-global and sticky, and the shrink width derives from the node's own intern table), the engine build is explicitly unstable, and the cost is unbounded — binding it to block validity would turn a heavy rule into a chain halt.

| layer | what it proves |
|---|---|
| `shape` | one `always` unit writing one permitted stream |
| `reserved_domains` | does not write consensus-owned streams, read mocked inputs, or touch reserved inputs |
| `registry_collision` | whether you already hold a clause on this stream (accepting **replaces** it), and who else holds one |
| `bv_widths` | the same stream declared at two bitvector widths, compared statically so the live interpreter's typing is never touched |
| `compile` | the clause builds as `always ( <body> ).` in a policy worker: `ok`, `conflict` (the clause text does not build) or `unknown` (no verdict) — see below |
| `unrealizable` | `clean` (empty core), `conflict` (with the clashing conjuncts in `core`) or `unknown` (no verdict) — see below |

Because each account's clause is evaluated on its own, clauses of different accounts never conflict, which is what makes `registry_collision` a decidable question rather than a guess.

**Contradictions.** The `unrealizable` layer runs tau-lang's `unsat_core` on the same `always ( <body> ).` spec, in the same policy worker pool and under the same one-at-a-time gate as `compile`. This pool serves only the conflict check, so the check never touches the admission worker. It runs also when the clause does not build, because the core then names the conjuncts that make it fail. An empty core gives `clean`. A non-empty core gives `conflict` and lists the conjuncts that cannot hold together. No verdict, a lost or timed-out worker or a busy gate gives `unknown`, never `clean`. A `compile` or `unrealizable` layer with `"retry": true` has no verdict now, but a later call can give one. A missing core gets no `retry` only when the engine names a cause and each cause depends on the clause text alone: a parse, type, missing-type, argument, stream, unknown-character-class or unsupported-operation error, or an unsatisfiable spec. A limit, a solver error, an internal error or a warning of the engine gives `retry`. The `compile` layer uses the same rule for a clause that does not build. Such a clause gives `conflict` when each cause of the engine depends on the clause text alone, and also when the clause reads no input stream. Each other cause gives `unknown` with `retry`. The node caches each report until the offer, its status, the rules or the clause registry change. It does not cache a report that has a layer with `retry`, with one exception: when each such layer comes from a timeout of the policy worker, the node keeps the report for five minutes, so that repeated calls for one slow offer do not start the same slow check again. When the clause does not build and the core is empty, the `clean` detail says that the compile error has another cause. The layer shows each warning of the engine in its detail. With a non-empty core, a warning means that the core may not be minimal. With `TAU_FORCE_TEST=1`, the mock evaluator has no engine, so the layer is `unknown`.

### State-hash binding

The offer book and clause registry are folded into `consensus_meta.mechanism_specific_metadata` as `rule_offers_root` and `rule_clauses_root`, emitted **only while the book is non-empty** — the same hash-compat gate `eligibility_mode` uses. So genesis stays byte-identical and **no regenesis is required**; the first offer makes an un-upgraded node diverge loudly (state-hash mismatch, block rejected) rather than silently. The only coordination requirement is that nodes upgrade before the first offer lands. `rule_text` and an offer's terminal status are node-local durability for the read RPCs and are deliberately **not** hashed. The clause registry root is updated per change, so hashing it costs the same however many clauses are registered.

Offer bounds and cap breaches at block apply are **soft no-ops** with a receipt log, so block validity stays a function of the block alone. A clause that fails a screen or does not build hard-rejects its transaction (receipt reason `rule_not_applied`) without invalidating the block.

## Retractable transfers

Long-form guide: [docs/retractable.md](docs/retractable.md).

A `retractable_transfer` parks funds in escrow until a **release point**, either a block height (`release_at_height`) or a Unix time (`release_at_time`). Until then the sender can `retract_transfer` and the escrow comes back. At the release point the funds go to the recipient without anyone sending another transaction.

```bash
tau-testnet retractable send --key alice --to <recipient_pubkey> --amount 10 --release-in 20      # 20 blocks after the next one
tau-testnet retractable send --key alice --to <recipient_pubkey> --amount 10 --release-at-height 5000
tau-testnet retractable send --key alice --to <recipient_pubkey> --amount 10 --release-after 3600   # seconds from now
tau-testnet retractable list --key alice --role out        # open entries (and queued parks/retracts)
tau-testnet retractable show <retractable_id>              # open, released or retracted
tau-testnet retractable retract --key alice <retractable_id>
tau-testnet retractable id --from-pubkey <alice_pubkey> --to <recipient_pubkey> --amount 10 \
    --sequence 7 --release-at-height 5000
```

Semantics:

- **Park.** The amount leaves the sender's balance when the park is mined and sits in escrow. The park passes the same gates as an ordinary transfer (the sender's `o5` policy with empty approval slots, the fee step, the balance), so scheduling cannot bypass a co-sign policy. The fee is charged once at park time and never refunded. Escrowed funds are not balance, so they do not count as stake.
- **Retract.** Only the sender, feeless, valid while the block is strictly before the release point. The escrow returns to the sender.
- **Release.** The first block with `height >= release_at_height`, or whose header timestamp is `>= release_at_time`, pays the recipient in an end-of-block sweep. Retract (`<`) and release (`>=`) cannot both happen in one block.
- **Id.** Content-derived from sender, recipient, amount, sequence number and release point, so `retractable id` and `getretractableid` can compute it before the park is signed. The id is printed by `retractable send`.
- **Caps.** 16 open entries per sender, 4096 in total, and a release point at most 100 000 blocks or 90 days ahead. A park's own deadline is capped at its release point (the CLI clamps it), so a park is never mined at or after its release.
- **Reads.** `getretractable`, `getretractables`, `getretractableid`; `gettxstatus` reports a confirmed park's id and state; `getaccountstate` reports `escrowed_out` and `escrowed_in`.

Timing caveats:

- A block timestamp is chosen by its proposer, within the parent's timestamp and local clock + 120 s. A time-based release can land up to about two minutes early, and a retract near a time deadline is judged by the block's timestamp. Height-based release points are exact.
- Height does not advance on an idle chain. The miner wakes to seal the one block that crosses a due release point; it does not fast-forward height. For an idle chain, prefer a time-based release.
- A retract must be **included in a block** before the release point, not merely sent. A feeless retract sorts last in the mempool under backlog, so retract with margin.

**Upgrade.** This adds a field to the consensus metadata hash with no activation flag, so it needs a regenesis and every node on the same build. An older binary forks at the first park block.

## Mempool policy

- **Lanes** — every tx is classified `fast` (coin transfers) or `slow` (anything carrying Tau rule text: `rule_offer`, `rule_offer_accept`, `consensus_rule_update`, or a `user_tx` with a non-empty `operations["0"]`). A `user_tx` carrying both a rule and transfers is `slow` — the signature covers the whole payload, so it cannot be split. Applying a rule builds or recompiles Tau state, which costs far more than a transfer's one cheap step; without separation a burst of rule work delays every queued transfer. Fee priority cannot express the split, because a rule emits its own `o8` user fee and can therefore price itself to the front of the queue.
- **Selection order** — the fast lane is filled first, then the slow lane up to a quota. Within each lane the order is unchanged: `estimated_fee DESC, fee_limit DESC, received_at ASC`. Inflating `fee_limit` does not outrank a higher estimate. Selection is proposer-local policy — validators replay the stored block body order — so lane ordering cannot fork.
- **Sequences** — admission checks projected (confirmed + pending) state; a sender may stack contiguous sequences, but a **gap is rejected**. There is **no replacement / RBF** — a stuck low-fee tx must expire or be evicted, not be replaced.
- **Duplicates** — a repeat `tx_id` is idempotently ignored.
- **Capacity & eviction** — the cap is `TAU_MAX_MEMPOOL_TXS` (default 5000), enforced on both the soft admission pre-check and the DB-layer eviction, each counting pending rows only. Eviction is **quota-first**: the slow lane may hold at most `TAU_MEMPOOL_RULE_LANE_MAX_FRACTION` of the cap (default 0.1) and overflow inside it is evicted from its own rows, so a burst of rule transactions cannot evict queued fee-paying transfers. Before any eviction, the rows that a canonical block already holds leave the mempool, and these rows do not count while their sweep is owed. Otherwise the **oldest pending** tx is evicted (FIFO, fee-blind; reserved txs are never evicted).
- **Per-block rule budget** — a block may carry at most `max_rule_txs_per_block` rule transactions (default 8, governance-patchable, bound into the state hash when non-default): every rule-sharing transaction, and every `user_tx` carrying a rule in `operations["0"]`. This is **block validity**, not policy: without it a proposer could author a block every validator times out on. A proposer may be more conservative via `TAU_BLOCK_MAX_RULE_TXS`, never more permissive.
- **Sequence contiguity under quotas** — lane quotas can leave a sender's lower-numbered tx behind while including a higher one. The engine hard-rejects such a gap and the tx would be disposed with the block, so the builder defers the whole sender instead and it waits for its predecessor.
- **Expiry** — expired txs are pruned opportunistically on insert (no background reaper).
- **Persistence** — the mempool survives restart (same SQLite file) and is not re-validated on boot.
- **Re-validation** — the proposer fully re-executes and re-validates every tx at block-build time, so admission is best-effort, not authoritative.

## Features

- **Tau-driven pluggable consensus** — block validity (`o6`) and proposer eligibility (`o7`) decided by living `consensus_rules`; fully on-chain governance via `consensus_rule_update` / `consensus_rule_vote` with activation delays and a vote quorum.
- **On-chain PoA validator set** — proposers are gated against the active validator set; set membership changes only through governance.
- **Persistent blockchain & fork choice** — SQLite-backed chain, multiple competing tips, heaviest-valid-branch fork choice with deterministic tie-break, seamless reorgs (revert/re-apply state).
- **P2P networking (libp2p)** — protocols: `handshake`, `ping`, `sync`, `blocks`, `tx`, `gossip`; gossip topics `tau/blocks/1.0.0` and `tau/transactions/1.0.0`; genesis-hash handshake gate; bootstrap retry/backoff; NAT announce addresses; DHT-backed state/provider records. Block numbers are **0-indexed**; sync decisions use `head_hash`, not just `head_number`.
- **Authenticated transactions & blocks** — BLS12-381 signatures over canonical payloads ([details](#cryptography--signatures)); transactions carry per-account sequence numbers (replay protection) and expiration; blocks carry a proposer signature verified before they affect the head. Signatures are **not yet domain-separated across networks** — see the replay-risk note in [Cryptography & signatures](#cryptography--signatures).
- **Typed transactions** — `user_tx`, `consensus_rule_update`, `consensus_rule_vote`, `rule_offer`, `rule_offer_accept`, `rule_offer_reject`; common fields `sender_pubkey`, `sequence_number`, `expiration_time`, `expire_at_height`, `fee_limit`, `signature`.
- **Rule sharing** — send a Tau rule to another user, who checks its conflict status and then accepts it into their own specification or rejects it. See [Rule sharing](#rule-sharing).
- **Transaction lanes** — coin transfers and rule-bearing transactions are selected, evicted and gossiped under separate quotas, so rule work cannot delay transfers. See [Mempool policy](#mempool-policy).
- **Hardening** — block proposer-signature verification, governance vote-quorum bound into the state hash, consensus-enforced activation delay, genesis-hash handshake gate; SQLite WAL + busy timeout, refuse-to-start on schema drift (no silent data loss), mempool size cap + expiry pruning, admission size limits, production guards on dev/test flags.

### DHT configuration & gossip health

The libp2p DHT layer exposes runtime knobs through `NetworkConfig`:

| Option | Default | Purpose |
| --- | --- | --- |
| `dht_refresh_interval` | `60.0` | Seconds between routing-table refreshes. |
| `dht_bucket_refresh_interval` | `dht_refresh_interval` | Stale-peer refresh/eviction interval. |
| `dht_bucket_refresh_limit` | `8` | Max stale peers revalidated per cycle. |
| `dht_stale_peer_threshold` | `3600.0` | Age before a peer is considered stale. |
| `dht_opportunistic_cooldown` | `120.0` | Min time between reseeding the same gossip/handshake-discovered peer. |
| `gossip_health_window` | `120.0` | Sliding window for `get_metrics_snapshot()` gossip health. |

`NetworkService.get_metrics_snapshot()` (or the periodic `[metrics]` log line) reports gossip activity, routing-table counts, and bucket refresh results.

---

## Response envelope

Node commands reply with a single-line JSON envelope (TCP appends `\r\n`; WebSocket emits it raw):

```json
{"status":"ok","command":"getbalance","data":{"address":"a63b...ea73","balance":"1000","faucet_pending":false}}
{"status":"error","command":"sendtx","error":{"code":"INVALID_SEQUENCE","message":"Invalid sequence number: expected 5, got 4.","details":{"expected":5,"received":4}}}
```

- `status` is `"ok"` or `"error"`; `command` echoes the request; `data` on success, `error.code`/`error.message`(+`details`) on failure.
- Types: addresses/hashes/IDs and token amounts are **strings** (overflow-safe); counts/heights/sequence numbers are integers; timestamps are ISO 8601 strings.
- Error codes: `INVALID_PARAMS`, `PARSE_ERROR`, `INVALID_SIGNATURE`, `INVALID_SEQUENCE`, `TX_EXPIRED`, `TX_REJECTED`, `TX_INVALID`, `FEE_LIMIT_TOO_LOW`, `FEE_RULE_ERROR`, `INSUFFICIENT_FUNDS`, `DUPLICATE_UPDATE`, `UNSCOPED_USER_RULE`, `TEMPORAL_REFERENCE`, `RULE_FRAGMENT`, `RULE_BUDGET`, `ADMISSION_TIMEOUT`, `ADMISSION_UNAVAILABLE`, `ESTIMATE_BUSY`, `APPROVAL_NOT_NEEDED`, `MINING_NOT_ELIGIBLE`, `MINING_BUSY`, `MEMPOOL_EMPTY`, `MEMPOOL_FULL`, `MINING_CONFIG_ERROR`, `MINING_FAILED`, `BLOCK_NOT_CREATED`, `GOVERNANCE_ERROR`, `OFFER_UNKNOWN`, `FORBIDDEN`, `COMM_TIMEOUT`, `TIMEOUT`, `UNKNOWN_COMMAND`, `RATE_LIMITED`, `INTERNAL_ERROR`.
- With isolated admission, `sendtx` checks the funds of a `user_tx` with
  transfers and of a `retractable_transfer` before it builds the evaluation.
  `INSUFFICIENT_FUNDS` from this check has no fee in `details.required`. After
  the evaluation, the same error code covers the transfers and the estimated
  fee.
- `DUPLICATE_UPDATE` carries `details.update_id` and `details.lifecycle_state`, so a
  wallet retrying a `consensus_rule_update` can tell "already landed" from a real
  rejection. `ADMISSION_TIMEOUT` / `ADMISSION_UNAVAILABLE` mean the isolated rule
  compile exceeded its bound or could not be run — the transaction was not admitted,
  and a retry is reasonable. The compile also cannot run while the Tau engine of the
  node is not ready. `sendtx` also gives `ADMISSION_UNAVAILABLE` when the chain
  head changes during admission, and the sequence number or the balance of the sender
  does not fit the new head. This admission adds no row in that case. A new block with
  the same rules keeps the check of a rule text. When a block changes the rules, or a
  reorg switches the node to another branch during the check, the node checks the
  transaction again, at most 3 times. After that, it gives `ADMISSION_UNAVAILABLE`.
  The repeated checks get only the time that the first check leaves of
  `TAU_ADMISSION_BUDGET`. In the first check, each step has the full budget. A reorg
  first replays the new branch. This can take long, and with isolated admission each
  transaction gets its normal check in that time. Then it switches the node to the new
  branch, which is short. In that short time, a transaction that needs a Tau step gets
  `ADMISSION_UNAVAILABLE`: a transfer, a custom input, a user rule (operation `"0"`) and
  each other transaction that pays a fee. Send it again.
  `ADMISSION_UNAVAILABLE` also comes when the engine refuses a step on the shrunk
  evaluator of this node and a full-width evaluator does not refuse it.
  `TX_REJECTED` for a refused step means that both refuse it.
- After a reorg, the node checks the transactions of the lost branch again on the new
  tip, with the checks of `sendtx`: the rule, the custom inputs, the transfers, the fee
  limit and the funds. It checks each transaction alone. It drops a transaction that a
  check refuses there. `gettxstatus` gives the code of the drop. A restored transaction
  gets its estimated fee on the new tip.
  A transaction that is still in the mempool stays there with no new check.
  When another queued transaction of the same sender has the same sequence number,
  the queued transaction stays, and the node drops the transaction of the lost branch
  with `INVALID_SEQUENCE`.
  From the reorg until the end of the check, `gettxstatus` gives `restoring` for the
  transaction, also when an earlier drop of it has a record.
  The check runs on its own thread after the reorg, so the sync and the block
  production do not wait for it.
- When the node cannot check a transaction of the lost branch now, it checks it again
  later. When all 4 admission slots are busy, the check waits for a free slot and uses
  no try. When Tau is not ready, the check of a rule waits for Tau and uses no try. On a
  node with isolated admission, the checks of the other senders go on in that time.
  When another reorg switches the node, a check that runs a Tau step waits for the end of
  the switch and uses no try. A transaction with no Tau step does not wait for it.
  After another failure of the node, for example a lost Tau worker or a time-out after
  a full admission budget, the check waits one admission budget, and the third such
  failure drops the transaction. The later transactions of the same sender wait with
  it. After 10 admission budgets from the reorg (10 minutes with the default budget),
  the node checks the transaction no more. It drops the transaction with the code of
  its last check, unless a client sent it again and it is in the mempool. An
  unchecked transaction gets one check also after that time, when the node can do
  it. Each reorg checks at most `TAU_REORG_RESTORE_MAX_VERIFY`
  of its own transactions, the first sequences of each sender first, and drops the
  others with `RESTORE_LIMIT`. The waiting transactions of an earlier reorg do not
  count. While a transaction waits, `gettxstatus` gives `restoring`. The node keeps the
  waiting transactions only in
  memory: a stop or a restart of the node loses them, and they get no drop record.
  After that, `gettxstatus` gives an older drop record of the hash, or `unknown`.
- When a transaction needs a wider shrink width, the client gets `ADMISSION_UNAVAILABLE`.
  Then the node restarts its process to grow the width, and is away for one boot.
  Send the transaction again after the node is back. When the restore after a reorg
  meets such a transaction, or the node owes that restart, the restore checks no more
  transactions. It drops each transaction that is not restored with
  `ADMISSION_UNAVAILABLE`, so `gettxstatus` gives that code after the restart.
- The `hello version=N` handshake stays plain text (versions 1 and 2).

**`createblock`** takes one optional argument: `createblock allow-empty`. Block production is
serialized node-wide (one round at a time; a concurrent caller gets `MINING_BUSY` rather than
building a competing block at the same height), and an empty mempool is refused with
`MEMPOOL_EMPTY` unless `allow-empty` is passed — that flag exists for advancing height, e.g. to a
governance activation boundary. Tune the waits with `TAU_BLOCK_PRODUCTION_LOCK_TIMEOUT` (default
`0`, try-lock) and `TAU_CHAIN_INGEST_LOCK_TIMEOUT` (default `30`).

### Pending-aware wallet queries

`getbalance <address>` returns only the confirmed chain balance. `balance` is
what the account can spend. For an account with no record on the chain yet, it
includes the faucet grant of the genesis, and `faucet_pending` is `true`. The
first transaction that touches the account writes the grant into the chain.
While the node rebuilds its state, `getbalance`, `getaccountstate` and
`getsequence` give the values of the last committed head.
`getgovernance`, `gettaustate` and `getruleconflict` also give the governance
state and the rules of the last committed head.
For a wallet view that accounts for queued sends, use the additive commands
(both read-only):

- **`getaccountstate <address>`** — confirmed balance plus the mempool view:

  ```json
  {"status":"ok","command":"getaccountstate","data":{
    "address":"a63b...ea73","chain_balance":"1000","faucet_pending":false,
    "pending_outgoing":"101",
    "pending_incoming":"0","pending_fees":"2","available_balance":"897",
    "pending_txs":[{"hash":"…","direction":"outgoing","amount":"101","fee":"2",
                    "status":"queued","sequence_number":3,"tx_type":"user_tx",
                    "received_at":"…","expires_at":"…"}]}}
  ```

  `pending_outgoing` is the transfer total only and `pending_fees` the sender's
  admission fee estimate; together they mirror the admission check
  (`balance >= transfers + estimated_fee`), and `available_balance =
  max(0, chain_balance − pending_outgoing − pending_fees)`. Prefer
  `chain_balance − available_balance` as the authoritative "not currently
  spendable" amount — it is stable regardless of how the constituent fields are
  split. Unconfirmed `pending_incoming` is reported but never counted as
  spendable. Amounts are strings; `direction` is `outgoing` / `incoming` /
  `self`.

- **`gettxstatus <tx_hash>`** — lifecycle of a transaction by hash. `data.status`
  is one of `queued` (in the mempool, incl. reserved-for-mining), `confirmed`
  (with `block_hash`/`block_number`/`confirmations`), `restoring` (the node checks
  a transaction of a branch that a reorg replaced; poll again), `expired`, `evicted`,
  `rejected`, or `unknown`. `unknown` is a normal answer, not an error.

`sendtx` returns the computed `tx_hash` in its success `data`, so a wallet can
poll `gettxstatus` immediately after queuing. When a block seals the transaction
while `sendtx` admits it, the success `data` also has `status: "confirmed"`,
`block_hash` and `block_number`.

- **`checktx <json_payload>`** — read-only admission dry-run: would `sendtx`
  accept this? Nothing enters the mempool, nothing is broadcast, nothing is
  charged. Rejections carry the identical `code`/`details` `sendtx` would have
  returned. Tau evaluation is **not** performed (`tau_evaluated: false`), so
  there is no `estimated_fee` and no `o5` policy verdict. A success answer has
  `admissible: null` and `fee_checked: false`, `checks_skipped` names
  `tau_eval` and `fee_limit`, and `note` says that the fee check was skipped.
  Use it as the pre-flight before asking a user to sign; `gettxstatus` is the
  post-flight. This form also takes a draft, a transaction with no `signature`
  key. Then `checks_skipped` also names `signature`, and the answer has no
  `tx_hash`, because the hash covers the signature.
- **`checktx estimate <json_payload>`** — the same dry-run with the Tau steps,
  in an isolated admission context. It returns `estimated_fee` for every
  fee-bearing type, whatever `fee_limit` the payload carries, and `admissible`
  is true only when that `fee_limit` covers the estimate. The flags say what
  really ran: `tau_evaluated` is true only when a Tau step ran, and
  `fee_checked` only when the fee of a fee-bearing type was estimated. A
  fee-exempt type (an approval vote, a retract, a governance vote) answers
  `fee_checked: false`, names `fee_limit` in `checks_skipped`, and has a
  `note` that starts with `fee_exempt`.
  A rejection of either form adds `tau_evaluated`, `checks_skipped` and
  `fee_checked` to the `details` of `sendtx`. Estimates run one at a
  time: a second one gets `ESTIMATE_BUSY` at once. A sender whose balance
  does not exceed its transfers gets `INSUFFICIENT_FUNDS` before the estimate
  slot is taken. A node without isolated admission contexts answers
  `ADMISSION_UNAVAILABLE`. The CLI signs a draft, asks for the estimate, and
  signs again with it as `fee_limit`. On `ESTIMATE_BUSY` it asks again up to 3
  times with a short wait.

## Block structure

A block header carries `block_number` (0-indexed height), `previous_hash`, `timestamp`, `merkle_root`, `state_hash` (the full post-state commitment — see [State hash & canonical encoding](#state-hash--canonical-encoding)), and `state_locator` (a DHT lookup hint, **not** consensus data). The body carries the ordered `transactions` and their `tx_ids`. Consensus is attested by `consensus_proof` — the proposer's BLS signature over the canonical header, verified by `Block.verify_consensus_proof()` and gated by the `o6 = i10` rule. There is **no proof-of-work**; validity and proposer eligibility are decided by the Tau consensus program at each height. See `block.py` (`Block`, `BlockHeader`, `compute_tx_hash`, `compute_merkle_root`).

---

## Development

```bash
# fast unit suite (Trio; disable the asyncio plugin)
./venv/bin/python3 -m pytest -p no:asyncio

# with the real Tau engine, point at the native bindings
PYTHONPATH=../tau-lang/build-Release/bindings/python/nanobind \
  ./venv/bin/python3 -m pytest -p no:asyncio
```

CI builds tau-lang and runs the consensus suite against the real engine ([.github/workflows/ci.yml](.github/workflows/ci.yml)). The full suite in a single process can hit a known pre-existing native segfault under sustained Tau use; run per-file if you see it.

**Key components:** `server.py` (TCP/WS server), `tau_manager.py` + `tau_native.py` (Tau engine lifecycle/IPC), `commands/` (RPC handlers incl. `sendtx`, `createblock`), `consensus/` (engine, governance, fees, admission), `chain_state.py` (balances/sequences/rebuild), `network/` (libp2p service, DHT, gossip), `db.py` (SQLite), `block.py`, `config.py`, `rules/` (built-in transfer-validation Tau rules), `scripts/gen_genesis.py`, `tests/`.

## Submitting issues

[Tau Testnet issues](https://github.com/IDNI/tau-testnet/issues).

Do not report security vulnerabilities in a public issue. Report them privately as described in [SECURITY.md](SECURITY.md). There is no paid security bounty at this alpha stage.

## Production safety checklist

`TAU_ENV=production` enforces exactly one thing in code: it **refuses to boot with `TAU_FORCE_TEST=1`** (no mock Tau in production). Every other safe default below is global, not production-gated, and several can be overridden by env vars with no guard — so verify them yourself before exposing a node:

- [ ] **Network id** — set a unique `TAU_NETWORK_ID` (the `tau-local` default is not rejected).
- [ ] **Validator key** — supply your own `TAU_MINER_PRIVKEY(_PATH)` / `TAU_MINER_PUBKEY`; the shipped `data/test_miner.key` is **not** refused.
- [ ] **RPC/WS bind** — keep `TAU_HOST=127.0.0.1` (default) or firewall it; `0.0.0.0` is accepted with no warning. In Docker, publish RPC/WS only on `127.0.0.1` (see quickstart).
- [ ] **WS origins** — set `TAU_WS_ALLOWED_ORIGINS` explicitly. An entry with a scheme (`https://wallet.example.org`) must match the whole origin, and a bare entry (`wallet.example.org`) must match the host only (no port or path in the entry). The check **always allows no-Origin clients and the hosts `localhost`, `127.0.0.1` and `::1`**. `Origin: null` (a sandboxed frame or a `file:` page) is refused unless `TAU_WS_ALLOWED_ORIGINS` contains `null`. Set `TAU_WS_ALLOWED_ORIGINS` when the web wallet is served from a host that is not loopback.
- [ ] **WSS** — set **both** `TAU_WS_CERT_PATH` and `TAU_WS_KEY_PATH`; a partial/invalid TLS config **silently downgrades to plaintext** WS.
- [ ] **Governance** — keep `TAU_GOVERNANCE_OPEN_ADMISSION=false` (production only warns if it is on alongside bootstrap peers).
- [ ] **Remote createblock** — leave `TAU_ALLOW_REMOTE_CREATEBLOCK=false`; the loopback gate is the only protection.
- [ ] **Identity & DB** — set/back up `TAU_IDENTITY_KEY_PATH` and `TAU_DB_PATH`; both default into `data/` and are auto-created.
- [ ] **Rate limiting** — the plain TCP RPC path has **none**; the WS limiter is a fixed 5 req/s **per connection** (reset on reconnect). Front it with a proxy if exposed.

---

## Security & risk model

This is **alpha, non-finalized PoA**. Tokens have no value; the cryptography and consensus are unaudited.

**Fork choice & finality.** The "heaviest-valid-branch" weight is simply **block height**, with ties broken on the lexicographically smallest block hash (`fork_choice_scheme: height_then_hash`). There is **no finality and no checkpoints** — a reorg can run as deep as the common ancestor (bounded only by a 2000-block path cap in `get_chain_path`, beyond which the switch is refused). A validator controlling enough proposer slots can build a competing branch; honest nodes switch to a longer valid one. Reorgs revert and re-apply full state by replaying from genesis along the new path and commit it in a single DB transaction; the fast extend path writes the block and the head pointer in two transactions and relies on replay-on-restart for crash consistency.

**P2P threat model.**
- **Authentication** — transport is libp2p (Ed25519 peer identity). The application handshake gates peers on matching `network_id` **and** `genesis_hash`; a peer presenting an empty/missing or mismatching genesis is rejected once this node has a genesis (fork protection).
- **Block/tx relay** — gossiped transactions pass through the same admission path as RPC submissions; blocks are fully validated (proposer signature, validator-set membership, `state_hash`, fees) before they can affect the canonical head. Invalid blocks are rejected and never committed, but there is **no peer scoring/banning yet** — a peer can keep re-sending junk (throttled only at the libp2p connection level, `TAU_RATE_LIMIT_PER_PEER`).
- **DHT records are discovery hints, not trusted consensus data** — advertised state is re-validated against the local chain before use; provider/peer records are capped and truncated on intake to bound poisoning.
- **Not yet addressed** — eclipse/Sybil resistance (bootstrap peers are trusted for discovery) and per-peer block/header quarantine.

### RPC / WebSocket exposure

RPC (TCP, default `127.0.0.1:65432`) and WebSocket (`+1` → `65433`) bind to `TAU_HOST`. There is **no per-call authentication**; the only network gate is that `createblock` is refused from non-loopback clients (and always over WS) unless `TAU_ALLOW_REMOTE_CREATEBLOCK=true`, decided from the real socket peer address (not header-spoofable). The web wallet keeps private keys client-side and signs locally — keys are never sent to the node. Treat RPC/WS as a loopback / trusted-LAN surface; front it with TLS and an origin allowlist if you must expose it.

**Known alpha risks:** no economic finality; no slashing; possible deep reorgs; unaudited cryptography and consensus; **no cross-network signature domain separation** (do not reuse keys across networks); a native segfault in the in-process consensus interpreter **stops the node process** (block evaluation runs in isolated workers); and a voted-in consensus rule that emits an invalid `o9` (or otherwise fails at runtime) can **halt progress at a height** until governance corrects it.

---

## Project status

**Alpha** — active development, for testing and experimentation. In place: Tau-driven consensus, on-chain PoA validator set with governance quorum, native fee model, BLS-authenticated transactions, persistent chain with fork choice/reorgs, multi-node P2P sync.

## Future work

- Richer Tau logic (verified multiplication → percentage fees; finality/checkpoints).
- Validator rotation policies and stronger fork-choice/finality rules.
- Metrics/observability endpoints and operator runbooks.
- Broader integration-test coverage.

## Contributors

Thank you to everyone who has improved the Tau testnet through a pull request or through code shared in an issue:

- [jimb000o](https://github.com/jimb000o)
- [kiranoye94-cmd](https://github.com/kiranoye94-cmd)
- [mendhowtechnologies-eng](https://github.com/mendhowtechnologies-eng)
- [TheDarkLightX](https://github.com/TheDarkLightX)
- [treyfurg](https://github.com/treyfurg)
