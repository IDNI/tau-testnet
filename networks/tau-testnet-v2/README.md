# tau-testnet-v2 — network join profile

Canonical artifacts + config to join the public `tau-testnet-v2` network.
The three genesis artifacts and `TAU_NETWORK_ID` must be **identical on every
node** or the P2P handshake rejects the peer (fork protection).

| File | Purpose |
|---|---|
| `genesis.json` | pre-funded accounts, validator set, vote-quorum policy, base fee, faucet amount (100000), block 0. `block_0.hash` = `03f96531…7f77`. |
| `env` | `TAU_NETWORK_ID` + bootnode multiaddr + listen address. Source it before running. |
| `join.sh` | copies `genesis.json` into `data/`, loads `env`, starts the node. |

> `genesis.tau` and `genesis_consensus.tau` ship at the repo root and are
> already correct for this network — no copy needed.

> **Signature version:** this profile names no signature version. If this
> network has accepted transactions without a `TAU_TX_V1` signature, this code
> cannot replay its chain. A join then needs a network with the present
> signature version and its genesis. See the note "Signature version" in the
> [main README](../../README.md).

## Join (one command)

```bash
./scripts/engine_venv.sh             # makes venv/ with the CLI and the pinned Tau engine
source venv/bin/activate
./networks/tau-testnet-v2/join.sh
```

Every node must run the engine that `requirements-engine.txt` pins. The
prerequisites are under "Run from source" in the [README](../../README.md#run-from-source).

## Join (manual)

```bash
cp networks/tau-testnet-v2/genesis.json data/genesis.json
set -a; . networks/tau-testnet-v2/env; set +a
tau-testnet node run --no-isolated
```

`tau-testnet status` — head number climbing means you are syncing. A
genesis-hash or network-id mismatch is rejected at the handshake (the node
logs the reason and will not sync).
