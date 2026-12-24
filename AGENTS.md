# Guidelines for AI agents working on this codebase

This file is for coding agents that change this repository. It holds the
rules an agent would otherwise get wrong. `README.md` is the reference for
running a node, for configuration and for how the chain works; this file does
not repeat it.

## Python and tests

- Use Python 3.15 or later in a virtual environment in `./venv`, as in "Run
  from source" in `README.md`. Run Python and tests through `./venv/bin/python3`.
- Run the test suite with the asyncio plugin disabled:

```bash
./venv/bin/python3 -m pytest -p no:asyncio
```

- The suite runs on the mock validator path without the native Tau engine.
  Tests that need the real engine need the pinned engine in `./venv`.
  `scripts/engine_venv.sh` makes this environment. A local build of tau-lang
  works too, with its folder in `PYTHONPATH`.

## Where things are

- `server.py`: TCP and WebSocket RPC server; `process_command` dispatches.
- `commands/`: one module per RPC command, such as `sendtx.py`, `createblock.py`.
- `consensus/`: consensus engine, admission, governance, fees, approvals, and
  the transaction signing preimage (`tx_signing.py`).
- `tau_manager.py`: talks to the Tau engine; serializes calls with
  `tau_comm_lock`.
- `tau_native.py`: loads the native Tau bindings and preprocesses rule text.
- `chain_state.py`: balances, sequence numbers, canonical head, fork switches
  and state rebuild from stored blocks.
- `db.py`: SQLite storage; tables include `mempool`, `blocks`, `accounts` and
  `chain_state`.
- `block.py`: `Block` and `BlockHeader`, merkle root, proof verification.
- `network/`: libp2p service, protocols, gossip and DHT.
- `config.py`: node settings, read from `TAU_*` environment variables.
- `tau_testnet_cli/`: the `tau-testnet` command line client.
- `web-wallet/`: the browser wallet (`app.js`).
- `scripts/gen_genesis.py`: produces `data/genesis.json`.
- `genesis.tau`, `genesis_consensus.tau`: genesis rules; the first routes `i0`
  to `u`, the second writes `o6` and `o7`.
- `rules/`: built-in transfer-validation Tau rules.
- `networks/`: per-network genesis profile (`genesis.json`, `env`, `join.sh`).

`README.md` sections to read: "Run from source", "Operating a network
(genesis, keys, validators)", "Configuration reference (`TAU_*` env vars)",
"Consensus boundary". Other documents: `docs/approvals.md`,
`docs/retractable.md` and `docs/developer_cli.md`. Docker and packaging:
`docs/packaging.md`.

## Rules that are easy to break

- **Canonical chain.** The `blocks` table holds every fork, so the highest
  block number is not the main chain. Start at `db.get_canonical_head_block()`
  and walk `previous_hash` back: `db.get_chain_path(start_hash,
  target_ancestor)`, `db.get_canonical_blocks_at_or_after_height(block_number)`.
  `chain_state.maybe_update_canonical_head()` picks the head and
  `chain_state.reorg_to(new_head_hash)` switches forks.
- **Tau decides validity.** Block validity (`o6`) and proposer eligibility
  (`o7`) come from the consensus rules that run in the Tau engine. Python
  supplies the inputs and may reject more, but never accepts a block Tau
  rejected. See "Consensus boundary" in `README.md`.
- **Rule text goes through `i0`.** Deliver each rule revision to the engine on
  its own, through `i0`, in order. Never send several revisions as one text.
- **Admission leaves the engine alone.** Accepting a `consensus_rule_update`
  into the mempool must not change the live engine; admission compiles in an
  isolated interpreter (`stage_and_validate_consensus_revisions` in
  `consensus/admission.py`). The live rules change at activation, in
  `apply_block`.
- **Genesis is required.** The node needs `data/genesis.json` and refuses to
  start without it. Produce it with `scripts/gen_genesis.py`; the command is
  under "Operating a network" in `README.md`.
- **Signed fields.** A transaction is signed over one message, built by
  `signing_message_bytes` in `consensus/tx_signing.py`. The Python clients
  call it; `web-wallet/app.js` and
  `android/app/src/main/java/org/tau/wallet/MainActivity.kt` build their own
  copy. A change to the signed fields must be made in all three and is a
  breaking change.
- **Block number zero.** `head_number == 0` means either no block or only
  block 0. Compare `head_hash` with `genesis_hash` (`network/service.py`).

## Tests to update

- Transactions: `tests/test_sendtx_basic.py`, `tests/test_sendtx_validation.py`,
  `tests/test_sendtx_tx_meta.py`.
- Signatures: `tests/test_sendtx_crypto.py`, `tests/test_tx_signing_backend.py`,
  `tests/test_web_wallet_preimage.py`.
- Chain state, blocks, forks: `tests/test_chain_state.py`,
  `tests/test_state_reconstruction.py`, `tests/test_block.py`,
  `tests/test_reorg_deep_chain.py`, `tests/test_reorg_mempool_restore.py`.
- Transfer rules (`rules/`): `tests/test_tau_logic.py`.
- Networking: `tests/test_network_protocols.py`, `tests/test_p2p.py`.
- Command line client: the `tests/test_cli_*.py` files.

## Changelog, contributions and contributors

`CHANGELOG.md`, `CONTRIBUTIONS.md` and the `## Contributors` section of
`README.md` are written from the history of `main` and from the public issues
and pull requests. The maintainers refresh the three files about once a week
and commit them as one `docs:` commit. Nothing updates them when a pull request
is merged, and a pull request does not edit them.

- Do not add a changelog entry in a pull request. An entry cites the commits on
  `main`, which do not exist before the merge.
- Do not add yourself or anyone else to `CONTRIBUTIONS.md` or to
  `## Contributors`. A merged pull request, or an issue whose fix reached
  `main`, is listed at the next refresh.
- Write the pull request title and each commit subject so that a changelog
  entry can be written from them: say what changes for someone who runs a node,
  uses a wallet, writes rules or validates.
- Say in the description when a change needs action after an upgrade: a new
  genesis, a reset or re-sync, a changed `TAU_*` setting, a changed command, or
  a changed format of a signed transaction. Such a change is marked `Breaking:`.
- When a change closes a weakness, say what the node does now and stop there.
  Do not describe what the weakness allowed or how to trigger it, in the title,
  the description, the commit message or a code comment. Report a weakness as
  `SECURITY.md` says.
- When you read these files as a source, `main` is the truth: the changelog
  describes `main` up to the commit named under its latest heading.
