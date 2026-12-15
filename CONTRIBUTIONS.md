# Community contributions

Contributions to [IDNI/tau-testnet](https://github.com/IDNI/tau-testnet) from people outside the core team, with data up to 6 December 2026. A contribution is a merged pull request whose change is on `main`, or an issue closed as solved on `main` that goes beyond reporting a problem and gives a diagnostic or a proposed solution.

# Q4 2026

- **jimb000o** ([@jimb000o](https://github.com/jimb000o)): 7 contributions (2 pull requests, 5 issues)

  - **Joining and running a node.** Help for people running their own node: joining the
    testnet, building the software and keeping a connection to the network.

    - 2026-10-26 - [#78](https://github.com/IDNI/tau-testnet/issues/78) - Cannot join tau-testnet-v2 from main: published genesis.json does not match the bootnode's block 0 (+ two sync bugs)
      - Diagnostic and proposed solution: finds three reasons a new node could not join the testnet and provides patches for two.
      - commits: [539d1e2](https://github.com/IDNI/tau-testnet/commit/539d1e20b53e45b197b42510af5d139a76687cf8) fix(#78): ship the tau-testnet-v2 genesis the network runs, [2c4614f](https://github.com/IDNI/tau-testnet/commit/2c4614fe83783e8a8cb5005b2ff5044338d7be37) fix(#78): read sync responses until the peer closes the stream, [e118d30](https://github.com/IDNI/tau-testnet/commit/e118d3078dab38008acb68bbfc8e351a4a249351) fix(#78): page header sync until caught up, [6f5ac93](https://github.com/IDNI/tau-testnet/commit/6f5ac93a4d00c00b01afeec819c9ca9d472949c4) fix(#78): skip sync from peers that failed the genesis check
    - 2026-10-26 - [#79](https://github.com/IDNI/tau-testnet/issues/79) - Dockerfile.standalone does not build from a clean checkout (dep-cvc5 compiler, Python 3.14, auditwheel, memory) + README genesis hash mismatch
      - Diagnostic and proposed solution: explains each step at which building a node failed and how to get past it.
      - commits: [a51db33](https://github.com/IDNI/tau-testnet/commit/a51db3351f932bd51c3d7063e569d9db8a306416) fix(docker): build standalone image against tau-lang c3ea334, [539d1e2](https://github.com/IDNI/tau-testnet/commit/539d1e20b53e45b197b42510af5d139a76687cf8) fix(#78): ship the tau-testnet-v2 genesis the network runs
    - 2026-11-23 - [#86](https://github.com/IDNI/tau-testnet/pull/86) - fix(network): re-dial bootstrap peers while the node has no peer
      - commits: [708e7c9](https://github.com/IDNI/tau-testnet/commit/708e7c9f96ca05e8b41522ac83790831a8c149f9) fix(network): re-dial bootstrap peers while the node has no peer

  - **Keeping a node working.** A node no longer lists confirmed transactions as
    waiting, keeps accepting new addresses, and survives larger wallet rules.

    - 2026-10-27 - [#81](https://github.com/IDNI/tau-testnet/issues/81) - Mempool keeps transactions that are already sealed in canonical blocks (non-validator node, fully synced)
      - Diagnostic and proposed solution: shows that confirmed transactions stayed listed as waiting and points to the missing cleanup.
      - commits: [74a70c8](https://github.com/IDNI/tau-testnet/commit/74a70c8a6bcd35ab48630b3ea5c903d89bc67912) fix(mempool): remove sealed transactions on every block apply
    - 2026-11-11 - [#108](https://github.com/IDNI/tau-testnet/issues/108) - New addresses refused at admission once a node has interned 254 addresses (no capacity retry at bv[8])
      - Diagnostic: shows that a node stopped accepting new addresses after a fixed number and points to the missing retry.
      - commits: [19566b6](https://github.com/IDNI/tau-testnet/commit/19566b6dfa86e5288bb1a464d3464e299bdb64b1) fix(shrink): grow the shrink width when the current width is full, [8c534e2](https://github.com/IDNI/tau-testnet/commit/8c534e2828970b0e223fa8072ebe92efc99d69ad) fix(shrink): answer ADMISSION_UNAVAILABLE before the width re-exec, [7ec5cf3](https://github.com/IDNI/tau-testnet/commit/7ec5cf3e3695ebc5ef32af837b6249551bab628d) test(shrink): expect the deferred width re-exec in the native test
    - 2026-11-12 - [#111](https://github.com/IDNI/tau-testnet/issues/111) - [bug] o5 co-signer clause with 10 guards per author crashes the engine worker (stack overflow in pinned tau-lang c3ea334)
      - Diagnostic and proposed solution: measures when a large wallet rule crashed the engine and proposes fixes.
      - commits: [f3fb8bb](https://github.com/IDNI/tau-testnet/commit/f3fb8bb23a21b4e075e1986e09a0c8509a8df3c6) Pin tau-lang v0.8.5 so policy workers survive interleaved clauses, [4bdceb5](https://github.com/IDNI/tau-testnet/commit/4bdceb561a6322897a3ecd3cd5fc139785ed1c77) Judge a step refused by a warm policy worker again in a fresh one

  - **Tests.** Two tests of time-based rules run again against the real rule engine.

    - 2026-11-30 - [#88](https://github.com/IDNI/tau-testnet/pull/88) - test: run the two complex time-rule tests again on real Tau
      - commits: [73c3deb](https://github.com/IDNI/tau-testnet/commit/73c3deb121cc0bea92415baefff4971f58d144c3) test: run the two complex time-rule tests again on real Tau

- **treyfurg** ([@treyfurg](https://github.com/treyfurg)): 2 contributions (2 pull requests)

  - **Approvals across the network.** Requests to change a protected rule, and their
    cancellation, now reach every node, with a matching note in the code.

    - 2026-11-30 - [#159](https://github.com/IDNI/tau-testnet/pull/159) - fix(gossip): carry rule_change_request and rule_change_cancel between nodes
      - commits: [9cfaf2d](https://github.com/IDNI/tau-testnet/commit/9cfaf2d5e1274d355e66709df653909217df7400) fix(gossip): carry rule_change_request and rule_change_cancel between nodes (#159)
    - 2026-12-05 - [#205](https://github.com/IDNI/tau-testnet/pull/205) - docs(gossip): say why rule-change requests use the approvals topic
      - commits: [88da9ca](https://github.com/IDNI/tau-testnet/commit/88da9ca42e02fc7a63e432933636b13e4f4a2986) docs(gossip): say why rule-change requests use the approvals topic (#205)

- **0xJacobs** ([@0xJacobs](https://github.com/0xJacobs)): 1 contribution (1 issue)

  - **Network resilience.** A malformed message from another computer can no longer shut
    a node down.

    - 2026-11-27 - [#204](https://github.com/IDNI/tau-testnet/issues/204) - [security] Unauthenticated gossip payload crashes the node (AttributeError in _handle_block_gossip)
      - Diagnostic and proposed solution: shows that a malformed network message could shut a node down and proposes how to prevent it.
      - commits: [cd6f68c](https://github.com/IDNI/tau-testnet/commit/cd6f68c95b83b959bd192af7f5be53b3ef799a34) fix(network): keep malformed peer input from ending the network thread, [8b6c447](https://github.com/IDNI/tau-testnet/commit/8b6c4478cad28b04d92300f24f00bb03082483a5) fix(network): validate core-topic gossip before handling or relaying it

- **Ben Zaid** ([@benzaid32](https://github.com/benzaid32)): 1 contribution (1 issue)

  - **Governance voting.** A vote against a rule change can no longer count in favour of
    it.

    - 2026-11-21 - [#164](https://github.com/IDNI/tau-testnet/issues/164) - Consensus: a signed no vote on a rule update counts as yes at block apply
      - Diagnostic and proposed solution: shows that a vote against a change could be counted in favour and suggests the fix.
      - commits: [a8e652b](https://github.com/IDNI/tau-testnet/commit/a8e652b838af9fea3e5ed4978704d301fae662d0) fix(governance): a signed decline vote must not count as approval (#164) (#168)

- **kiranoye94-cmd** ([@kiranoye94-cmd](https://github.com/kiranoye94-cmd)): 1 contribution (1 pull request)

  - **Governance voting.** A vote against a rule change can no longer count in favour of
    it.

    - 2026-11-30 - [#168](https://github.com/IDNI/tau-testnet/pull/168) - fix(governance): a signed decline vote must not count as approval (#164)
      - commits: [a8e652b](https://github.com/IDNI/tau-testnet/commit/a8e652b838af9fea3e5ed4978704d301fae662d0) fix(governance): a signed decline vote must not count as approval (#164) (#168)

- **mendhowtechnologies-eng** ([@mendhowtechnologies-eng](https://github.com/mendhowtechnologies-eng)): 1 contribution (1 pull request)

  - **Network resilience.** Slow or idle connections can no longer keep other users from
    reaching a node.

    - 2026-11-30 - [#170](https://github.com/IDNI/tau-testnet/pull/170) - Take an RPC slot back from a client that does not use it, and give each host a share
      - commits: [1e17039](https://github.com/IDNI/tau-testnet/commit/1e1703996f6731f4fc7e05696dede262809cad1f) server: per-host TCP slot share and timeouts for slow or idle clients

# Q3 2026

- **gmikeyg** ([@gmikeyg](https://github.com/gmikeyg)): 1 contribution (1 issue)

  - **Block production.** A rule offer without enough fee allowance can no longer stop
    new blocks.

    - 2026-09-23 - [#51](https://github.com/IDNI/tau-testnet/issues/51) - Rule offer with default fee_limit 0 is admitted, then no block (even empty) can be produced
      - Diagnostic: shows that an offer with no fee allowance stopped block production and points to the likely cause.
      - commits: [525e758](https://github.com/IDNI/tau-testnet/commit/525e758f6aab8adbaf2e9538cc6601fc9f546e8a) fix(#51): estimate the fee of every fee-bearing type at admission, [93ab762](https://github.com/IDNI/tau-testnet/commit/93ab762444766716ffcd6e1c82a116aa2de68cda) test(#51): sendtx refuses an approval request the policy does not gate, [4f23318](https://github.com/IDNI/tau-testnet/commit/4f2331815613a02bce9958130b20f9b208027620) fix(#51): give each transaction its own lifecycle copy on both apply paths, [c3ea333](https://github.com/IDNI/tau-testnet/commit/c3ea3331e52ed4c546dc8df24829f7b95a3df794) test(#51): cover the lifecycle fork on both apply paths

# Q2 2026

- **TheDarkLightX** ([@TheDarkLightX](https://github.com/TheDarkLightX)): 3 contributions (3 issues)

  - **Safety checks.** Stricter checks: test shortcuts stay in test setups, and data
    received from other nodes is verified before use.

    - 2026-04-05 - [#8](https://github.com/IDNI/tau-testnet/issues/8) - [bug] TAU_FORCE_TEST should only bypass validation in TAU_ENV=test
      - Diagnostic and proposed solution: shows that the test shortcut was not limited to test environments and attaches a patch.
      - commits: [a676fda](https://github.com/IDNI/tau-testnet/commit/a676fdab0c2ef59a744d65914ab9eeb42ecdabcd) Harden test-mode gate, DHT admission, and tau_state fetch (issues #8/#9/#10)
    - 2026-04-05 - [#9](https://github.com/IDNI/tau-testnet/issues/9) - [bug] DHT tx and block admission should use canonical object hashing
      - Diagnostic and proposed solution: shows where records received from the network were checked too loosely and attaches a patch.
      - commits: [a676fda](https://github.com/IDNI/tau-testnet/commit/a676fdab0c2ef59a744d65914ab9eeb42ecdabcd) Harden test-mode gate, DHT admission, and tau_state fetch (issues #8/#9/#10)
    - 2026-04-05 - [#10](https://github.com/IDNI/tau-testnet/issues/10) - [bug] Revalidate fetched tau_state snapshots against the requested consensus hash
      - Diagnostic and proposed solution: shows that fetched state was not checked again by the receiver and attaches a patch.
      - commits: [a676fda](https://github.com/IDNI/tau-testnet/commit/a676fdab0c2ef59a744d65914ab9eeb42ecdabcd) Harden test-mode gate, DHT admission, and tau_state fetch (issues #8/#9/#10)

# Q1 2026

- **pt7k** ([@pt7k](https://github.com/pt7k)): 2 contributions (2 issues)

  - **Rules that look back in time.** The node copes better with rules that depend on
    earlier steps.

    - 2026-02-02 - [#3](https://github.com/IDNI/tau-testnet/issues/3) - Server does not take into account Tau's initial n steps filled with 0/F after each update step when rules with n step lookbacks are in effect
      - Diagnostic and proposed solution: explains how rules that look back in time leave extra empty steps behind each update, and offers a workaround.
      - commits: [69deea0](https://github.com/IDNI/tau-testnet/commit/69deea00ac291cc28dbca319a2a3465d9a9256a9) Fix Tau output parsing and native stdout capture

  - **Web wallet.** Switching wallets in the browser no longer leads to refused
    transactions.

    - 2026-02-27 - [#7](https://github.com/IDNI/tau-testnet/issues/7) - [Web wallet] Invalid seq number error on transactions after switch/import from a higher seq to a lower seq wallet
      - Diagnostic and proposed solution: a counter kept from the previous wallet causes the error; proposes resetting it when the wallet changes.
      - commits: [eccf9f0](https://github.com/IDNI/tau-testnet/commit/eccf9f064a106b4db59a3e13236f7f322d4a12b1) Add consensus timestamp stream (i5) and reserve system streams

- **Dani Navarro** ([@Dani-Navarr0](https://github.com/Dani-Navarr0)): 1 contribution (1 issue)

  - **Installation.** The list of required libraries can be installed without a version
    conflict.

    - 2026-01-29 - [#1](https://github.com/IDNI/tau-testnet/issues/1) - Requirement conflict - libp2p 0.5.0 depends on multiaddr==0.0.11
      - Diagnostic and proposed solution: names the two library versions that conflict and the version to use instead.
      - commits: [6430cd6](https://github.com/IDNI/tau-testnet/commit/6430cd6072a39cadb6d15dbfc408bc7995bf758c) fixed multiaddr version requirement

## Numbers

- Merged pull requests: 6
- Issues counted as contributions: 14
- Distinct contributors: 10

| Quarter | Merged pull requests | Issues | Contributors | First-time contributors |
|---|---|---|---|---|
| Q4 2026 | 6 | 7 | 6 | 6 |
| Q3 2026 | 0 | 1 | 1 | 1 |
| Q2 2026 | 0 | 3 | 1 | 1 |
| Q1 2026 | 0 | 3 | 2 | 2 |
