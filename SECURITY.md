# Security Policy

This policy covers the code in this repository: the Tau Testnet Alpha node, its command-line tools and its wallets. It is maintained by IDNI AG, which publishes this code.

> **Read this first.** Tau Testnet is an alpha network under active development, and its tokens have no monetary value. **There is no paid security bounty at this stage.** We welcome vulnerability reports, we work to fix what they show and we credit the people who send them, but we do not pay for them. A paid security bounty program will open before mainnet, or before the network carries funds of real value, whichever comes first. We say this up front so that you can decide whether research on this code is worth your time.

## Project status

- **Alpha.** The node is under active development and changes often. The README describes the current design limits under [Security & risk model](README.md#security--risk-model).
- **No real value.** Testnet tokens exist for testing. They have no monetary value and cannot be redeemed for anything.
- **Resettable.** The network can be restarted from a new genesis at any time, which erases all balances and history.
- **Not audited.** The cryptography and consensus code have had no external audit.
- **No mainnet.** There is no mainnet yet, and no funds of real value depend on this code.

## Rewards

**There is no paid security bounty today.** We do not pay for vulnerability reports made under this policy, whatever their severity, and sending a report does not create a claim to payment now or later.

The reason is the stage of the project, not the worth of the research: nothing of monetary value is held on the network.

**A paid security bounty program will open before mainnet, or before the network carries funds of real value, whichever comes first.** When it opens, its scope, rules and rewards will be published in this file. Reports received before it opens are not eligible for its rewards.

The [Tau Bounty Program](https://tau.net/bounty-program) is a separate program for development work. It pays for the tasks it lists, under the terms on its page. It is not a vulnerability reward program.

What we offer today:

- a reply from the people who maintain the code;
- a fix on `main` for the vulnerabilities we confirm;
- public credit in the [Acknowledgements](#acknowledgements) below, under the name or handle you choose. If you prefer to stay anonymous, say so.

## Reporting a vulnerability

Please do not open a public issue or pull request for a vulnerability, and do not post details in the Telegram or Discord channels.

Report it privately instead:

- **GitHub (preferred):** open the repository's **Security** tab and choose **Report a vulnerability**, or go to <https://github.com/IDNI/tau-testnet/security/advisories/new>.
- **Email:** <contactus@tau.net>, with `[security]` at the start of the subject line.

A report we can act on contains:

- the commit you tested and how the node was run: Docker image or source, native Tau engine or test mode (`TAU_FORCE_TEST=1`), and any `TAU_*` settings that matter;
- what an attacker needs: access to which port, an account, a validator key, or nothing at all;
- exact steps or a script that reproduce the problem on a local node, and the output you saw;
- the impact you believe it has;
- a suggested fix, if you have one.

We act on reports that we can reproduce. Scanner output, and claims that were not checked by running the code, are closed without a detailed reply.

## What to expect

- We aim to acknowledge a report within 5 working days.
- We tell you whether we could reproduce the problem and how serious we judge it to be. If we do not treat it as a vulnerability, we say why.
- Fixes are made on the `main` branch, and we tell you when a fix is public.
- The team is small, so we do not promise dates for fixes.

## Disclosure

- Please keep the details private until we tell you that a fix is public, or until 90 days after your report, whichever comes first.
- If we need more time than that, we will ask you and explain why.
- After that you are free to publish. If you can, tell us a few days before, so that we can point node operators to the fix.

## Scope

In scope is the code in this repository at the current `main`: the node (P2P networking and sync, the RPC and WebSocket server, consensus and governance, transaction admission, state and storage), the command-line tools, the wallets and the Docker build.

We most want to hear about:

- a remote party that stops or hangs a node, or halts block production, with a small number of messages or transactions;
- honest nodes that process the same blocks and end in different states;
- a transaction, block or governance change that is accepted without the signatures or approvals the rules require;
- balances that are created, moved or destroyed against the rules;
- code execution, file access or disclosure of keys on a machine that runs a node or a wallet.

If the cause lies in the Tau language engine ([IDNI/tau-lang](https://github.com/IDNI/tau-lang)) or in another dependency, but it can be used against a node, report it here in the same way and say where you think the cause is.

### Known limits

The README documents the design limits of the alpha under [Security & risk model](README.md#security--risk-model) and in the [Production safety checklist](README.md#production-safety-checklist). Among them: no finality and no slashing, possible deep reorgs, trust in the proof-of-authority validator set, no peer scoring or banning, limited DoS protection, and an RPC/WebSocket interface with no authentication.

A report that only restates one of these limits is not a new vulnerability. A report that shows a concrete effect beyond them is welcome. For example, flooding a node with traffic falls under a known limit, while a single malformed message that stops a node is a bug we want to fix.

### Out of scope

- Any system that you do not run yourself. That includes the nodes of the public testnet, other people's nodes, the tau.net websites and hosted demos.
- Social engineering, physical attacks and spam.
- Third-party services such as GitHub, Telegram and Discord.

## Rules for testing

- Test only against nodes and networks that you run yourself. The [README](README.md) shows how to run an isolated local node and how to set up a private network.
- Do not attack, probe or degrade the public testnet or anyone else's node. If you think the public testnet is affected, tell us and do not demonstrate it there.
- Do not read or change data that is not yours, and do not use keys that are not yours.

## Supported versions

Only the current `main` branch is supported. There are no tagged releases and no backports. Please check that a problem still reproduces on the current `main` before you report it.

## Acknowledgements

Reporters who agreed to be named are listed here.

_No one is listed yet._

## Changes to this policy

We may change this policy as the project moves toward mainnet. The Git history of this file shows what applied at any time.
