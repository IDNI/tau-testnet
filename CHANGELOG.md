# Changelog

Every notable change to the Tau testnet on the `main` branch, written for the people who run a node, use the wallet, write rules or validate. No version is tagged yet, so the changes are grouped by calendar month.

Last generated on 2026-12-06.

## December 2026

Changes up to eb29225 on main, 2026-12-05.

### Added

- `TAU_MAX_USER_TX_BYTES` caps the size of a transaction that travels between nodes; its default of 16384 bytes now fits a transaction with 64 transfers. (PRs: [#211](https://github.com/IDNI/tau-testnet/pull/211) / Issues: none / Commits: [56456f1](https://github.com/IDNI/tau-testnet/commit/56456f1da75ff519627fbb8b7613e22b5001c31f))

### Fixed

- Several senders can now send at the same time without overfilling the waiting list, and the list stays in step with the account data. (PRs: [#104](https://github.com/IDNI/tau-testnet/pull/104) / Issues: none / Commits: [abf5e87](https://github.com/IDNI/tau-testnet/commit/abf5e8793e4c0eb0985f87eb5d3b441530b98949), [07e6d0e](https://github.com/IDNI/tau-testnet/commit/07e6d0e307e5c0bd32c0228663e3e2ece9a28759), [59c8468](https://github.com/IDNI/tau-testnet/commit/59c8468b6544050732ee62ae4b54583c07ef1612), [b02fccf](https://github.com/IDNI/tau-testnet/commit/b02fccf6f5c3707b0919b0677342b86f8a001bbe))
- A node no longer stores, advertises or dials addresses that other nodes cannot reach, such as `0.0.0.0`, and rule-change transactions are relayed. (PRs: [#184](https://github.com/IDNI/tau-testnet/pull/184), [#192](https://github.com/IDNI/tau-testnet/pull/192) / Issues: none / Commits: [34848da](https://github.com/IDNI/tau-testnet/commit/34848da2e9ed267658c657fcf53ab5202082fbdc), [b4e9289](https://github.com/IDNI/tau-testnet/commit/b4e9289fbb6e8c1763186f1bd5bea104776892e4), [c2328fa](https://github.com/IDNI/tau-testnet/commit/c2328fa86e1ee3dbdcd6a027a7df3319fbbd8327), [b719c83](https://github.com/IDNI/tau-testnet/commit/b719c830a8f554e22f43de72e659364892eca65a), [9d69c02](https://github.com/IDNI/tau-testnet/commit/9d69c02814dace06ec94683059636d8f8ad344af))
- An isolated node, started with `--isolated`, now dials no peer at all, including peers stored earlier or learned from an inbound connection. (PRs: [#210](https://github.com/IDNI/tau-testnet/pull/210) / Issues: none / Commits: [cc86129](https://github.com/IDNI/tau-testnet/commit/cc8612959229cf500e8afa5ed38429e2f9494f52), [9b324aa](https://github.com/IDNI/tau-testnet/commit/9b324aa012f122b0315bcb4a0037917e0716eb63))
- When applying a block, a problem specific to one node, such as running out of memory or a lost Tau engine process, now stops the block from being applied on that node instead of rejecting the transaction, so nodes do not reach different verdicts. (PRs: [#185](https://github.com/IDNI/tau-testnet/pull/185) / Issues: none / Commits: [70dba17](https://github.com/IDNI/tau-testnet/commit/70dba17d6025579ba27a6378991a079323954d8b))
- The short ids the node uses for public keys inside rules now grow to a wider size once 254 addresses are in use, so new addresses are accepted when a transaction is sent, in proposals and in blocks. (PRs: [#194](https://github.com/IDNI/tau-testnet/pull/194), [#212](https://github.com/IDNI/tau-testnet/pull/212), [#215](https://github.com/IDNI/tau-testnet/pull/215) / Issues: none / Commits: [7ec5cf3](https://github.com/IDNI/tau-testnet/commit/7ec5cf3e3695ebc5ef32af837b6249551bab628d), [8c534e2](https://github.com/IDNI/tau-testnet/commit/8c534e2828970b0e223fa8072ebe92efc99d69ad), [19566b6](https://github.com/IDNI/tau-testnet/commit/19566b6dfa86e5288bb1a464d3464e299bdb64b1), [687ce00](https://github.com/IDNI/tau-testnet/commit/687ce00f98a54d4331a17796bc434301dec05353), [e8973ae](https://github.com/IDNI/tau-testnet/commit/e8973aefbe6812f348605eb13e6193019a97f70a))
- While a node rebuilds its state, sending a transaction and reading the wallet use the balances and sequence numbers of the latest block. (PRs: [#206](https://github.com/IDNI/tau-testnet/pull/206), [#207](https://github.com/IDNI/tau-testnet/pull/207) / Issues: none / Commits: [9e38fdb](https://github.com/IDNI/tau-testnet/commit/9e38fdb33931747334199af594a33f929dfb11fc), [367b974](https://github.com/IDNI/tau-testnet/commit/367b974f341fb1d6265e23a4a27d2b9d4df70587), [87926c8](https://github.com/IDNI/tau-testnet/commit/87926c80a7dd8217a5afac5c1eaf7120a1a5f1b3))
- `getgovernance` re-checks scheduled updates without holding up other requests or block processing. (PRs: [#208](https://github.com/IDNI/tau-testnet/pull/208) / Issues: none / Commits: [8a94354](https://github.com/IDNI/tau-testnet/commit/8a94354473f08a2d983de57380fbf314ea31e0e0))
- Nodes now read a transaction's type only from its top-level `tx_type` when it travels between nodes, whatever keys its operations contain. (PRs: [#216](https://github.com/IDNI/tau-testnet/pull/216) / Issues: none / Commits: [b08d209](https://github.com/IDNI/tau-testnet/commit/b08d20982713cea6625511f90257482cfe5dbf79))
- When a block is refused with a value error, the node now logs the actual cause. (PRs: [#218](https://github.com/IDNI/tau-testnet/pull/218) / Issues: none / Commits: [38d08d8](https://github.com/IDNI/tau-testnet/commit/38d08d80ea11df6a5686917021fdbfdc6e9b5dee))

### Documentation

- A security policy describes how to report a problem. (PRs: none / Issues: none / Commits: [a549354](https://github.com/IDNI/tau-testnet/commit/a549354ead79d7f8f55afff6a9fdf91562f7387f))

## November 2026

### Added

- An account can now protect its policy with co-signatures: a guard decides from the kind of change and the approvals given whether a policy change may happen, so a stolen key can no longer revoke or replace the policy alone. Authority levels can be stacked, each level judging changes to the one below, and the commands, command line, wallet and approver bots understand them. (PRs: none / Issues: none / Commits: [211b780](https://github.com/IDNI/tau-testnet/commit/211b78009fa2427615cf3770e096176459b89b11), [c1d0b7e](https://github.com/IDNI/tau-testnet/commit/c1d0b7e77a4b40e68917f938044eea78e3f7a70d), [0cd0071](https://github.com/IDNI/tau-testnet/commit/0cd007120ca7ce94a0703a652247c3753f7c69fa), [1975c03](https://github.com/IDNI/tau-testnet/commit/1975c03cdecc0283f2de86afcf03f93496b17c9f), [b6beab6](https://github.com/IDNI/tau-testnet/commit/b6beab6411f1f46d49ced2ddebda104e96b31a55), [c5cd322](https://github.com/IDNI/tau-testnet/commit/c5cd322c6e8910b6a1040884ed52032ec37f51d3))
- Breaking: each account's policy rule is now its own clause, judged by separate Tau engine processes, and the one shared rule built from every account's policy, with its cap on authors, is gone. The genesis no longer fixes the width of the policy stream `o5`, and the public test network was reset to a regenerated genesis. (PRs: none / Issues: none / Commits: [de12830](https://github.com/IDNI/tau-testnet/commit/de12830c7cf65e3bb393341ec468b311c30527df), [0905c19](https://github.com/IDNI/tau-testnet/commit/0905c19feba670c8bb1f7d9cf6584d5548edb854), [b2476d9](https://github.com/IDNI/tau-testnet/commit/b2476d94e21f11688c1606b75c43430b03ec2988), [23e7a11](https://github.com/IDNI/tau-testnet/commit/23e7a11a30c4ccc221bf7da0bbfd49c0384e02a9), [f302a7d](https://github.com/IDNI/tau-testnet/commit/f302a7d84ff40ae1175b3bebe4209e923cf2ed52), [99de6d0](https://github.com/IDNI/tau-testnet/commit/99de6d066829f1ef3bf9cf85d03618a8db1fc407), [2d47878](https://github.com/IDNI/tau-testnet/commit/2d478780948cca87d56c46705cdfe3c42192cbfb), [7d8cb11](https://github.com/IDNI/tau-testnet/commit/7d8cb1172bd014f1d9307e8c439749dfaaa50058))
- Breaking: the faucet amount is part of the genesis. An account gets one grant at its first use, `getbalance` shows the spendable balance and `faucet_pending`, and the old faucet settings are gone. A new `tau-testnet-v2` genesis with a grant of 100000 replaces the previous one. (PRs: [#93](https://github.com/IDNI/tau-testnet/pull/93) / Issues: [#68](https://github.com/IDNI/tau-testnet/issues/68), [#52](https://github.com/IDNI/tau-testnet/issues/52) / Commits: [94e5111](https://github.com/IDNI/tau-testnet/commit/94e511187279f4044ba6b27850ae4a571a7202ec), [5bba02f](https://github.com/IDNI/tau-testnet/commit/5bba02ff3ddca0c5a07baacd79ddd952ae045892), [642d3d1](https://github.com/IDNI/tau-testnet/commit/642d3d176e130248fd002725def861c9d851c6db), [2b813f8](https://github.com/IDNI/tau-testnet/commit/2b813f85a7b087b30c0deb2bc1b015576dbb45c9), [ad13968](https://github.com/IDNI/tau-testnet/commit/ad13968e9d45a02f12e2be8b20888c8373dc611c), [73c25ab](https://github.com/IDNI/tau-testnet/commit/73c25ab2ce6c5e6f43b36f9fbf75fa62462201b5), [78acaa3](https://github.com/IDNI/tau-testnet/commit/78acaa386692975893a6d1136edeacd29211831f), [3097ad0](https://github.com/IDNI/tau-testnet/commit/3097ad0671fe6137f0ebb4f3f21030349b4a6389), [f052f67](https://github.com/IDNI/tau-testnet/commit/f052f6725268d59038c9503398446fa3e084ce23), [56e8f8a](https://github.com/IDNI/tau-testnet/commit/56e8f8a4ebf5f8c3ffbbd9e4b67180fe0c0e7ca3), [dc717b1](https://github.com/IDNI/tau-testnet/commit/dc717b161b82e5d6dd78c20fd013391c97b7b7b9), [5aebd17](https://github.com/IDNI/tau-testnet/commit/5aebd17931f9ee27dc6c9520055c86db1d4ca417), [f677021](https://github.com/IDNI/tau-testnet/commit/f677021203dda24c4e86c0228470529a95bf2ed9))
- `checktx estimate` returns the fee for any transaction type that pays one, without signing the final limit, and the command line uses it as the default fee limit. (PRs: [#89](https://github.com/IDNI/tau-testnet/pull/89) / Issues: [#51](https://github.com/IDNI/tau-testnet/issues/51), [#75](https://github.com/IDNI/tau-testnet/issues/75) / Commits: [eee629d](https://github.com/IDNI/tau-testnet/commit/eee629d02c63f45d91b0385845f478482a0b07e4), [61f682a](https://github.com/IDNI/tau-testnet/commit/61f682a04b4c35b3be8d7fab16f13ba1271ac014), [c09ec29](https://github.com/IDNI/tau-testnet/commit/c09ec29e5bc6035056cb9c6767ed94a4d623480b), [526fdb1](https://github.com/IDNI/tau-testnet/commit/526fdb1029cba295f6d4172a58ac7fd86d3a2d0d), [93ab762](https://github.com/IDNI/tau-testnet/commit/93ab762444766716ffcd6e1c82a116aa2de68cda), [21b04ac](https://github.com/IDNI/tau-testnet/commit/21b04ac2800e736fb459279fe12b67b0804249cb), [aa46d51](https://github.com/IDNI/tau-testnet/commit/aa46d514155c631dbef3e982d113abd7341a993b), [e18d51c](https://github.com/IDNI/tau-testnet/commit/e18d51cf9125dd0e99b18ae6765ce7cf87284103), [d614f5b](https://github.com/IDNI/tau-testnet/commit/d614f5b0c33440855d6f271ce7c9bdca8c9d4844), [3f74d20](https://github.com/IDNI/tau-testnet/commit/3f74d20a58f6d4cff3632d816b8cf8e77182a615), [525e758](https://github.com/IDNI/tau-testnet/commit/525e758f6aab8adbaf2e9538cc6601fc9f546e8a))
- `getblocks` pages by height with `start` and `next_start`, and the command line can read a chain of any length instead of stopping at 4 MiB. (PRs: [#196](https://github.com/IDNI/tau-testnet/pull/196) / Issues: none / Commits: [215de07](https://github.com/IDNI/tau-testnet/commit/215de075415a5c37a290dadf2c9053a7e5fd2b19))

### Changed

- Breaking: a user rule, clause, offer, acceptance, guard or consensus revision must now be one `always ( ... ).` unit written in the single allowed syntax. The rules that add up on a chain are capped (10 accepted rules, each of at most 32 syntax nodes), and the node fixes the Tau engine's settings at startup. (PRs: [#190](https://github.com/IDNI/tau-testnet/pull/190) / Issues: none / Commits: [75bdca4](https://github.com/IDNI/tau-testnet/commit/75bdca424ce1305eb071452c5047e46aaf29d369), [8fec531](https://github.com/IDNI/tau-testnet/commit/8fec5310ca082a27eaedc00772f70e09b3b950c2), [0f44452](https://github.com/IDNI/tau-testnet/commit/0f44452dca62cfa5591c2b767df023bf9bc9dbb5))
- Breaking: `TAU_SHRINK_ENABLED` and `TAU_SHRINK_STREAM_EXCLUDE` are removed and the short ids for public keys inside rules are always used, with the same rule verdict as without them. A rule that mentions such a stream without a type now gets a clear error. Write `iN[t]:bv[384]` for a custom public key stream. (PRs: [#91](https://github.com/IDNI/tau-testnet/pull/91) / Issues: [#69](https://github.com/IDNI/tau-testnet/issues/69) / Commits: [de816c4](https://github.com/IDNI/tau-testnet/commit/de816c47b281a5f245cd8be1e2673e8db732714e), [0a958e8](https://github.com/IDNI/tau-testnet/commit/0a958e8cbdd8ce21a38abee7739f5aeedef4fb0c), [941d57c](https://github.com/IDNI/tau-testnet/commit/941d57cf2a324ea9e1c0512e7e80e06a70a5de52), [3a99ed0](https://github.com/IDNI/tau-testnet/commit/3a99ed011b61b711e74a381909f4880884ab30a4), [89999d0](https://github.com/IDNI/tau-testnet/commit/89999d068d090c26af72369df56213ffc2d4d4dc), [809eb8a](https://github.com/IDNI/tau-testnet/commit/809eb8a92c9e5d59cb1e4306ef84bce9be525dc0), [6cd78cf](https://github.com/IDNI/tau-testnet/commit/6cd78cf16e75d8b5cd30e890243b0242f9bb5ea3), [350e7c8](https://github.com/IDNI/tau-testnet/commit/350e7c8cca1c808d1f4775a3820697646114f4e3), [cf19a30](https://github.com/IDNI/tau-testnet/commit/cf19a3059cc4a73183bc6aa6242281e62229185f), [0286dea](https://github.com/IDNI/tau-testnet/commit/0286dea282561048cbefdace5e14dc2eaea17a38), [610e94d](https://github.com/IDNI/tau-testnet/commit/610e94d95096703a8155885fd174b5f64942b992), [c0af6f7](https://github.com/IDNI/tau-testnet/commit/c0af6f752aa3725d60bccc85567d80f53e3d33a5), [e5a2834](https://github.com/IDNI/tau-testnet/commit/e5a2834837734cfcab23b50c21a3a66cf518eb12))
- Breaking: a fee rule on `o8` must now be exactly one rule guarded by the submitting account's own key. A chain that holds an `o8` rule of another shape must be reset. (PRs: none / Issues: none / Commits: [06bbb2d](https://github.com/IDNI/tau-testnet/commit/06bbb2d4d7a69dea853b7837658b231cd3baa019))
- A block is now checked as strictly as a sent transaction: every signature, the rule checks and the policy checks of offers and acceptances are repeated when a block is applied, replays included. (PRs: none / Issues: none / Commits: [c8ca392](https://github.com/IDNI/tau-testnet/commit/c8ca39204b4e5b29c4a4074941f3dcd8e419448e), [d6e5406](https://github.com/IDNI/tau-testnet/commit/d6e5406b4c3cd7afb069c1faeedc547377dc72d0), [a477480](https://github.com/IDNI/tau-testnet/commit/a477480a2c9d4afb130475bd30748478c4dc7304), [7fb1624](https://github.com/IDNI/tau-testnet/commit/7fb1624e4137d86591165f497e2f37d7af41e1f4))

### Fixed

- A rejected transaction now leaves no rule offer behind: each transaction works on its own copy of the state, and only an accepted one keeps its changes. (PRs: [#90](https://github.com/IDNI/tau-testnet/pull/90) / Issues: [#51](https://github.com/IDNI/tau-testnet/issues/51) / Commits: [d6e41f6](https://github.com/IDNI/tau-testnet/commit/d6e41f69cb0d1415195fdc3a15292f9fd157c3f6), [e76aace](https://github.com/IDNI/tau-testnet/commit/e76aace20f2bf690b785ffa3b98bddbeca6d87bd), [51c6c89](https://github.com/IDNI/tau-testnet/commit/51c6c89e9ee29621adca46bfaf81185ac955d2ec), [c3ea333](https://github.com/IDNI/tau-testnet/commit/c3ea3331e52ed4c546dc8df24829f7b95a3df794), [4f23318](https://github.com/IDNI/tau-testnet/commit/4f2331815613a02bce9958130b20f9b208027620))
- Retractable transfers work right after genesis: sending a transaction judges time by the later of the latest block's timestamp and the clock. (PRs: [#92](https://github.com/IDNI/tau-testnet/pull/92) / Issues: [#74](https://github.com/IDNI/tau-testnet/issues/74) / Commits: [27b837e](https://github.com/IDNI/tau-testnet/commit/27b837e56eb88f51d00f7fe311149e6c01941c6b), [bbf1b23](https://github.com/IDNI/tau-testnet/commit/bbf1b23054b762f647ad405b4b09dd05c8b55448), [ce8d1ce](https://github.com/IDNI/tau-testnet/commit/ce8d1ced57168807fe2852f6c7e024a348b63ff1))
- Approval slots that the genesis turns on stay active after a rebuild, a switch to a competing fork and a restart, so nodes keep the same state fingerprint. (PRs: [#98](https://github.com/IDNI/tau-testnet/pull/98) / Issues: none / Commits: [64c6b7b](https://github.com/IDNI/tau-testnet/commit/64c6b7be0e47b7e815d7e767b6f5bbc491d0b76c))
- Sending a transaction and applying a block now agree on whether approval slots are on, and an approval request is checked against the sender's own clause before it is refused. (PRs: [#102](https://github.com/IDNI/tau-testnet/pull/102), [#116](https://github.com/IDNI/tau-testnet/pull/116) / Issues: none / Commits: [eb2d96c](https://github.com/IDNI/tau-testnet/commit/eb2d96c71ea8086cf718c2882d5cefed20cfa790), [def58fb](https://github.com/IDNI/tau-testnet/commit/def58fbd2de0d5515fe546d0e759a0456529e222), [0c77a8c](https://github.com/IDNI/tau-testnet/commit/0c77a8c818ffa4906e13801c938df561daeb8dc2), [41a657f](https://github.com/IDNI/tau-testnet/commit/41a657fc397ae614a2f129bf1a0f4773ae34a711), [835690a](https://github.com/IDNI/tau-testnet/commit/835690a7c4178f82d8852ee0cb8a9fe16369e441))
- A transaction's result in a block is now reported correctly, also for a transaction without an id or an identical duplicate. (PRs: [#103](https://github.com/IDNI/tau-testnet/pull/103) / Issues: none / Commits: [11fd102](https://github.com/IDNI/tau-testnet/commit/11fd1027279316b41f63e282f10e75370ef5b442))
- Peers can now send transactions and messages between nodes larger than 64 KiB, block sync replies are capped, and every read from a peer has a time limit. (PRs: [#105](https://github.com/IDNI/tau-testnet/pull/105) / Issues: none / Commits: [1c4968c](https://github.com/IDNI/tau-testnet/commit/1c4968c2a88ad7354c6d1408777ad9bb6d269aa9), [8dda81e](https://github.com/IDNI/tau-testnet/commit/8dda81ead36efe02a808f738b01adcaf87b6cf2b), [5faf506](https://github.com/IDNI/tau-testnet/commit/5faf50625fc83b6531dc45492b16e628691ea9de), [9518f1e](https://github.com/IDNI/tau-testnet/commit/9518f1e23e8491087462e97de2cfecd73526908d), [fc3d3ae](https://github.com/IDNI/tau-testnet/commit/fc3d3ae0ab30ced58ad01f4319f09d4b3e4a720b), [b95f162](https://github.com/IDNI/tau-testnet/commit/b95f16246c5df6b74a1daca9628599922efa5c12), [3ec6859](https://github.com/IDNI/tau-testnet/commit/3ec6859079ea92ea775ec01be67e5d5a559f6641), [0baa74d](https://github.com/IDNI/tau-testnet/commit/0baa74d9436926664872e46f9d2f2e62ec47de02), [d921d07](https://github.com/IDNI/tau-testnet/commit/d921d07cfe8bb4a9a6016c57c6ef6db062a7cbaa), [18f1172](https://github.com/IDNI/tau-testnet/commit/18f1172e528593f9807785494d2ef72d241ffd53), [25d2f08](https://github.com/IDNI/tau-testnet/commit/25d2f08ae8206101d07d0cd926720420c8e54780), [65548dc](https://github.com/IDNI/tau-testnet/commit/65548dc446fe6beadfde06fe5d1ac0a6abcba4af))
- A connection to a peer that never closes its side of a message exchange is now reset, and a peer that reconnects just before its old connection ends is still welcomed. (PRs: [#121](https://github.com/IDNI/tau-testnet/pull/121), [#122](https://github.com/IDNI/tau-testnet/pull/122) / Issues: none / Commits: [96dc350](https://github.com/IDNI/tau-testnet/commit/96dc350665c83e4744257594de0004d0c0d62899), [50b9f7e](https://github.com/IDNI/tau-testnet/commit/50b9f7e94e7cb94ef57ed9e90da2a261b7b87207))
- A node with no peer now dials its bootstrap peers again. (PRs: [#86](https://github.com/IDNI/tau-testnet/pull/86) / Issues: none / Commits: [708e7c9](https://github.com/IDNI/tau-testnet/commit/708e7c9f96ca05e8b41522ac83790831a8c149f9))
- Rule-change requests and cancellations now reach the other nodes instead of staying on the node that received them. (PRs: [#159](https://github.com/IDNI/tau-testnet/pull/159) / Issues: none / Commits: [9cfaf2d](https://github.com/IDNI/tau-testnet/commit/9cfaf2d5e1274d355e66709df653909217df7400))
- Fee estimates now take a limited share of the node's estimate time for each sender key; a sender that has used its share gets `ESTIMATE_BUSY` and retries. (PRs: [#117](https://github.com/IDNI/tau-testnet/pull/117) / Issues: none / Commits: [e999abc](https://github.com/IDNI/tau-testnet/commit/e999abc6b2f36cc1936c6b405c435cb21a70a30a))
- When the engine process the node asks first refuses a step, the node now asks the engine inside the node instead of rejecting the block header. (PRs: [#120](https://github.com/IDNI/tau-testnet/pull/120), [#71](https://github.com/IDNI/tau-testnet/pull/71) / Issues: none / Commits: [01f7555](https://github.com/IDNI/tau-testnet/commit/01f7555680774c581ab81a4053e8378fb36d7b57), [6c90d4b](https://github.com/IDNI/tau-testnet/commit/6c90d4b9f8ce9dccadf4da06bc4044032bff2904))
- The Android wallet now signs transfers the node accepts, and both wallets escape text the way the node does. (PRs: [#100](https://github.com/IDNI/tau-testnet/pull/100) / Issues: none / Commits: [ae1b4a0](https://github.com/IDNI/tau-testnet/commit/ae1b4a03026e4f548a37a20576abfb3d5fc198f5), [96212fa](https://github.com/IDNI/tau-testnet/commit/96212fac41c7c3f744caac31a644c832f5bc8235), [9c430b0](https://github.com/IDNI/tau-testnet/commit/9c430b07982063c500c2f943dadd6ee7365a61c6), [18344c1](https://github.com/IDNI/tau-testnet/commit/18344c198cc8bacf4283bbb9c0da8a888370233a))
- Transactions that a block includes are now removed from the waiting list for every block, and sending uses the sequence numbers of the latest block while the node rebuilds its state. (PRs: [#181](https://github.com/IDNI/tau-testnet/pull/181), [#193](https://github.com/IDNI/tau-testnet/pull/193) / Issues: none / Commits: [74a70c8](https://github.com/IDNI/tau-testnet/commit/74a70c8a6bcd35ab48630b3ea5c903d89bc67912), [7a4022f](https://github.com/IDNI/tau-testnet/commit/7a4022f605524e7e3e9cb8d241d956b6364a6e10))
- On shutdown the node now stops its Tau engine handling first, and a stop that arrives during a rebuild leaves no engine running. (PRs: [#198](https://github.com/IDNI/tau-testnet/pull/198), [#123](https://github.com/IDNI/tau-testnet/pull/123), [#124](https://github.com/IDNI/tau-testnet/pull/124) / Issues: none / Commits: [1688bd1](https://github.com/IDNI/tau-testnet/commit/1688bd1c3d0bf94c251612126d376855cfab6aac), [e64029f](https://github.com/IDNI/tau-testnet/commit/e64029ff2762008ab0fa7ae51ecf9c7d3588df1d), [28f0e2b](https://github.com/IDNI/tau-testnet/commit/28f0e2bad2a964143ccdd04f9c4955426de920de))
- Installing the node in editable mode now includes every module. (PRs: [#112](https://github.com/IDNI/tau-testnet/pull/112) / Issues: none / Commits: [71da197](https://github.com/IDNI/tau-testnet/commit/71da1971108dc6e2459f559d4f2d066c5b9c2df4))
- A node no longer stops its network thread on a malformed message from a peer, and core messages between nodes are validated before they are handled or relayed. (PRs: none / Issues: none / Commits: [cd6f68c](https://github.com/IDNI/tau-testnet/commit/cd6f68c95b83b959bd192af7f5be53b3ef799a34), [8b6c447](https://github.com/IDNI/tau-testnet/commit/8b6c4478cad28b04d92300f24f00bb03082483a5))
- Rules that write the update stream, `this`, or a stream that is neither input nor output are refused. (PRs: none / Issues: none / Commits: [a54a346](https://github.com/IDNI/tau-testnet/commit/a54a3469993c436b9b73ccf55bb7ec780978814e))
- The separate Tau engine process that judges policies now works when clauses of different accounts take steps in turn; the engine version is fixed to v0.8.5. (PRs: none / Issues: none / Commits: [f3fb8bb](https://github.com/IDNI/tau-testnet/commit/f3fb8bb23a21b4e075e1986e09a0c8509a8df3c6), [4bdceb5](https://github.com/IDNI/tau-testnet/commit/4bdceb561a6322897a3ecd3cd5fc139785ed1c77))
- Activating a governance change now passes the engine rule text in the form it accepts, and a node that does not run its main Tau engine in a separate process can now mine a block that revises a policy. (PRs: none / Issues: none / Commits: [4296c44](https://github.com/IDNI/tau-testnet/commit/4296c448641abc1e63aea8e77d5f51109c375ef0), [fe6b128](https://github.com/IDNI/tau-testnet/commit/fe6b12835a15117755dd97a2f50b3946443d1d85))

### Security

- A decline vote no longer counts as an approval of a governance change. (PRs: [#168](https://github.com/IDNI/tau-testnet/pull/168) / Issues: [#164](https://github.com/IDNI/tau-testnet/issues/164) / Commits: [a8e652b](https://github.com/IDNI/tau-testnet/commit/a8e652b838af9fea3e5ed4978704d301fae662d0))
- A block's consensus proof is now checked when the block arrives, including a block from a competing fork, and transactions and block headers share one signature check. (PRs: [#101](https://github.com/IDNI/tau-testnet/pull/101) / Issues: none / Commits: [a8f391b](https://github.com/IDNI/tau-testnet/commit/a8f391bb77ad8ebd53c02316eb7e6c9f166d7e12), [b4b23b5](https://github.com/IDNI/tau-testnet/commit/b4b23b5b95b4558c8a0ddb036484cfd5533f24c8), [8d45ca4](https://github.com/IDNI/tau-testnet/commit/8d45ca4615da6e211755636c559ac2db0dbdd64d), [4df66c3](https://github.com/IDNI/tau-testnet/commit/4df66c36d13b4868ee42c8d6632063017c28fd1d), [f10989a](https://github.com/IDNI/tau-testnet/commit/f10989ae171136e2acc68d4be5876f024b9e3ab7))
- When a block is applied, the node now checks the transfers and the recipient keys of every transaction, and invalid recipient keys are refused when a transaction is sent. (PRs: [#96](https://github.com/IDNI/tau-testnet/pull/96), [#97](https://github.com/IDNI/tau-testnet/pull/97) / Issues: none / Commits: [4c4a02b](https://github.com/IDNI/tau-testnet/commit/4c4a02b884128b3686fba7bf3c3716f8b310fc3d), [9bdb16e](https://github.com/IDNI/tau-testnet/commit/9bdb16e358a3df23f4ea7b927acce256f0238b55))
- The WebSocket origin check now reads and compares the origin exactly. (PRs: [#99](https://github.com/IDNI/tau-testnet/pull/99) / Issues: none / Commits: [75fc75f](https://github.com/IDNI/tau-testnet/commit/75fc75f9e91792a64db87fb8cf431fe08d84ffce))
- One host can no longer hold every connection slot of the TCP port, and a slow or idle client gives its slot back. (PRs: [#170](https://github.com/IDNI/tau-testnet/pull/170) / Issues: none / Commits: [1e17039](https://github.com/IDNI/tau-testnet/commit/1e1703996f6731f4fc7e05696dede262809cad1f))

### Internal

- Build and CI: the build finds the engine module in the preset build directories, the tests that need the real engine run in the real-engine CI job, and the cold build of the CI image was fixed. (PRs: [#43](https://github.com/IDNI/tau-testnet/pull/43), [#44](https://github.com/IDNI/tau-testnet/pull/44), [#95](https://github.com/IDNI/tau-testnet/pull/95), [#200](https://github.com/IDNI/tau-testnet/pull/200), [#203](https://github.com/IDNI/tau-testnet/pull/203) / Issues: none / Commits: [b24b811](https://github.com/IDNI/tau-testnet/commit/b24b81172ccf19ee530ba9a04a8ef65f63f58005), [8a0b170](https://github.com/IDNI/tau-testnet/commit/8a0b1707133acb8eca9015c710e6bbe8b2d4e736), [cdccd3a](https://github.com/IDNI/tau-testnet/commit/cdccd3a97e98bf57e03781b2f8baa833841bf601), [f6a1c06](https://github.com/IDNI/tau-testnet/commit/f6a1c06ebf9eed866f5824a7c51d989b39d8b8dd), [3f70c77](https://github.com/IDNI/tau-testnet/commit/3f70c77eae1e3e1be1d78b48a232a21abd028df0), [51c8d27](https://github.com/IDNI/tau-testnet/commit/51c8d27d1ab3c6dcb3d995bfdbe51111cd81c437))

## October 2026

### Added

- Breaking: retractable transfers. A sender can park a transfer in escrow until a release height or time and take it back before then; matured ones are paid out automatically, and an idle node seals a block when a release is due. New commands and CLI commands manage them. The escrow book is part of the fingerprint of the state that nodes compare, which changes every genesis hash. (PRs: none / Issues: none / Commits: [219f5a6](https://github.com/IDNI/tau-testnet/commit/219f5a64884f5e1987db0dfb84646463a7bf1a20), [c08023e](https://github.com/IDNI/tau-testnet/commit/c08023e50a1ce09f75a81e58a055cc797ef4a87d), [c97f082](https://github.com/IDNI/tau-testnet/commit/c97f082cd60a20931451fcd6affba24b7cf7f232), [145cc9a](https://github.com/IDNI/tau-testnet/commit/145cc9a959e1fd3db20220da8c3c30250544e4c1))
- A node now bounds how long each transaction may take in Tau for its role: a miner skips a slow transaction and keeps mining, and a validator leaves the block for a later retry. (PRs: none / Issues: none / Commits: [a72affc](https://github.com/IDNI/tau-testnet/commit/a72affcf0cc9c82cf568be92a6be4fa3bfc205c9), [f3813fd](https://github.com/IDNI/tau-testnet/commit/f3813fdc4644d41f6815a08a6448124a71c6b41d))

### Changed

- Breaking: the node needs Python 3.14 and the matching libraries, and the Tau engine's new result type is used, so older engine builds do not work. The Docker image and the build guide are pinned to one engine version. (PRs: none / Issues: none / Commits: [8e1bdfd](https://github.com/IDNI/tau-testnet/commit/8e1bdfd13fbf186ab304066f95dff71f6b2f5a66), [92d6a3e](https://github.com/IDNI/tau-testnet/commit/92d6a3ebc15911012b356ce798f29c1d05acc175), [6476dd6](https://github.com/IDNI/tau-testnet/commit/6476dd67823180f29a6cfa19534a361fc683ac45), [0f6bba5](https://github.com/IDNI/tau-testnet/commit/0f6bba55b696fabe9932e2125cef21fcdccb620d), [d60bbd8](https://github.com/IDNI/tau-testnet/commit/d60bbd804c8bb3471558a7855d8da1c7fecba16f), [fdef19b](https://github.com/IDNI/tau-testnet/commit/fdef19b82e01eb2f2db5f7fa1ea458ab1d5735c4), [a51db33](https://github.com/IDNI/tau-testnet/commit/a51db3351f932bd51c3d7063e569d9db8a306416), [41a84a8](https://github.com/IDNI/tau-testnet/commit/41a84a84ab08675dcfb4950ade790dcd49fdc491))
- Breaking: rules that read another step than the current one (`[t-1]` and the like) are refused in transaction rules and in policy clauses. Rules writing the transfer outputs `o0` to `o4` are refused too, and the wallet's sample rule now writes `o12`. (PRs: none / Issues: none / Commits: [51f0177](https://github.com/IDNI/tau-testnet/commit/51f0177fef86d18351306cd15bed737d9050b0bb), [ca55e1c](https://github.com/IDNI/tau-testnet/commit/ca55e1c4573e4ea3dff45a66a1aa5842e898dc8e))
- Once approvals are active, the number of accounts that may set a policy through an offer is capped. (PRs: none / Issues: none / Commits: [d4da2be](https://github.com/IDNI/tau-testnet/commit/d4da2be92fea11dd8203c268ef7f53f863f8305e))
- Breaking: the `tau-testnet-v2` genesis shipped with the repository is regenerated to the one the public network runs, so nodes joining from the published profile get the same block 0. (PRs: none / Issues: [#78](https://github.com/IDNI/tau-testnet/issues/78) / Commits: [539d1e2](https://github.com/IDNI/tau-testnet/commit/539d1e20b53e45b197b42510af5d139a76687cf8))

### Fixed

- A node no longer syncs from a peer on another genesis, syncing headers continues until the node has caught up, and a full page of headers from a peer is now read completely. (PRs: none / Issues: [#78](https://github.com/IDNI/tau-testnet/issues/78) / Commits: [6f5ac93](https://github.com/IDNI/tau-testnet/commit/6f5ac93a4d00c00b01afeec819c9ca9d472949c4), [e118d30](https://github.com/IDNI/tau-testnet/commit/e118d3078dab38008acb68bbfc8e351a4a249351), [2c4614f](https://github.com/IDNI/tau-testnet/commit/2c4614fe83783e8a8cb5005b2ff5044338d7be37))
- A node now exits so it can be restarted when its network thread dies, instead of mining on without messaging other nodes, and a very long run of failed dials no longer stops outgoing connections. (PRs: none / Issues: none / Commits: [b1ebfa4](https://github.com/IDNI/tau-testnet/commit/b1ebfa479dafe8f64ad741f1f101f2319db5eae4), [e88814b](https://github.com/IDNI/tau-testnet/commit/e88814b9b078c45101df294f099a704bf5394d08))
- A full rebuild no longer saves an account that exists only on a competing fork. (PRs: none / Issues: none / Commits: [b8487bc](https://github.com/IDNI/tau-testnet/commit/b8487bcf32ef1318b1228225a3c3eb20ff25596e))
- A transaction already rejected for expiry or a wrong sequence no longer leaves offers, votes or governance changes behind. (PRs: none / Issues: none / Commits: [5cf464c](https://github.com/IDNI/tau-testnet/commit/5cf464c4aac7ceabcd7aa4cee9155c612ca453a5))
- A block and the stored state are now saved together, and a failed save during a switch to a competing fork restores the previous latest block. (PRs: none / Issues: none / Commits: [ec63b08](https://github.com/IDNI/tau-testnet/commit/ec63b08781d2d2aa2ed2fb298b038317e8a58809))
- When a block is applied, the node now uses only the parts of a transaction that its signature covers. (PRs: none / Issues: none / Commits: [1f34900](https://github.com/IDNI/tau-testnet/commit/1f34900ede9febfafff7bef06c7152064b7759ca))
- When a separate Tau engine process cannot answer, the node now treats it as unavailable and does not reject the transaction. (PRs: none / Issues: none / Commits: [7d86908](https://github.com/IDNI/tau-testnet/commit/7d869089bdbff4ae7722098293d8f939caf0c8b2), [d76816f](https://github.com/IDNI/tau-testnet/commit/d76816f35c312b0413cdc3deb9c169a9ebdd6141))
- Commented consensus revisions are no longer refused with a parse error. (PRs: none / Issues: none / Commits: [dcba4ed](https://github.com/IDNI/tau-testnet/commit/dcba4ed277625ac86ec82e160c8490d97d90db48))
- A governance update whose rules read another step than the current one (`[t-1]`) is now ignored when it is applied. (PRs: none / Issues: none / Commits: [f4d8727](https://github.com/IDNI/tau-testnet/commit/f4d8727437e038b64973a5a5b3f8d044c728128d))
- The approval preview now works from the state of the latest block, in its own separate check, and says when it cannot answer. (PRs: none / Issues: none / Commits: [7f23ca3](https://github.com/IDNI/tau-testnet/commit/7f23ca36c22a6189323bb249b4366849aa25a692))
- A node that runs its main Tau engine in a separate process no longer repairs the validator set or rebuilds its state at startup before that engine has judged it, and block headers are checked while the record of applied rules is migrated. (PRs: none / Issues: none / Commits: [c093fcf](https://github.com/IDNI/tau-testnet/commit/c093fcf100a1de526dda267213c08c29c4843ca8), [f0044d5](https://github.com/IDNI/tau-testnet/commit/f0044d597d390e046fe4335ab70977e7724b93d4), [5af5fe1](https://github.com/IDNI/tau-testnet/commit/5af5fe1df801c8a8161125c68042305e4b6d1eae), [2d4e15a](https://github.com/IDNI/tau-testnet/commit/2d4e15a7cd2e197be5096ddc94db3fbd229d9acf))
- Rules that write the consensus-owned outputs are now rejected when a block is applied, not only when sent. (PRs: none / Issues: none / Commits: [b2bd18c](https://github.com/IDNI/tau-testnet/commit/b2bd18ca29bedb10b597b001aad2d921ce24cb55), [2af6e87](https://github.com/IDNI/tau-testnet/commit/2af6e87935f16abe70f079f1f7dd8fae4674d382))
- Policy changes set through a routed `o5` rule or an accepted offer now have their signature checked when the block is applied. (PRs: none / Issues: none / Commits: [509c441](https://github.com/IDNI/tau-testnet/commit/509c441795acf93ca22f4847cb36dde79c9e1395))
- Transactions put back in the waiting list after a switch to a competing fork now go through the same checks as new ones. (PRs: none / Issues: none / Commits: [e8c8da1](https://github.com/IDNI/tau-testnet/commit/e8c8da1c16d9f0f730e6c22211daf239504ff4f7))
- A received block's list of transactions must now match the block header. (PRs: none / Issues: none / Commits: [8ad5542](https://github.com/IDNI/tau-testnet/commit/8ad5542f62cf920f9b03ec7e51dd377a2e92a12b))

### Performance

- After a policy change the Tau engine is now reset instead of growing with every change, so applying and replaying blocks stays fast. (PRs: none / Issues: none / Commits: [b1d5186](https://github.com/IDNI/tau-testnet/commit/b1d518666280c8d8ef2cd066a43f2e42c68a3f34))
- A node that runs its main Tau engine in a separate process keeps only the consensus rules in the engine inside the node, which keeps block processing and startup fast even with heavy policy rules. (PRs: none / Issues: none / Commits: [e066014](https://github.com/IDNI/tau-testnet/commit/e06601414a7699b35093c4a3e905b7cbb13b8832))

### Documentation

- A guide for retractable transfers: sending, retracting and releasing, with limits, error codes and timing. (PRs: none / Issues: none / Commits: [99a9e92](https://github.com/IDNI/tau-testnet/commit/99a9e928d4aa67718cda2c4214c5da4de3c3a58c))
- The approvals guide no longer carries outdated timings. (PRs: none / Issues: none / Commits: [5499a47](https://github.com/IDNI/tau-testnet/commit/5499a47dad69f17c004e5b95b71f231af8c1c499))

## September 2026

### Added

- Co-signature approvals can be used from the command line and read with new commands, requests and votes have their own network channel, and activating them first checks that the chain's rules do not collide with the reserved streams. (PRs: none / Issues: none / Commits: [ead0d88](https://github.com/IDNI/tau-testnet/commit/ead0d881ec9d49ec964356bec4b789506c44a9a8), [e47c94a](https://github.com/IDNI/tau-testnet/commit/e47c94a079e1702017efa34bf34788e500e7aaf6), [41f7878](https://github.com/IDNI/tau-testnet/commit/41f7878a4acd7be632aca4d01ce39e768f55dfbd), [7d83263](https://github.com/IDNI/tau-testnet/commit/7d8326356b63cf2b34c41fd8682142fb309adcdc), [f4c76ee](https://github.com/IDNI/tau-testnet/commit/f4c76ee77e5dd709ace76910d334019ade34267f))

### Changed

- Breaking: the node's main Tau engine now runs in a separate process and is rebuilt at startup from a record of the rules applied so far. Startup refuses to run when that record contradicts the stored chain. An existing chain needs `TAU_REBUILD_JOURNAL=1` once, and `TAU_REBUILD_JOURNAL=discard` replaces a contradicting record by replaying the stored blocks. (PRs: none / Issues: none / Commits: [bab6ff1](https://github.com/IDNI/tau-testnet/commit/bab6ff12ee82da5741a8939955f91d6c6a88c487), [6b2c8a3](https://github.com/IDNI/tau-testnet/commit/6b2c8a32af09f45e42ac11273f9f445d7b27ba1e), [39c54eb](https://github.com/IDNI/tau-testnet/commit/39c54ebc7232a59dcb51cf62288036c065413972), [f606a85](https://github.com/IDNI/tau-testnet/commit/f606a85016cd3c58058ba05ef409c864f150e549), [0f6041d](https://github.com/IDNI/tau-testnet/commit/0f6041deedebbe29ac40a7b173425f40caa54f91), [e0a3946](https://github.com/IDNI/tau-testnet/commit/e0a3946be70ec3a48389cdea18b707a8e0739030), [ca7a7ff](https://github.com/IDNI/tau-testnet/commit/ca7a7ffa8cd62efd0881b241fbd7b70ede8503ca), [019c7b8](https://github.com/IDNI/tau-testnet/commit/019c7b8f4d0151033af50f8c6a929e3822e23b8f), [b1bad5b](https://github.com/IDNI/tau-testnet/commit/b1bad5b0fec3e122da4d0df5803fa6b1d44da918), [4f3f600](https://github.com/IDNI/tau-testnet/commit/4f3f600e1c42c633c2687bed0f2233f16ae48730), [0702526](https://github.com/IDNI/tau-testnet/commit/07025265742556ae936c723dc66f800e6510a8e0), [8a2ba5b](https://github.com/IDNI/tau-testnet/commit/8a2ba5bc7cb3747ee3d8b39ef4238e23e6e26ded))
- A block is now built and checked in a throwaway copy of the engine and committed in one step. A transaction rejected on the way leaves nothing behind in the rules or the state, and a block you mined yourself is not checked a second time. (PRs: none / Issues: none / Commits: [a812d1e](https://github.com/IDNI/tau-testnet/commit/a812d1ed17a52aa532a2af5ba7127a03df3cf156), [b7e9b8b](https://github.com/IDNI/tau-testnet/commit/b7e9b8b23d72eaf69272b285304be1c59c4eb596), [05c85f5](https://github.com/IDNI/tau-testnet/commit/05c85f5f1e44be3264ae408453fad6bf423aa1b1), [6134551](https://github.com/IDNI/tau-testnet/commit/61345516d10415fe61831526b498ea43fdfa0333), [b85eb7a](https://github.com/IDNI/tau-testnet/commit/b85eb7a25959b45f237abcfaa8b8050a478fee93), [d48012b](https://github.com/IDNI/tau-testnet/commit/d48012ba8970a84452bd9cfe8aae8c27b6c066c6), [96bed54](https://github.com/IDNI/tau-testnet/commit/96bed54b8eee54354744c687dc83c66316bde400), [5d6d801](https://github.com/IDNI/tau-testnet/commit/5d6d8013ff2481b269af059497b83446b5f7b118), [ae6e954](https://github.com/IDNI/tau-testnet/commit/ae6e9542110bdc9bc01df1e081ddb1525e796bde), [46cd73f](https://github.com/IDNI/tau-testnet/commit/46cd73f3c27559783c75269fdde8fc4c7c8cfc8f), [9bd7c9f](https://github.com/IDNI/tau-testnet/commit/9bd7c9f3848ff61021433f839404a1184ce20f96), [788e724](https://github.com/IDNI/tau-testnet/commit/788e724d6f60c069cb4fad3b9135a50bdcde8d25), [007e92c](https://github.com/IDNI/tau-testnet/commit/007e92c9bd639c1f2204886c020ea34e1b6e86d8), [d197504](https://github.com/IDNI/tau-testnet/commit/d197504aa1ffe5fd3ef4818ad99d2f829095ffa0), [e31b312](https://github.com/IDNI/tau-testnet/commit/e31b31233ae18ee66918b4e617ab52552c50b276), [6f0474f](https://github.com/IDNI/tau-testnet/commit/6f0474f7a9d0d0bf21f2b0a79d52382b20d94b17), [0f321ec](https://github.com/IDNI/tau-testnet/commit/0f321ec101be15c131cb79f8db83a34fc66dfbe3), [8fa7f60](https://github.com/IDNI/tau-testnet/commit/8fa7f60748e676926bfeccf98cc60f9f623b7228), [3b610cc](https://github.com/IDNI/tau-testnet/commit/3b610cca0fc96e7f03e2e8c38b773f2267dbac1b), [4627587](https://github.com/IDNI/tau-testnet/commit/4627587814acfab70304d608f7058e30b672467c), [82e61c1](https://github.com/IDNI/tau-testnet/commit/82e61c19e28567a01f08bc3e6394a8af68fa495b), [81a5f80](https://github.com/IDNI/tau-testnet/commit/81a5f80d94dd2d07c2423df1ef443fde6e3a086c), [63090ce](https://github.com/IDNI/tau-testnet/commit/63090ceed52449faa3955a21a0160930e95f534f), [67531dd](https://github.com/IDNI/tau-testnet/commit/67531ddfdda4dcf272e4876f9d89e386bd8fb2d7))
- Breaking: every transaction now carries `expire_at_height`, the first block height at which it is too late to include it, and the signature covers it. The `--expire-in N` option of the command line counts from the next block, so `--expire-in 1` asks for one block, and when a node does not report its latest block height, the command line asks for the chain instead of counting from zero. (PRs: none / Issues: none / Commits: [d734145](https://github.com/IDNI/tau-testnet/commit/d734145849ae4c00a32f53fa7f434b9922925dd6), [b05f153](https://github.com/IDNI/tau-testnet/commit/b05f1533e3485d1e819a7778a9743b1ea1b85dfa), [335fe06](https://github.com/IDNI/tau-testnet/commit/335fe06dc938964ee32319d94438d9093fdf4767))
- Breaking: the policy and fee streams (`o5`, `o8`) are typed with 24 bits from the genesis block, an untyped mention in a rule is refused, and a rule that changes nothing is no longer charged a fee. (PRs: none / Issues: none / Commits: [03edabb](https://github.com/IDNI/tau-testnet/commit/03edabbf097ca36c19f1f5de748373373bf6e9b3))
- A rule is checked at sending exactly as it will be applied, and the time allowed for that check was raised from 8 to 60 seconds. The command line waits 75 seconds so it still shows the timeout error. (PRs: none / Issues: none / Commits: [e0d0634](https://github.com/IDNI/tau-testnet/commit/e0d06340ab503c24578062ede11cc4372e036c1b), [a7c2d89](https://github.com/IDNI/tau-testnet/commit/a7c2d8988497f5cf3c707293e6ad0e15f43b7098), [ac58e7b](https://github.com/IDNI/tau-testnet/commit/ac58e7b1db065f0b12ea8978363be18ba3b6bd75))
- `gettxstatus` now says why a transaction was rejected when its block was applied. (PRs: none / Issues: none / Commits: [aee9fcc](https://github.com/IDNI/tau-testnet/commit/aee9fcc632b8f5c4c1f8459588638c4efe1c5110))
- A node now logs how its main Tau engine starts up and runs. (PRs: none / Issues: none / Commits: [be6c4f0](https://github.com/IDNI/tau-testnet/commit/be6c4f09ddeecba1cb5422c548170f2907da0f36))

### Fixed

- A transaction that is sent is now checked on its own, separately from other requests. (PRs: none / Issues: none / Commits: [16fb530](https://github.com/IDNI/tau-testnet/commit/16fb5304b788539ae0cc70fbe3eaa1cc684904ad))
- A step that the engine refuses is now treated as a refusal, not as a step without a result. (PRs: none / Issues: none / Commits: [d7fc3d0](https://github.com/IDNI/tau-testnet/commit/d7fc3d0b3bfdb2990bd4bed1a5c62f169819c3ce))
- A rule that the engine does not accept is not counted as applied, and when a transaction is rejected after its rule was added, the rule is removed again. (PRs: none / Issues: none / Commits: [43e9707](https://github.com/IDNI/tau-testnet/commit/43e9707d8e984fcb0eab3a9b28d8caf57f6e1130), [6f184a2](https://github.com/IDNI/tau-testnet/commit/6f184a292e55b1cc5e1698cc6ecb43560cbae8c0))
- Sending a transaction and building a block at the same time no longer interfere with each other's rules. (PRs: none / Issues: none / Commits: [442648d](https://github.com/IDNI/tau-testnet/commit/442648d7c44b280258bc3c7459310a4cdd7a8e4c))
- Requests to read data no longer fail while a block is being built. (PRs: none / Issues: none / Commits: [9408d42](https://github.com/IDNI/tau-testnet/commit/9408d42cacc759d2bdd68f35e0ed64de9d6c13b2))
- A block that carries a rule now adds to the rules before it instead of replacing them. (PRs: none / Issues: none / Commits: [7143425](https://github.com/IDNI/tau-testnet/commit/7143425b1c1f194d15209baf77b3e5ab754fcaeb))
- Block header checks and the choice of who may propose a block now use the consensus rules alone. (PRs: none / Issues: none / Commits: [85e839f](https://github.com/IDNI/tau-testnet/commit/85e839fce4edf22081a86298e6da2ae76ea3637f))
- A node can now sync a chain longer than 2000 blocks: choosing between forks walks back only to the point where they split. (PRs: none / Issues: none / Commits: [e3d8071](https://github.com/IDNI/tau-testnet/commit/e3d8071d8920487c0347286689515ae0a0929abf))
- Two nodes started on one machine can now connect; the node's own WebSocket server used to take the peer-to-peer port, and a node with no listener now says so. (PRs: none / Issues: none / Commits: [4e30ee5](https://github.com/IDNI/tau-testnet/commit/4e30ee5332a1341c92e344377e73c77aba72d2d5))
- Dashboard connections are now capped and `getblocks` through WebSocket returns the chain in windows, so a node stays responsive while dashboards are connected. (PRs: none / Issues: none / Commits: [e2c1f62](https://github.com/IDNI/tau-testnet/commit/e2c1f622291e4ef966a2ecf832181c46ba15e0a9))
- `getblocks` now respects the limit the command line sends. (PRs: none / Issues: none / Commits: [3943a99](https://github.com/IDNI/tau-testnet/commit/3943a999ee55412e40cff074d9082fc8e772d5e3))
- A refused rule is no longer treated as a node crash, which had blocked governance on a healthy node for a day. (PRs: none / Issues: none / Commits: [7859c9d](https://github.com/IDNI/tau-testnet/commit/7859c9d7d7a8544475fe98f45cd5e09ed135f02e))
- The node works with current Tau engine builds again. A change in what the engine prints stopped its rules from updating, and no block could be produced. (PRs: none / Issues: none / Commits: [8c3aca6](https://github.com/IDNI/tau-testnet/commit/8c3aca67245ac12b3b7a556100e0e76d1132d27e))
- The short ids the node uses for public keys inside rules now stay the same when blocks come and go, and the width chosen stays fixed while the node runs. (PRs: none / Issues: none / Commits: [243546c](https://github.com/IDNI/tau-testnet/commit/243546cdb57574e430fef0c02fcece2a59ad2010), [921c47a](https://github.com/IDNI/tau-testnet/commit/921c47a8b81cd85c7a4287b36bbd6cfaeaccbe0a), [e3dbb3e](https://github.com/IDNI/tau-testnet/commit/e3dbb3e8607125a10aae6213a1c5a2e85950e923))
- A refusal of a rule reaches the wallet as plain text, without colour codes. (PRs: none / Issues: none / Commits: [27b8b50](https://github.com/IDNI/tau-testnet/commit/27b8b50587f482f7560556c45ae2c9cc8fbf15de))
- A new account with a test-network balance can now pay the fee on a transaction that carries only a rule. (PRs: none / Issues: none / Commits: [8c8c2d3](https://github.com/IDNI/tau-testnet/commit/8c8c2d3e1fce5ae9ccc4cfbce4f079fef97d301d))
- A co-signature request whose transaction never paid its fee is released, and accepting an offered policy now ends the acceptor's open requests; two further approval bugs found on a live node were fixed. (PRs: none / Issues: none / Commits: [bdc7503](https://github.com/IDNI/tau-testnet/commit/bdc75038e99037ab1afc4acc254685b1d4d302c2), [1d029cf](https://github.com/IDNI/tau-testnet/commit/1d029cf098a939c4d1a251a202d9c36dff2b806e), [5c41dfd](https://github.com/IDNI/tau-testnet/commit/5c41dfd1158f8d68f2038903348e03cbe97297c3))

### Performance

- A received block that extends the latest block is now added directly, without rebuilding the chain from genesis. (PRs: none / Issues: none / Commits: [9aec718](https://github.com/IDNI/tau-testnet/commit/9aec7180bd350e38de41cc46eb9758bb2eeee325))

### Documentation

- A user and operator guide for co-signature approvals, clause-form wallet templates, and the command line protocol reference. (PRs: none / Issues: none / Commits: [1e20dcf](https://github.com/IDNI/tau-testnet/commit/1e20dcfbbd6ef59264f58681bc0c57968ec78257), [c179731](https://github.com/IDNI/tau-testnet/commit/c17973165082bae95a65b524a8d55ee345d92862), [ed7c666](https://github.com/IDNI/tau-testnet/commit/ed7c666b7cf32c1872779b88a1a619cfcf6602cb), [203a3d1](https://github.com/IDNI/tau-testnet/commit/203a3d1239decabb31c6c4a1938386febb6e8154))

### Internal

- A script runs the acceptance checks for the main Tau engine in a separate process, on throwaway nodes. (PRs: none / Issues: none / Commits: [e0eacb0](https://github.com/IDNI/tau-testnet/commit/e0eacb0b590c8650627842fd593699c4c3f9985b))

## August 2026

### Added

- Users can offer a rule to other accounts. Each account can accept or reject it, and every acceptor keeps a separate policy. Offers travel on their own network channel, and new read commands and CLI commands show them. (PRs: none / Issues: none / Commits: [2985f94](https://github.com/IDNI/tau-testnet/commit/2985f94274d14db7bc03f403271bd6cd6acd6500), [4724a84](https://github.com/IDNI/tau-testnet/commit/4724a84fe710afa7aad7a8878f3c835236f10813), [0245afb](https://github.com/IDNI/tau-testnet/commit/0245afbb087d0eb12936e8d931e892426d23a969), [b66a303](https://github.com/IDNI/tau-testnet/commit/b66a303eb765b9df0545436b44ed684de3ba4462), [2d371ba](https://github.com/IDNI/tau-testnet/commit/2d371ba7f373ca95cc638468f5f3d1ef6c072468), [e3d6aba](https://github.com/IDNI/tau-testnet/commit/e3d6abac6704c68ab33497503b5d1819f26d4e4d), [3935509](https://github.com/IDNI/tau-testnet/commit/393550963a0bb288a2e7a92df6cf2641d508faec))
- A transfer can require co-signatures: the sender parks a request naming the approvers, each approver votes, and the transfer is released once the needed approvers have signed. An account's own policy rule is registered as a clause of that account. (PRs: none / Issues: none / Commits: [20a2c0f](https://github.com/IDNI/tau-testnet/commit/20a2c0f34e43929c896456365bebe29435e6982f), [a3cc2e0](https://github.com/IDNI/tau-testnet/commit/a3cc2e02d47cdb2f5763b3217c3b1afcdf252daf), [d1ee41f](https://github.com/IDNI/tau-testnet/commit/d1ee41fbdf1342db2a7d70f0305270de1cd4cf06), [bf26432](https://github.com/IDNI/tau-testnet/commit/bf26432136a90422afec53f74a825377cbcf506a), [c85280c](https://github.com/IDNI/tau-testnet/commit/c85280c7765fff617ec35fb623e80373c97364ee))
- `checktx` asks a node whether a transaction would be accepted without sending it. (PRs: none / Issues: [#26](https://github.com/IDNI/tau-testnet/issues/26) / Commits: [5606b09](https://github.com/IDNI/tau-testnet/commit/5606b0991b32037ea97c5f78f73487d9bef709ab))
- Rules can now read the sender's balance as it was at the previous block (`i2`) and the seconds since the account's last transfer (`i16`), which makes cooldowns and rate limits possible. (PRs: none / Issues: [#20](https://github.com/IDNI/tau-testnet/issues/20), [#21](https://github.com/IDNI/tau-testnet/issues/21) / Commits: [795934e](https://github.com/IDNI/tau-testnet/commit/795934e6c5cae78fa9976a497ae35bbaf79fc29f), [ce9fa6e](https://github.com/IDNI/tau-testnet/commit/ce9fa6ea061ea2f8bd00bc998934a11bdd9a537f))
- Governance can send the fee to a chosen account, such as a treasury, instead of the block producer. (PRs: none / Issues: [#25](https://github.com/IDNI/tau-testnet/issues/25) / Commits: [62b9bfc](https://github.com/IDNI/tau-testnet/commit/62b9bfca511ff2afe132d18725c2f9b47c4ddb1e))
- `getgovernance` re-checks each scheduled update against the current validators and reports whether it would still work. (PRs: none / Issues: [#24](https://github.com/IDNI/tau-testnet/issues/24) / Commits: [1b3905e](https://github.com/IDNI/tau-testnet/commit/1b3905e30b25f381a523c85a7f782bd9da49169d))
- `sendtx` now returns the update id of a governance proposal, `getgovernance` shows the vote quorum and the contents of activated proposals, and a refused transaction carries a machine-readable code so a wallet can tell a proposal that already landed from one that was refused. (PRs: none / Issues: [#23](https://github.com/IDNI/tau-testnet/issues/23) / Commits: [49323a7](https://github.com/IDNI/tau-testnet/commit/49323a793a973bf62c34853a9be14950aa75fb07), [b6993be](https://github.com/IDNI/tau-testnet/commit/b6993be3c1f5c7fd49fa12248bedcecd0ea5dad9))

### Changed

- Breaking: a rule that writes the shared policy or fee streams (`o5`, `o8`) must now say which sender it applies to, by reading `i12`. (PRs: none / Issues: [#24](https://github.com/IDNI/tau-testnet/issues/24) / Commits: [c1194d4](https://github.com/IDNI/tau-testnet/commit/c1194d48ef2674460727e447a5440b5b71aeed43))
- Nodes now limit how fast one client may send commands, over both WebSocket and TCP, with a stricter limit on commands that start a compile. (PRs: none / Issues: none / Commits: [b5e081b](https://github.com/IDNI/tau-testnet/commit/b5e081b754fbbe3e4fa0ddc64fd24f70b9aeecae))
- Transaction signatures are now checked by one shared routine. (PRs: none / Issues: none / Commits: [29523c8](https://github.com/IDNI/tau-testnet/commit/29523c8a9b41b6f628ed2958fe31975e442d3d13))

### Fixed

- Rules sent to the node are now really checked: errors the Tau engine reports were not being seen, so bad rules passed. (PRs: none / Issues: none / Commits: [75f2b05](https://github.com/IDNI/tau-testnet/commit/75f2b05309a8193be736fe6a0755639a4a4a108b))
- Governance proposals with an unknown setting are now refused when sent; they used to pass every vote and then do nothing. (PRs: none / Issues: none / Commits: [cdaa8be](https://github.com/IDNI/tau-testnet/commit/cdaa8be42a64d5c3c78055ed9bbc32939f63a99b))
- Amounts above 16,777,215 are now refused when sent, since the rules cannot hold more. (PRs: none / Issues: none / Commits: [597c7be](https://github.com/IDNI/tau-testnet/commit/597c7be00903024628ec14c9c3ab07d96df9c3f1))
- A governance proposal's rule check can no longer hang a node. (PRs: none / Issues: [#24](https://github.com/IDNI/tau-testnet/issues/24) / Commits: [e085c79](https://github.com/IDNI/tau-testnet/commit/e085c798b9b1a4f6659327645d13b6b8afc4d1f3))
- Wallet and verification tools now read the whole reply, so large replies such as `getgovernance` with scheduled rules no longer fail to parse. (PRs: none / Issues: [#24](https://github.com/IDNI/tau-testnet/issues/24) / Commits: [8c054f5](https://github.com/IDNI/tau-testnet/commit/8c054f5c2e81cf79e543d2cd3425d529d33f67c6))
- Two blocks can no longer be built on the same parent at once; a failed attempt used to discard waiting transactions, leaving senders stuck. (PRs: none / Issues: none / Commits: [437fdaa](https://github.com/IDNI/tau-testnet/commit/437fdaa4a711e337f497c092e2ee25e724e041ee), [54d1fc6](https://github.com/IDNI/tau-testnet/commit/54d1fc6a58ba920f7b8a0041fd58d08f14b401e9))
- Two transactions can no longer enter the Tau engine at once, which could garble its output. (PRs: none / Issues: none / Commits: [6758ea6](https://github.com/IDNI/tau-testnet/commit/6758ea65e275dfc61353432ccd981c3d0be9479f), [614aba0](https://github.com/IDNI/tau-testnet/commit/614aba0377fa7e8e933e1fa1b1a1f9c9c88f5b33))

### Performance

- Coin transfers no longer wait behind rule transactions, and the amount of rule work in one block is capped. (PRs: none / Issues: none / Commits: [40a5183](https://github.com/IDNI/tau-testnet/commit/40a51830df316e45079ef7bcd5b2e3a713fccd28))

### Documentation

- The documentation now says that `pending_outgoing` leaves out the fee, which is reported in `pending_fees`. (PRs: none / Issues: [#28](https://github.com/IDNI/tau-testnet/issues/28) / Commits: [4c6fc97](https://github.com/IDNI/tau-testnet/commit/4c6fc9773a6239f86329224affee11ce74c4e56e))

## July 2026

### Added

- Validators can now vote to switch how block producers are chosen, from a fixed list to a stake rule and back, and nodes verify blocks under whichever rule is active. A second mode lets the genesis rule itself name the allowed block producers. (PRs: none / Issues: none / Commits: [fe537cf](https://github.com/IDNI/tau-testnet/commit/fe537cfa38c75753dcf0b6c3a06d9df3692510ab), [e3604eb](https://github.com/IDNI/tau-testnet/commit/e3604eb7aa00a02a3e897600268fb457ec73337f), [3f27baf](https://github.com/IDNI/tau-testnet/commit/3f27baffa9ccbb25cbda9dfe9690d770cec80761), [a872ccd](https://github.com/IDNI/tau-testnet/commit/a872ccdfdecfccebb61e1517090d6c350f4c009f), [92fa7a4](https://github.com/IDNI/tau-testnet/commit/92fa7a4d9b4035004fd6dde6634bfaa70c526e10), [3521a08](https://github.com/IDNI/tau-testnet/commit/3521a08ffe2387eda38958eda37ab85a72f69f99))
- `getaccountstate` shows an account's balance together with what is waiting in the node (outgoing, incoming and fees) and the amount still available. `gettxstatus` tells whether a transaction is queued, confirmed, expired, evicted or rejected. (PRs: none / Issues: [#11](https://github.com/IDNI/tau-testnet/issues/11) / Commits: [7676af3](https://github.com/IDNI/tau-testnet/commit/7676af317a15565bd469ad61490517f21bad0f3b))
- `TAU_HASH_TRACE` makes a node log the parts of each block's state hash, to find where two nodes disagree. (PRs: none / Issues: none / Commits: [7a9e24e](https://github.com/IDNI/tau-testnet/commit/7a9e24e8b60f54130915777d02c5d08a99ca1448))

### Changed

- The number of votes a governance proposal needs can now be changed by a proposal, instead of being fixed at genesis. (PRs: none / Issues: [#18](https://github.com/IDNI/tau-testnet/issues/18) / Commits: [6fb9c13](https://github.com/IDNI/tau-testnet/commit/6fb9c1312623f5f09eac125f016b0c8cb4cdeb91))
- Breaking: the genesis of the public test network was regenerated with the fee rule, and the genesis tooling now reproduces it exactly. Existing chains started from the old one need a new genesis. (PRs: none / Issues: none / Commits: [f8a18c8](https://github.com/IDNI/tau-testnet/commit/f8a18c8f5d572ce4da75f1cecd716a058558aa85))

### Fixed

- Rules that combine a transaction's transfer with custom inputs, for example a passphrase check or a second approval, can now stop the transaction when it is sent, not only when its block is applied. Custom input numbers from 13 upward stay usable. (PRs: none / Issues: [#16](https://github.com/IDNI/tau-testnet/issues/16) / Commits: [0a6bbbe](https://github.com/IDNI/tau-testnet/commit/0a6bbbee147f05618891b138f7947e39f94715a5), [3876210](https://github.com/IDNI/tau-testnet/commit/38762104e56da9174d3e66ef2db152749b810464), [0f5418d](https://github.com/IDNI/tau-testnet/commit/0f5418d583ccd0d8b77856b93d9f58234595bec7))
- A rule that takes a long time to check can no longer hold up a node when a transaction is sent, and a large reply is no longer cut short on the TCP connection. (PRs: none / Issues: [#24](https://github.com/IDNI/tau-testnet/issues/24) / Commits: [e62e593](https://github.com/IDNI/tau-testnet/commit/e62e593c225830e2387eed90daaf062c7b5db772))
- A node that fell behind, or whose idle connections had died, now catches up: handshakes are retried and the latest block is announced again every few seconds, including before the first block. (PRs: none / Issues: none / Commits: [8449ceb](https://github.com/IDNI/tau-testnet/commit/8449ceb267f8a36fec14ca7be1f728491d73fa25), [2c3c475](https://github.com/IDNI/tau-testnet/commit/2c3c47586ae8e94221b4ad02277457dd9b29c1e7), [650165c](https://github.com/IDNI/tau-testnet/commit/650165c7f8c492e49ea20b2f6aa16c74175467db))
- A node that has run for a long time and a node that was just restarted now agree on whether a block is valid after a rule change. (PRs: none / Issues: none / Commits: [5e77d12](https://github.com/IDNI/tau-testnet/commit/5e77d12677bac308d5c64a240115a138d8ddb760), [43b94e4](https://github.com/IDNI/tau-testnet/commit/43b94e46d9df2f68bb1a4323cf2ad4e040ebbca6))
- Accounts that only sent governance transactions, with no funds, are now stored, which stops nodes from disagreeing on the state after a rule change. (PRs: none / Issues: none / Commits: [ddb680b](https://github.com/IDNI/tau-testnet/commit/ddb680b218ec82ea762979bbe0948dee9c36367d))
- A chain rebuild that fails now stops with a clear message and leaves the data untouched, and scheduled governance updates survive a restart. (PRs: none / Issues: none / Commits: [002c8a4](https://github.com/IDNI/tau-testnet/commit/002c8a4e55c6837a23cfefa03e000fbb7bf7d448))
- `getgovernance` now shows the full rule text, activation height and proposer of a scheduled proposal. (PRs: [#27](https://github.com/IDNI/tau-testnet/pull/27) / Issues: none / Commits: [b33808a](https://github.com/IDNI/tau-testnet/commit/b33808aa24c1416e3ce467727efcba9d92c91ced), [3587a5d](https://github.com/IDNI/tau-testnet/commit/3587a5d83ecc26424e395657de3eb4767e2841cf))

### Performance

- A node no longer handles wide public keys on every block when the stake rule is in use; one block had taken about 90 seconds on a demo machine. (PRs: none / Issues: none / Commits: [eb4f7f6](https://github.com/IDNI/tau-testnet/commit/eb4f7f6525eb8a912217ece4820a5c1a955755f2))

### Documentation

- A four-node demo network with a step-by-step guide shows the switch to stake and back, including how to abort and recover. (PRs: none / Issues: none / Commits: [06907b7](https://github.com/IDNI/tau-testnet/commit/06907b7e3edf44e3afc410ec3cab764022d19d0f), [9b0aef6](https://github.com/IDNI/tau-testnet/commit/9b0aef6482998a5a65fc389e381042d25f9ceae6), [d5e59bf](https://github.com/IDNI/tau-testnet/commit/d5e59bfc9f22217e00ceeb4ae6ac57fe7bf63fba), [dd3632e](https://github.com/IDNI/tau-testnet/commit/dd3632e4116823f2e8f057c375b36cd34dc1326f))

### Internal

- Automated checks on the main branch run again. (PRs: none / Issues: none / Commits: [8e7d1c0](https://github.com/IDNI/tau-testnet/commit/8e7d1c09dd9437cc532da91deb612514abc2c6b0), [7aa467a](https://github.com/IDNI/tau-testnet/commit/7aa467a53f8f74c05818be98098fdfe1d5778aad), [21b371b](https://github.com/IDNI/tau-testnet/commit/21b371b0dac5aaeda5aee490bcfaeb5451a8c7d6))

## June 2026

### Added

- Breaking: fees are now set by the chain's own rules: validators vote on the base fee and accounts can add their own fee through a rule. Every transaction must carry a `fee_limit`, so a wallet that does not set it can no longer send. The sender pays the actual fee, and the block producer receives it. A transaction whose limit is too low is refused with the fee it needs. A new network gets a base fee of 10 by default. (PRs: none / Issues: none / Commits: [cfbe09d](https://github.com/IDNI/tau-testnet/commit/cfbe09df188285830c5a6d893f22366c0fc23f54))
- A watchdog process restarts a node whose Tau engine stops answering, and a node now keeps a copy of its database instead of deleting it when that happens. (PRs: none / Issues: none / Commits: [aca2c5a](https://github.com/IDNI/tau-testnet/commit/aca2c5a43f2a7335516c2856e03879bb84534a64), [2d036ba](https://github.com/IDNI/tau-testnet/commit/2d036bae07b0bb1972586defa62d3182ec424791))
- A ready-made join profile for the public test network and a rewritten guide let someone on Windows, macOS or Linux join with one command through Docker or from source. (PRs: none / Issues: none / Commits: [bcc5818](https://github.com/IDNI/tau-testnet/commit/bcc5818c8d53b7ebc5e485f5c9fc4430acf4669a), [a89a6c9](https://github.com/IDNI/tau-testnet/commit/a89a6c97d7eae8c0acf7b85a864bc92e1652fbe0))
- A limit on the number of transactions waiting in a node, set with `TAU_MAX_MEMPOOL_TXS`. A full node refuses new ones with a `MEMPOOL_FULL` error. (PRs: none / Issues: none / Commits: [64302c0](https://github.com/IDNI/tau-testnet/commit/64302c016099b012d7c47269bf15c1efd0833458))
- Launch hardening: the validator set and voting quorum now live on the chain, new nodes check the genesis before connecting, bootstrap retries back off, and the database refuses a schema it does not know. (PRs: none / Issues: none / Commits: [1d9f603](https://github.com/IDNI/tau-testnet/commit/1d9f603dda104902811e23460313cb4b1bc1e66b))

### Changed

- Breaking: balances, amounts and fees now use 24 bits instead of 16, so values up to 16,777,215 fit instead of 65,535. The web and Android wallets follow. (PRs: none / Issues: none / Commits: [519fec0](https://github.com/IDNI/tau-testnet/commit/519fec0ed34fdc687d08b09afcf3c139751e4ed1), [d6bc92c](https://github.com/IDNI/tau-testnet/commit/d6bc92caeb07b2c51dc18843f92f77a84d8ef036))
- Breaking: the wallets read the node's uniform JSON replies. The old prefix formats are gone. (PRs: none / Issues: none / Commits: [a99c059](https://github.com/IDNI/tau-testnet/commit/a99c059e5fd1c8ee5d1791f0dc48280c2f2fdcb1))
- Breaking: a transaction's rule is checked when a block is applied. Streams 2 to 11 are reserved and custom inputs start at input 13, and the transfer policy and recipient whitelist now apply to real data. (PRs: none / Issues: none / Commits: [09d54d4](https://github.com/IDNI/tau-testnet/commit/09d54d4767dbdf6596380f49bfb4a97ca43a8761))

### Fixed

- A transaction whose rule cannot be compiled is now refused before it reaches a block, and a rule that hangs the engine can no longer freeze the node. (PRs: none / Issues: none / Commits: [13c5a96](https://github.com/IDNI/tau-testnet/commit/13c5a96b6a5b2369412cc3a109850d1dfa9990cd), [c8f05d0](https://github.com/IDNI/tau-testnet/commit/c8f05d0d08a9278bd55c05b762ff3bea9388f8ea))
- A second node can now sync past the genesis block; rules that decide block validity were not reloaded when it rebuilt its state. (PRs: none / Issues: none / Commits: [cb0ee0a](https://github.com/IDNI/tau-testnet/commit/cb0ee0a2b51aa72202f711035d7cb528b815d6a6))
- Applying a block no longer overwrites the stored chain rules with the account rules. (PRs: none / Issues: none / Commits: [d83ec28](https://github.com/IDNI/tau-testnet/commit/d83ec28ccfdb8397e95fd5aefd242cdb1dcbc2bf))
- The genesis rules had a stray fragment that corrupted how rules join; it is removed and the genesis hashes recomputed. (PRs: none / Issues: none / Commits: [50df789](https://github.com/IDNI/tau-testnet/commit/50df7890ea1369a1ffe30260c75fe0109c19f627))
- Rules are restored correctly after a check, and large keys stay readable by Tau afterwards. (PRs: none / Issues: none / Commits: [84c924b](https://github.com/IDNI/tau-testnet/commit/84c924ba03988479e0a2e1c8504c0dfcb11e32f0))
- A new network's genesis now carries the fee rule correctly; before, it failed to load without any message. (PRs: none / Issues: none / Commits: [c945678](https://github.com/IDNI/tau-testnet/commit/c945678321bc6769a52ee03b64dfd62a9851b34e))
- Private keys starting with a zero no longer break genesis creation with a validator key. (PRs: none / Issues: none / Commits: [630898b](https://github.com/IDNI/tau-testnet/commit/630898b222a0c1bdbdeacb18653d312311e1ee2e))
- Several checks on data received from other nodes were tightened: shared transactions, blocks and state snapshots must now match what they claim to be, and the test-only switch is ignored outside tests. (PRs: none / Issues: [#8](https://github.com/IDNI/tau-testnet/issues/8), [#9](https://github.com/IDNI/tau-testnet/issues/9), [#10](https://github.com/IDNI/tau-testnet/issues/10) / Commits: [a676fda](https://github.com/IDNI/tau-testnet/commit/a676fdab0c2ef59a744d65914ab9eeb42ecdabcd))
- A failed rule activation or a failed state rebuild now stops cleanly instead of carrying on with a damaged state. (PRs: none / Issues: none / Commits: [13aa5cc](https://github.com/IDNI/tau-testnet/commit/13aa5cc25a5ca371b8739523675b3896e80fac0d))

### Performance

- Long account keys used only for equality are replaced by short ids inside Tau, which makes transfers and rules much faster. Results are unchanged. (PRs: none / Issues: none / Commits: [841e22c](https://github.com/IDNI/tau-testnet/commit/841e22c351fd42bf6d209cfbeb994d854d1d308e), [ff43284](https://github.com/IDNI/tau-testnet/commit/ff43284fac96c0e7b32b865aa91999975d112ab8))
- A rule is no longer checked twice when sent; the second check could take minutes and trigger a restart loop. (PRs: none / Issues: none / Commits: [c6adcab](https://github.com/IDNI/tau-testnet/commit/c6adcab4d659a981119a063cc0052609fbb07d67))

## May 2026

### Changed

- Breaking: every reply to a command now uses one JSON format that says whether it succeeded and carries an error code on failure. Clients that read the old `SUCCESS:` and `FAILURE:` prefixes must be updated. The network library was upgraded, and `node run --listen` now honours its option. (PRs: none / Issues: none / Commits: [638661d](https://github.com/IDNI/tau-testnet/commit/638661d654a7449193f103c54fefc9f9b25f7e2d))
- Validators are now owned by the chain: a local setting no longer overrides the active validator set, and a governance update can add or remove validators. (PRs: none / Issues: none / Commits: [5974075](https://github.com/IDNI/tau-testnet/commit/5974075440d51baa39377f9a153b7d253f5fb175))
- Each governance proposal records who proposed it, and `getgovernance` shows it. (PRs: none / Issues: none / Commits: [b944c57](https://github.com/IDNI/tau-testnet/commit/b944c57af0c4c1da3f8ea5ca64e2536e12c98e78))

### Fixed

- Rule activations now update the live rules correctly, including after a chain reorganisation or replay. (PRs: none / Issues: none / Commits: [c16992c](https://github.com/IDNI/tau-testnet/commit/c16992cd142ae4d274b377e7763655401040fd91))
- A transaction whose rule is not text is now rejected cleanly instead of causing an error in the node. (PRs: none / Issues: none / Commits: [ae2afe5](https://github.com/IDNI/tau-testnet/commit/ae2afe572240a6d001435566e696c2a1ed1856b9))

## April 2026

### Added

- Rules that govern the chain itself can now be proposed, voted on by validators and activated at a scheduled block. The `getgovernance` command shows validators, votes and pending updates, and the browser wallet has a governance panel with rule templates. (PRs: none / Issues: none / Commits: [49f2b3c](https://github.com/IDNI/tau-testnet/commit/49f2b3c58fe7d7684506307d745441b3254d3f55), [b206060](https://github.com/IDNI/tau-testnet/commit/b206060d71e580a6197f5c3a64ea9e30b025e930), [47e8e6a](https://github.com/IDNI/tau-testnet/commit/47e8e6a64c375229202fbda3c83e3e42c70b01f3), [618ee6d](https://github.com/IDNI/tau-testnet/commit/618ee6d13cf4bd45d61e3da47beb634b618c1d4a), [384a244](https://github.com/IDNI/tau-testnet/commit/384a24443e50c0d7cc3c82c215922afa3b119c86))
- Breaking: a chain now starts from a genesis file made by new genesis tooling, and a node refuses to start with a state that does not match it. Existing chains need a new genesis. (PRs: none / Issues: none / Commits: [80b509d](https://github.com/IDNI/tau-testnet/commit/80b509d069cac9b15448d431a3dcbf6e722c14a5), [cb43f42](https://github.com/IDNI/tau-testnet/commit/cb43f421df4b5219eb7ff0b71e480eccc560a3a5))
- A developer command-line tool covers running a node, keys, transactions, governance, containers and release packaging. (PRs: none / Issues: none / Commits: [87a4328](https://github.com/IDNI/tau-testnet/commit/87a43284d357b4b45e3a7d0cb877744d82aa1dde))
- A block can be empty when nothing is waiting, or when every waiting transaction fails validation. (PRs: none / Issues: none / Commits: [c82961c](https://github.com/IDNI/tau-testnet/commit/c82961cea5f55352091d4eb2180e3ce6b95785d2))

### Changed

- Peers share the chain's consensus rules and application rules separately, and the network layer follows the new governance steps and transaction types. (PRs: none / Issues: none / Commits: [7e16686](https://github.com/IDNI/tau-testnet/commit/7e16686f6a288512285fece378817587c165c40c), [4bbcca6](https://github.com/IDNI/tau-testnet/commit/4bbcca673cb926465165d18733392026a76e0f59))

### Fixed

- Several crashes and display problems in the wallet and node were fixed. (PRs: none / Issues: none / Commits: [e3901e5](https://github.com/IDNI/tau-testnet/commit/e3901e58d2e0f4a2ac247f6c0451aed58fb9fab7))

## March 2026

### Added

- Several validators can now take turns producing blocks in a fixed order, listed in the new `MINER_PUBKEYS` setting. (PRs: none / Issues: none / Commits: [5575a04](https://github.com/IDNI/tau-testnet/commit/5575a0497442c77e8177d2a5004ef68c98b4ec7e))
- A node follows the canonical chain: it keeps competing forks, picks the best head the same way everywhere and rebuilds its state when the chain reorganises. (PRs: none / Issues: none / Commits: [3840df1](https://github.com/IDNI/tau-testnet/commit/3840df15235341bbe26f3178df9fdcf2bc7350fa))
- One Tau step can now return both the transfer verdict and an account's own policy, and a transfer is refused when that policy says no. (PRs: none / Issues: none / Commits: [c083062](https://github.com/IDNI/tau-testnet/commit/c083062876fe5a1daf6654f3c89f9a6d428669d8))

### Changed

- Block timestamps are fed to Tau, transaction expiry uses block time, and rules can no longer write to the first six system streams. The browser wallet gained an address book and a confirmation step for sensitive actions. (PRs: none / Issues: none / Commits: [eccf9f0](https://github.com/IDNI/tau-testnet/commit/eccf9f064a106b4db59a3e13236f7f322d4a12b1))

### Removed

- Breaking: running the Tau engine in a container was removed; nodes now always use the in-process engine. (PRs: none / Issues: none / Commits: [f7d4572](https://github.com/IDNI/tau-testnet/commit/f7d457206f77bae23e920237f4ea7307ba8b85ef))

## February 2026

### Added

- A node can now run the Tau engine inside its own process by setting `TAU_NATIVE`, and a node that cannot fetch a block's state from its peers replays the block's transactions to rebuild it. (PRs: none / Issues: none / Commits: [06af7a4](https://github.com/IDNI/tau-testnet/commit/06af7a4cd4ab3a19d6db619eb6737a07cf273b19), [8df9f93](https://github.com/IDNI/tau-testnet/commit/8df9f93a19c051ddb0c68b59d7296be886b6c0bc))
- A ready-made container setup runs a node with the in-process Tau engine, and nodes listen on all addresses by default so they work inside containers. (PRs: none / Issues: none / Commits: [e39e24b](https://github.com/IDNI/tau-testnet/commit/e39e24b256bf7694877b155d187c4dba62584a7f), [d83f64f](https://github.com/IDNI/tau-testnet/commit/d83f64f90d39c397e8e933629ff3247f39595878), [a233af9](https://github.com/IDNI/tau-testnet/commit/a233af943f9c211d59c7dedcd0a25a1d1f63bb73))
- A `gettaustate` command shows the state of the Tau engine, and wallets can request it. Several transactions can now be sent in quick succession because the sequence number counts those already waiting. (PRs: none / Issues: none / Commits: [3579154](https://github.com/IDNI/tau-testnet/commit/3579154e115476bcc4dbeac871ce7739901ae2da))
- The browser wallet tries a secure connection first and falls back to a plain one, and works better on phones. (PRs: none / Issues: none / Commits: [120d1c4](https://github.com/IDNI/tau-testnet/commit/120d1c4bba31076f1d5578705f8e469fc23eec70))
- A bug report form on GitHub. (PRs: none / Issues: none / Commits: [1032df8](https://github.com/IDNI/tau-testnet/commit/1032df8dbbc862306e681e7221f46b626b4cc8e2))

### Changed

- The numeric width used for transfers was reduced to 16 bits to speed up testing, so large balances do not fit yet. (PRs: none / Issues: none / Commits: [5c44981](https://github.com/IDNI/tau-testnet/commit/5c44981e5f1035b4bcaa745522353dd4cb7b1bf3))

### Fixed

- Output from the Tau engine is read correctly again, including output the engine prints directly. (PRs: none / Issues: none / Commits: [69deea0](https://github.com/IDNI/tau-testnet/commit/69deea00ac291cc28dbca319a2a3465d9a9256a9))

## January 2026

### Added

- A browser wallet: connect to a node over WebSocket, create or import keys, and send signed transactions with optional rules and a syntax check. (PRs: none / Issues: none / Commits: [e7aa5e0](https://github.com/IDNI/tau-testnet/commit/e7aa5e0368bd2041a9053a833c5490cd41c586ad))
- Nodes now accept WebSocket connections for wallets and clients, and the node's communication with the Tau engine is steadier: exchanges no longer overlap and restarts are rate-limited. (PRs: none / Issues: none / Commits: [b294250](https://github.com/IDNI/tau-testnet/commit/b29425013bc7e99b962a86d98b8e4c4b4beba0d1))
- Transactions can carry custom inputs that Tau validates before they run. A transaction that fails while running is still included in the block, with a failed receipt. The wallets support this. (PRs: none / Issues: none / Commits: [2deccad](https://github.com/IDNI/tau-testnet/commit/2deccade5cba3cded3b8acaeefaf7ff1ed961281))
- A helper script generates a block producer's keys, and the WebSocket server can serve over TLS when a certificate and key are provided. (PRs: none / Issues: none / Commits: [afd4393](https://github.com/IDNI/tau-testnet/commit/afd4393e23a0fa7564f4d81f283cce3f84cce0a7))
- A node operator can now cap connections and per-peer message rates. (PRs: none / Issues: none / Commits: [a6db713](https://github.com/IDNI/tau-testnet/commit/a6db71313519d8dc9d12520d53e4f1378d418d18), [0b7bf01](https://github.com/IDNI/tau-testnet/commit/0b7bf0140b71bd218b6b8459f479e6852f27b80b))

## December 2025

### Added

- Nodes now publish each block's account and rule snapshot to the peer network, and following nodes fetch it instead of re-running every transaction, including on startup. (PRs: none / Issues: none / Commits: [daca2bf](https://github.com/IDNI/tau-testnet/commit/daca2bfe608ef8c3b023f4d6eccdb67a5ef42004), [c122148](https://github.com/IDNI/tau-testnet/commit/c122148962a46c9644256d07e9088c44d85d40f3), [b4c903d](https://github.com/IDNI/tau-testnet/commit/b4c903d30bb516458b673abaea0e2f4db87eb990))
- The Android wallet got a new look with dropdowns for host, wallet and recipient and a rule generator. The node gained a `getallaccounts` command and an optional test-network faucet for unknown balances. (PRs: none / Issues: none / Commits: [0913ba5](https://github.com/IDNI/tau-testnet/commit/0913ba597aae52dc0217ee07e4dada84aaf82ed8))

### Fixed

- Block production now checks every transfer before changing any state, so a bad transaction can no longer leave a block half applied. A database upgrade error and a missing signature-library case were also fixed. (PRs: none / Issues: none / Commits: [ccf2c3e](https://github.com/IDNI/tau-testnet/commit/ccf2c3efba0e8ee56fac7290b24908e9dcfdde47))

## November 2025

### Added

- Breaking: blocks are now signed by an authorised block producer and nodes check the signature. A node that produces blocks needs the producer settings, and `TAU_FORCE_TEST` lets tests skip Tau validation. (PRs: none / Issues: none / Commits: [e06fb0e](https://github.com/IDNI/tau-testnet/commit/e06fb0e42eed088014619b6e20234078ce733d81))
- Nodes now discover peers and route messages through a distributed peer directory, and seed it from the connections they already have. (PRs: none / Issues: none / Commits: [e479243](https://github.com/IDNI/tau-testnet/commit/e4792431d10dbd97d4fdd44b36b5af304b308c1d), [93e3555](https://github.com/IDNI/tau-testnet/commit/93e35554296e709c7b29cef2f0d212642322283d), [6726a13](https://github.com/IDNI/tau-testnet/commit/6726a13c71fb26958bd3fe44776dea763abd252d), [75dc906](https://github.com/IDNI/tau-testnet/commit/75dc906bdc39cb0c70f59e2324baabe7718d6b48))

### Changed

- The Tau rule files use the current rule syntax. (PRs: none / Issues: none / Commits: [f804c64](https://github.com/IDNI/tau-testnet/commit/f804c6473c3266c09bd41acdebc0d421ba805d67))

### Documentation

- The README describes the peer directory and its milestones; a software licence and a third-party notice were added. (PRs: none / Issues: none / Commits: [365d402](https://github.com/IDNI/tau-testnet/commit/365d402bb75276207830bc9e4140ba0dd95da553), [d29bdf8](https://github.com/IDNI/tau-testnet/commit/d29bdf838c5093b9b0b31eb296c00bab674ac256), [d7f30f6](https://github.com/IDNI/tau-testnet/commit/d7f30f6aa2ea417e7ddbe0865dbb5c09e27291dd), [f45ee59](https://github.com/IDNI/tau-testnet/commit/f45ee5995d6856538abf3f570b56c12e841d14f7))

## October 2025

### Added

- Blocks and transactions now spread between nodes by broadcast to subscribers instead of announcements to each peer. (PRs: none / Issues: none / Commits: [65b28d9](https://github.com/IDNI/tau-testnet/commit/65b28d9f9b2e817a4777e2071ca77b0877b52272))

### Changed

- Breaking: nodes now use the standard peer-to-peer library and keep a persistent network identity in a key file, set with `TAU_IDENTITY_KEY_PATH`. The default database file is now `node.db` and the bootstrap peer changed, so older data directories are not picked up. (PRs: none / Issues: none / Commits: [4058d3a](https://github.com/IDNI/tau-testnet/commit/4058d3a69068c081d962406ce4789b29155db554))

## September 2025

### Added

- A node can now answer lightweight questions from peers about the latest block and account balances, and accepts transactions sent to it over the network. (PRs: none / Issues: none / Commits: [6484e39](https://github.com/IDNI/tau-testnet/commit/6484e390d81ea17ec46d267deeb0eb4eed2c9edb))
- Peers now connect through the full peer-to-peer stack, with block sync, bootstrap peers and a `gettimestamp` command. Logging is clearer. (PRs: none / Issues: none / Commits: [f78f621](https://github.com/IDNI/tau-testnet/commit/f78f62197af828235ae909de32a2af0f325a85d2))
- The Android wallet now generates keys and signs transactions with the same signature scheme as the nodes, manages several wallets and validates rule syntax. (PRs: none / Issues: none / Commits: [d5ef605](https://github.com/IDNI/tau-testnet/commit/d5ef60508614950198a21370b5c31c35853e2f5b))

## August 2025

### Added

- Nodes can now find each other and exchange blocks and transactions over a peer-to-peer network. (PRs: none / Issues: none / Commits: [48ea888](https://github.com/IDNI/tau-testnet/commit/48ea888719c41fedd5da4ac721612435c68f9ed7))
- An Android wallet app that can send Tau rules, keeps your wallets and checks rule syntax as you type. (PRs: none / Issues: none / Commits: [bb3de9d](https://github.com/IDNI/tau-testnet/commit/bb3de9d8bf0d1ffeba73ce45f132e2e2e3f2a68c))

### Changed

- Transfers are now validated with numbers of any size instead of a fixed-width encoding, which makes the transfer rules easier to read and extend. Tests can also run without the Tau container. (PRs: none / Issues: none / Commits: [d0ede0d](https://github.com/IDNI/tau-testnet/commit/d0ede0d7bd69110e39628a458e9ab3065bd4bc90))
- The node stores its chain state in its database instead of loose files, and a block, its state changes and the cleared waiting list are saved together. On start the node checks its state against the latest block and rebuilds it when they differ. (PRs: none / Issues: none / Commits: [2699657](https://github.com/IDNI/tau-testnet/commit/2699657fb5f471602de244eb6b49566eda67763e))

## July 2025

### Added

- The node now keeps balances, sequence numbers and rules between restarts and stores blocks in its database. (PRs: none / Issues: none / Commits: [2a802d8](https://github.com/IDNI/tau-testnet/commit/2a802d82c3c3ccb21c8e62b59b5764e733f3621e))

## June 2025

### Added

- The node can now build a block from all waiting transactions with the new `createblock` command, and the wallet can trigger it. The wallet also asks the node for the next sequence number, so transactions no longer fail after a node restart. (PRs: none / Issues: none / Commits: [3322dba](https://github.com/IDNI/tau-testnet/commit/3322dbaaeb41704ee234d53398de147ee6f05378))

### Changed

- The reply to `createblock` now lists the transactions placed in the block. (PRs: none / Issues: none / Commits: [4e6040d](https://github.com/IDNI/tau-testnet/commit/4e6040d48c7e65c0b443157063037746e6372419))

### Documentation

- The README gained a banner image and wording fixes. (PRs: none / Issues: none / Commits: [a4ab4e0](https://github.com/IDNI/tau-testnet/commit/a4ab4e0cc770efb75f919f32d957c2dc6c7e94f0), [78d0c64](https://github.com/IDNI/tau-testnet/commit/78d0c64bfee9aaa83123d86d1a38d0b63cac62d1), [d002b7c](https://github.com/IDNI/tau-testnet/commit/d002b7cff57b905bf83d8240ba4587ce811e8bcd), [1ef2bdf](https://github.com/IDNI/tau-testnet/commit/1ef2bdfdb4fd3ec86ca6e32e262e28dd0496eb8a), [cda3e99](https://github.com/IDNI/tau-testnet/commit/cda3e998af814186a5dbecc5fe15c5eba93d29d8), [52b4a6c](https://github.com/IDNI/tau-testnet/commit/52b4a6c9e046de2c4353480e15a117c5dc212cba))

## May 2025

### Added

- The first version of the testnet: a node that accepts client connections, runs the Tau logic engine and keeps a simple chain. (PRs: none / Issues: none / Commits: [bb3ef35](https://github.com/IDNI/tau-testnet/commit/bb3ef359dc6fecbda9313ebc61c73fc9de58d480))
- A transaction can now carry several operations: operation 0 sends a rule to Tau and operation 1 transfers coins. The wallet gained matching commands. (PRs: none / Issues: none / Commits: [26e1346](https://github.com/IDNI/tau-testnet/commit/26e1346eec50a57bcf6c83a250b30f892a125f54), [d302047](https://github.com/IDNI/tau-testnet/commit/d3020477d50880c1adbba31c8ad375a1654b8a2e))
- Transactions are now signed by the wallet and the signature is checked when the node receives them. (PRs: none / Issues: none / Commits: [f17018a](https://github.com/IDNI/tau-testnet/commit/f17018aaeb60ecbac0f37a7ca84f7bc1f79239f7))

### Documentation

- The README describes the new transaction layout. (PRs: none / Issues: none / Commits: [0bce138](https://github.com/IDNI/tau-testnet/commit/0bce13895088c8d51380e015c38ae1ba7bec73a8))
