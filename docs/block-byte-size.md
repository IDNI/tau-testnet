# Block stored JSON byte size

Consensus limits each block to **18 874 368** UTF-8 bytes (`MAX_BLOCK_BYTES` in
`block.py`). This document defines how to count these bytes.

## What is measured

The size of a received block is:

```text
len(json.dumps(Block.from_dict(payload).to_dict()).encode("utf-8"))
```

`payload` is the received JSON object. `Block.from_dict` refuses each non-canonical
form (see "Strict parse"). Past block 0, the parse keeps every received key and value.
So the received bytes are the counted bytes, when the sender writes the JSON text in the
form of this document. Other spaces between JSON tokens, other string escapes, another
key order of the block object or the header, and a repeated key do not change the parsed
block, so they do not change the count.

The block is written to SQLite (`db._write_block_rows`) and returned inside
`{"blocks": […]}` from `get_blocks` in this form.

`json.dumps` uses Python’s defaults unless stated otherwise:

| Option | Value |
| --- | --- |
| `separators` | `(", ", ": ")` — comma and colon each followed by one space |
| `ensure_ascii` | `True` — non-ASCII via `\uXXXX` or surrogate pairs |
| `sort_keys` | `False` |
| `indent` | `None` |

## Key order and object equality

The byte count of an object depends only on its keys and values. A different key
order gives the same byte count. When a key appears twice in a JSON object,
`json.loads` keeps the last value. The node uses only that value, also for the
number rule.

The block object and the header have a fixed set of keys. Their received key order
does not matter. Each transaction object keeps every received key. Past block 0, its
keys must be in sorted order (see "Transactions").

## Strict parse

`Block.from_dict` (`block.py`) applies these rules. A block that breaks a rule is
invalid.

1. The depth rule and the number rule (below) apply to the whole received object.
   They also apply to unknown keys.
2. The block must be a JSON object, and `header` must be a JSON object.
3. The header has exactly the 6 keys of "Header object key order". The block object
   has exactly the 5 keys of "Top-level block object key order". A missing key and an
   unknown key each make the block invalid.
4. Each value has exactly one form:

   | Key | Form |
   | --- | --- |
   | `block_number`, `timestamp` | a JSON integer in 0 to 2^64 - 1 |
   | `previous_hash`, `merkle_root`, `state_hash`, `block_hash` | a string of exactly 64 lower-case hex digits |
   | `proposer_pubkey` | a string of exactly 96 lower-case hex digits |
   | `consensus_proof` | a string of exactly 192 lower-case hex digits |
   | `transactions` | an array |
   | `tx_ids` | the array of the transaction hashes, in the order of `transactions` |

5. `block_hash` must be the header hash. `merkle_root` must be the root of the
   transaction hashes, and no transaction can appear twice.
6. The keys of each object inside `transactions` must be in sorted order (see
   "Transactions").

Block 0 comes from `genesis.json`, and the node compares its hash with that file. The
header rules above apply to block 0. The exceptions of block 0 are:

- The block object can use `hash` for `block_hash`, and each block key except `header`
  can be missing.
- `consensus_proof` can have any value. The parse does not compare `block_hash` with the
  header hash, and it does not check the body.
- A `transactions` value that is not an array gives `[]`. A `tx_ids` value that is not
  an array of strings gives the list of the transaction hashes.

## Top-level block object key order

`Block.to_dict()` emits keys in this order:

1. `header`
2. `transactions`
3. `block_hash`
4. `consensus_proof`
5. `tx_ids`

## Header object key order

`BlockHeader.to_dict()` emits:

1. `block_number`
2. `previous_hash`
3. `timestamp`
4. `merkle_root`
5. `proposer_pubkey`
6. `state_hash`

## Transactions

`transactions` is a JSON array. Past block 0, each object inside it, at each depth, has
its keys in the order of their Unicode code points. This is the order of `json.dumps`
with `sort_keys=True`. A block with another order is invalid. Arrays keep their order.

The comparison uses the decoded keys, not the JSON text. It does not use UTF-16 code
units: U+E000 comes before U+10000. The order is the order of the text, so `"026"` comes
before `"26"`, and `"100"` comes before `"26"`. When a key appears twice, its position is
the position of its first appearance.

The transaction hash (`compute_tx_hash`) sorts the keys, so the received order is not in
the hash. With the rule above, a transaction has one key order under one hash. The order
is also the order in which a node reads the custom inputs of `operations`.

The producer sorts each transaction before it executes it. Mempool admission accepts a
transaction in any key order and evaluates its sorted form.

The hash uses `separators=(",", ":")`. The byte cap uses the separators above.

## Numbers and other literals

Every number in a block is an integer from `-9223372036854775808` (-2^63) to
`18446744073709551615` (2^64 - 1). This rule applies to the whole received block
object: the header, every transaction and every nested value.
A block with another number is invalid, and mempool admission refuses such a
transaction. The node refuses these numbers:

- a number with a fraction or an exponent, for example `1.5`, `7.0`, `1e5`, `-0.0`,
- `NaN`, `Infinity` and `-Infinity`,
- an integer below -2^63 or above 2^64 - 1.

`json.dumps` writes the other literals in these forms:

| Python value | Form | Examples |
| --- | --- | --- |
| `int` | decimal digits, a minus sign for a negative value | `0`, `42`, `-7` |
| `bool` | literal | `true`, `false` |
| `None` | literal | `null` |

An integer has no leading zeros and no plus sign, so its form is the same on
every node.

## Nesting depth

Each array and each object is one level. The block object is level 1, so
`transactions` is level 2 and each transaction object is level 3. A block is
invalid when it nests deeper than `MAX_BLOCK_JSON_DEPTH` (34, in `tau_defs.py`).
Mempool admission refuses a transaction that nests deeper than `MAX_TX_JSON_DEPTH`
(32). So an admitted transaction always fits the block limit.

The node measures the depth on the received text before it parses the text. A DHT
block record has the block limit 34 on its text. A `get_blocks` reply
`{"blocks": [block]}` has the peer frame limit 36 on its text. After the parse,
`Block.from_dict` refuses a block deeper than 34, so a block at depth 35 or 36 in
a reply is refused there. So a deep text gives the depth reason on every node, and
never a parser stack error.

The peer frame limit 36 also applies to the text of a handshake, a ping, a
`get_headers` request, a `get_blocks` request, and the DHT `state` and `tau_state`
records. The node handles a deeper text as invalid JSON. These messages carry no
block and no transaction, and the deepest one that a node sends has 6 levels.

## String escaping (`ensure_ascii=True`)

Short escapes (two-character JSON backslash sequences, counted as two UTF-8 bytes
each in the JSON text):

| Character | JSON text |
| --- | --- |
| U+0008 BACKSPACE | `\b` |
| U+0009 TAB | `\t` |
| U+000A LINE FEED | `\n` |
| U+000C FORM FEED | `\f` |
| U+000D CARRIAGE RETURN | `\r` |
| `"` | `\"` |
| `\` | `\\` |

Other controls U+0000–U+001F except the five above → `\u00xx` (lowercase hex,
six UTF-8 bytes in the JSON text). **U+007F DELETE** → `\u007f`.

ASCII printable except `"` and `\` appear literally. Other non-ASCII scalars →
`\uXXXX` (lowercase hex). Code points above U+FFFF → UTF-16 surrogate pair as two
`\uXXXX` escapes.

## Test vectors

Fixed examples with expected byte counts live in
`tests/fixtures/block_byte_size_vectors.json`. Each vector includes the full
`block_json` text; tests assert the UTF-8 length and, for escape cases, that the
text contains the short escapes above (not `\u000a` for newline, etc.).
The list `invalid_number_literals` gives number forms that make a block invalid.
The list `rejected_vectors` gives blocks that the strict parse refuses.
The list `refused_header_integers` gives values that make a block invalid when they
stand in `block_number` or `timestamp`.

## Validity rule

1. The received block object nests at most `MAX_BLOCK_JSON_DEPTH` levels deep.
2. Every number of the received block object obeys the number rule above.
3. The block passes the strict parse.
4. Write the block as JSON text, with the separators, the key order and the escapes
   above.
5. Count the UTF-8 bytes of the text. A block is valid only if the count is at
   most `18874368`.

## Transaction limit at admission

Mempool admission refuses a transaction that does not fit into an empty block, with the
code `TX_TOO_LARGE`. The producer drops such a mempool row and records it as `rejected`.
The limit is
`18874368` minus the bytes of an empty block minus 66 bytes for the `tx_ids` entry.
The empty block has `18446744073709551615` as `block_number` and as `timestamp`, so an
accepted transaction fits into each later block. The transaction is counted with the
separators and the escapes above. This limit is a rule of the node, not a block rule.
