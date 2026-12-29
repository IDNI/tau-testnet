#!/usr/bin/env python
"""Regenerate tests/fixtures/tx_signing_vectors.json.

One vector for each transaction type: a fixed private key, a fixed genesis hash,
the payload, and the expected preimage, digest and signature. Other
implementations check their signer against this file. The signature comes from
py_ecc G2Basic.Sign, the reference that the node verifier matches.

    venv/bin/python scripts/gen_tx_signing_vectors.py [--out PATH]
"""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from py_ecc.bls import G2Basic  # noqa: E402

from consensus.bls import DST  # noqa: E402
from consensus.tx_signing import (  # noqa: E402
    TX_SIGNATURE_VERSION,
    signing_digest,
    signing_message_bytes,
)

DEFAULT_OUT = ROOT / "tests" / "fixtures" / "tx_signing_vectors.json"
GENESIS_HASH = bytes.fromhex("5a" * 16 + "c3" * 16)
SK = 0x1A0D0E5E9F3C2B1A00112233445566778899AABBCCDDEEFF0102030405060708
OTHER = "b" * 96
APPROVER = "c" * 96


def _envelope(tx_type, pk, seq):
    return {
        "tx_type": tx_type,
        "sender_pubkey": pk,
        "sequence_number": seq,
        "expiration_time": 1_900_000_000,
        "expire_at_height": 5000,
        "fee_limit": "10",
    }


def cases(pk):
    """(label, payload) for each transaction type."""
    return [
        ("user_tx", {**_envelope("user_tx", pk, 0),
                     "operations": {"1": [[pk, OTHER, "5"]], "13": "7"}}),
        ("user_tx:non_ascii_rule", {**_envelope("user_tx", pk, 1),
                                    "operations": {"0": "always (o13[t] = i13[t]). # café \U0001F600"}}),
        ("user_tx:no_height", {k: v for k, v in _envelope("user_tx", pk, 2).items()
                               if k != "expire_at_height"} | {"operations": {}}),
        ("consensus_rule_update", {**_envelope("consensus_rule_update", pk, 3), "fee_limit": "0",
                                   "rule_revisions": ["always (o9[t] = { #x01 }:bv[24])."],
                                   "activate_at_height": 100,
                                   "host_contract_patch": {"vote_quorum": "majority"}}),
        ("consensus_rule_vote", {**_envelope("consensus_rule_vote", pk, 4), "fee_limit": "0",
                                 "update_id": "ab" * 32, "approve": True}),
        ("rule_offer", {**_envelope("rule_offer", pk, 5), "recipient_pubkey": OTHER,
                        "rule_text": "always (o5[t]:bv[24] = { #x000001 }:bv[24])."}),
        ("rule_offer_accept", {**_envelope("rule_offer_accept", pk, 6), "offer_id": "cd" * 32,
                               "rule_text": "always (o5[t]:bv[24] = { #x000001 }:bv[24])."}),
        ("rule_offer_reject", {**_envelope("rule_offer_reject", pk, 7), "offer_id": "cd" * 32}),
        ("approval_request", {**_envelope("approval_request", pk, 8), "recipient_pubkey": OTHER,
                              "amount": 5000, "approvers": {"18": APPROVER},
                              "custom_inputs": {"26": "rent Q3"}}),
        ("transfer_vote", {**_envelope("transfer_vote", pk, 9), "fee_limit": "0",
                           "request_id": "ef" * 32, "approve": True, "reason": "looks fine"}),
        ("retractable_transfer", {**_envelope("retractable_transfer", pk, 10),
                                  "recipient_pubkey": OTHER, "amount": 100,
                                  "release_at_height": 6000, "release_at_time": None}),
        ("retract_transfer", {**_envelope("retract_transfer", pk, 11), "fee_limit": "0",
                              "retractable_id": "12" * 32}),
        ("rule_change_request", {**_envelope("rule_change_request", pk, 12), "kind": 4,
                                 "rule_text": "always ( o5[t]:bv[24] = { #x000001 }:bv[24] ).",
                                 "offer_id": "", "approvers": {"18": APPROVER}}),
        ("rule_change_cancel", {**_envelope("rule_change_cancel", pk, 13), "fee_limit": "0",
                                "request_id": "34" * 32}),
    ]


def build():
    pk = G2Basic.SkToPk(SK).hex()
    vectors = []
    for label, payload in cases(pk):
        digest = signing_digest(payload, GENESIS_HASH)
        vectors.append({
            "label": label,
            "sk": format(SK, "064x"),
            "pk": pk,
            "genesis_hash": GENESIS_HASH.hex(),
            "payload": payload,
            "preimage": signing_message_bytes(payload, GENESIS_HASH).hex(),
            "digest": digest.hex(),
            "sig": G2Basic.Sign(SK, digest).hex(),
        })
    return vectors


def render(vectors) -> str:
    body = ",\n".join(json.dumps(v, sort_keys=True) for v in vectors)
    return (f'{{\n"dst": {json.dumps(DST.decode("ascii"))},\n'
            f'"version": {json.dumps(TX_SIGNATURE_VERSION)},\n"vectors": [\n{body}\n]\n}}\n')


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()
    vectors = build()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(render(vectors))
    print(f"wrote {len(vectors)} vectors to {args.out}")


if __name__ == "__main__":
    main()
