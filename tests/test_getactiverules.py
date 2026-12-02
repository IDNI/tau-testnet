import json
from types import SimpleNamespace

from commands import getactiverules
import tau_defs


ADDRESS = "a" * 96
OTHER = "b" * 96
POLICY = "(o5[t]:bv[24] = { #x000000 }:bv[24])"
GUARD = "(o16[t]:bv[24] = { #x000001 }:bv[24])"


class Database:
    def __init__(self, clauses, head=None):
        self.clauses = clauses
        self.head = head

    def load_rule_clauses(self):
        return self.clauses

    def get_canonical_head(self):
        return self.head


def data(response):
    body = json.loads(response)
    assert body["status"] == "ok"
    return body["data"]


def test_returns_only_current_rules_for_address_and_tip():
    container = SimpleNamespace(db=Database([
        {"acceptor_pubkey": ADDRESS, "target_stream": 5, "clause_body": POLICY},
        {
            "acceptor_pubkey": ADDRESS,
            "target_stream": tau_defs.authority_index(1),
            "clause_body": GUARD,
        },
        {"acceptor_pubkey": OTHER, "target_stream": 5, "clause_body": POLICY},
    ], {"block_number": 12, "block_hash": "f" * 64}))

    result = data(getactiverules.execute(f"getactiverules {ADDRESS}", container))

    assert result["address"] == ADDRESS
    assert result["head"] == {"number": 12, "hash": "f" * 64}
    assert [rule["target_stream"] for rule in result["rules"]] == [
        5,
        tau_defs.authority_index(1),
    ]
    assert result["rules"][0]["scope"] == "outgoing_payments"
    assert result["rules"][1]["scope"] == "rule_changes"
    assert result["rules"][1]["authority_level"] == 1
    assert result["rules"][0]["rule_text"] == f"always ( {POLICY} )."


def test_empty_registry_is_an_explicit_clear_answer():
    container = SimpleNamespace(db=Database([]))
    result = data(getactiverules.execute(f"getactiverules {ADDRESS}", container))
    assert result["rules"] == []
    assert result["head"] == {}


def test_invalid_address_is_rejected():
    response = json.loads(getactiverules.execute("getactiverules not-an-address", None))
    assert response["status"] == "error"
    assert response["error"]["code"] == "INVALID_PARAMS"
