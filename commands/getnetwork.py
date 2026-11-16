"""`getnetwork`: what a wallet needs to sign a transaction for this network."""
import api_response
from consensus.tx_signing import TX_SIGNATURE_VERSION, genesis_hash_from_hex


def execute(raw_command: str, container):
    if len(raw_command.split()) != 1:
        return api_response.error_response("getnetwork", "Usage: getnetwork", "INVALID_PARAMS")
    genesis_hash = container.db.get_genesis_hash()
    try:
        genesis_hash_from_hex(genesis_hash)
    except ValueError:
        return api_response.error_response(
            "getnetwork", "The node has no valid genesis block.", "NO_GENESIS")
    return api_response.success_response("getnetwork", {
        "network_id": container.settings.network.network_id,
        "genesis_hash": genesis_hash,
        "signature_version": TX_SIGNATURE_VERSION,
    })
