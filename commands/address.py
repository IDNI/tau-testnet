"""The address of a read command: a public key in the one form that a transaction uses."""

import api_response
from consensus.tx_signing import PUBKEY_HEX

ADDRESS_ERROR = "address must be a public key of 96 lowercase hex digits."


def parse_address(command: str, text: str):
    """Return (address, None), or (None, an INVALID_PARAMS response).

    The node refuses any other spelling: the account of an upper-case key
    is always empty, so an answer for it would show balance 0.
    """
    if PUBKEY_HEX.fullmatch(text):
        return text, None
    return None, api_response.error_response(command, ADDRESS_ERROR, "INVALID_PARAMS")
