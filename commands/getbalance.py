import api_response
from commands.address import parse_address


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) != 2:
        return api_response.error_response(
            "getbalance", "Usage: getbalance <address>", "INVALID_PARAMS"
        )

    address, error = parse_address("getbalance", parts[1])
    if error:
        return error
    # `balance` is what the account can spend, a pending faucet grant included.
    bal, faucet_pending = container.chain_state.get_committed_balance_view(address)
    return api_response.success_response(
        "getbalance",
        {"address": address, "balance": str(bal), "faucet_pending": bool(faucet_pending)},
    )
