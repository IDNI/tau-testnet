import json
import logging

import api_response
from commands.address import parse_address

logger = logging.getLogger(__name__)


def execute(raw_command: str, container):
    parts = raw_command.split()
    if len(parts) != 2:
        return api_response.error_response(
            "history", "Usage: history <address>", "INVALID_PARAMS"
        )

    history_addr, error = parse_address("history", parts[1])
    if error:
        return error
    items = []
    db_module = container.db

    for entry in db_module.get_mempool_txs():
        text = entry[len("json:"):] if entry.startswith("json:") else entry
        try:
            payload = json.loads(text)
        except (ValueError, RecursionError):
            logger.debug("Skipping invalid mempool json entry for history")
            continue
        if not isinstance(payload, dict):
            continue

        operations = payload.get("operations")
        ops = operations.get("1") if isinstance(operations, dict) else None
        if not isinstance(ops, list):
            ops = []
        if payload.get("sender_pubkey") == history_addr or any(
            isinstance(op, (list, tuple)) and history_addr in op for op in ops
        ):
            items.append(payload)

    return api_response.success_response(
        "history", {"address": history_addr, "transactions": items}
    )
