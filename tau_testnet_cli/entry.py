"""Entry point of the `tau-testnet` command and of `python -m tau_testnet_cli`."""

from __future__ import annotations

import sys

from errors import ConfigurationError

EXIT_CONFIG_ERROR = 1


def report_config_error(exc: ConfigurationError) -> int:
    print(f"Configuration error during startup: {exc}", file=sys.stderr)
    return EXIT_CONFIG_ERROR


def main(argv: list[str] | None = None) -> int:
    # The CLI modules import config, which reads the TAU_* values at import.
    try:
        from tau_testnet_cli import cli
    except ConfigurationError as exc:
        return report_config_error(exc)
    return cli.main(argv)
