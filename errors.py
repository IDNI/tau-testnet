"""Central exception hierarchy for the Tau Testnet server."""
from __future__ import annotations


class TauTestnetError(Exception):
    """Base exception for all custom errors raised by the Tau Testnet server."""


class ConfigurationError(TauTestnetError):
    """Raised when configuration loading or validation fails."""


class DatabaseError(TauTestnetError):
    """Raised for database related issues (initialization, queries, etc.)."""


class ChainStateRefused(TauTestnetError, ValueError):
    """The node refuses its genesis artifact, its database or its stored chain state at load.

    A ValueError too, so a caller that catches ValueError keeps its behavior.
    """


class GenesisFileUnreadable(ChainStateRefused, OSError):
    """The system cannot read the genesis file. An OSError too, for callers that catch it."""


class GenesisDatabaseRefused(ChainStateRefused, DatabaseError):
    """The database refuses genesis initialization. Callers can still catch DatabaseError."""


class GenesisFileMissing(GenesisFileUnreadable, FileNotFoundError):
    """The genesis file does not exist."""


class TauEngineCrash(TauTestnetError):
    """Raised for catastrophic failures of the Tau environment (e.g. process exits unexpectedly, pipes closed)."""


class TauEngineBug(TauTestnetError):
    """Raised for errors reported by the Tau interpreter (e.g. an engine-reported error, evaluation failures)."""


class TauSpecRejected(TauTestnetError):
    """The engine refused the TEXT OR VALUE it was given; the input is at fault.

    Deliberately NOT a TauEngineBug: W0 measured that a parse/type rejection is a
    clean no-op -- `step` reports a failure, neither `spec_revision` nor `time_point`
    advances, no type is established, and the interpreter keeps accepting later
    revisions. Treating it as an engine crash (dumping a crash log) is what made a
    malformed user rule indistinguishable from a node failure to an external
    monitor.
    """

    def __init__(self, *args, codes=()):
        super().__init__(*args)
        self.codes = tuple(codes)


class TauSpecIntegrationError(TauTestnetError):
    """The engine refused text THIS NODE generated from valid canonical input.

    Same engine diagnostic as TauSpecRejected, opposite owner: the author's rule
    was fine and the runtime representation we built from it was not. Must never
    be reported as an author-invalid rule -- that is exactly how the shrink
    half-typing defect stayed invisible.
    """


class ProposalIsolationFailure(TauTestnetError):
    """Speculative execution reached state it does not own.

    The typed, catchable form of `tau_guard.GlobalStateLeak`, raised at the one
    deliberate terminal catch after the proposal has been disposed. The leak
    itself is a BaseException so no broad `except Exception` inside transaction
    logic can absorb it and report a valid transaction as invalid; this is what
    it becomes once it reaches the boundary that owns the proposal, so it does
    not go on behaving like KeyboardInterrupt and unwind the node.

    Operational and node-local. Never a verdict about a transaction or a block.
    """


class EvaluatorLost(TauTestnetError):
    """The speculative evaluator's worker went away mid-request.

    The typed, catchable form of `tau_speculation.WorkerLost`, raised at the
    boundary that owns the proposal. Operational and node-local, never a verdict.

    `timed_out` says the worker was killed for outrunning its budget, and
    `tx_id` names the transaction that held the evaluator when it went. For a
    timeout, `limit` is the limit in seconds when known, and `setting` names
    the node setting that gave it, or is None for a limit of the caller.
    """

    def __init__(self, *args, tx_id=None, timed_out=False, limit=None, setting=None):
        super().__init__(*args)
        self.tx_id = tx_id
        self.timed_out = timed_out
        self.limit = limit
        self.setting = setting


class BlockchainBug(TauTestnetError):
    """Raised for internal errors, invalid states, or unhandled exceptions in the Python blockchain routing/logic."""


class MempoolSweepFailed(TauTestnetError):
    """The block is committed, but the mempool sweep after the commit failed."""


class TauCommunicationError(TauTestnetError):
    """Raised when communication with the Tau process fails."""
    def __init__(self, message: str, last_state: str | None = None):
        super().__init__(message)
        self.last_state = last_state


class TauUnavailable(TauCommunicationError):
    """No Tau evaluator can answer now. Node-local, never a verdict about a block."""


class CommandError(TauTestnetError):
    """Raised when a client command cannot be processed correctly."""


class DependencyError(TauTestnetError):
    """Raised when dependency wiring or injection fails."""


class NetworkError(TauTestnetError):
    """Raised when the network service encounters unrecoverable issues."""
