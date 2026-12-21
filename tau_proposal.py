"""One proposal, one ownership boundary.

Everything a candidate block does lives here until the block commits: the
evaluator, the journal branch, the allocation overlay and the canonical deltas.
Rejection is disposal and replay, never attempted rollback -- the engine commits a
stream's width on the first accepted revision and offers no way back.

The unit is the BRANCH, not the individual record. A transaction's journal child,
allocator child and state delta merge together or not at all: merging one and
failing on another leaves the proposal internally inconsistent even though
nothing reached canonical state, and an inconsistent proposal is exactly the
thing nobody can reason about afterwards.

Two facts drive the reconstruction rule:

* `spec_revision` unchanged does NOT mean the evaluator is unchanged. An accepted
  no-op advances execution, and so does an ordinary input step. So the question
  is not "did the spec change" but "did this rejected transaction cause any
  authoritative-semantic step at all".
* There is no in-process undo. If it did, the evaluator is rebuilt from the
  ACCEPTED proposal journal, which by construction never contained the rejected
  transaction.
"""
from __future__ import annotations

import contextlib
import logging

import tau_journal
import tau_reconstruction

logger = logging.getLogger(__name__)

MAX_REPRESENTATION_RETRIES = 3

#: Deadline of one recheck on the proposer, replay included. A recheck that
#: runs out stops the block apply with no verdict, as a node-local error does.
RECHECK_BUDGET_SECONDS = 60.0


def _no_respawn():
    raise RuntimeError("a recheck on a warm fork does not replay a RESET")


def branch_id(tx, index: int) -> str:
    """The id a transaction's branch is opened under. consensus/engine.py spells
    the same expression; the tests pin the two together."""
    return str(tx.get("tx_id") or tx.get("tx_hash") or f"tx{index}")


@contextlib.contextmanager
def boundary(proposal=None, *, label="proposal"):
    """The ONE deliberate terminal catch for an isolation breach.

    `GlobalStateLeak` is a BaseException so that no broad `except Exception`
    inside transaction logic can absorb it and report a valid transaction as
    invalid. That property must stop at the boundary that owns the proposal:
    left unbounded it behaves like KeyboardInterrupt, unwinding the node over a
    node-local integration failure.

    So every owner of a proposal wraps its execution in this, and the leak
    becomes a typed operational error -- after the caller's own cleanup has run,
    since a `finally` inside the wrapped block completes before the exception
    reaches here.

    `WorkerLost` takes the same road for the same reason: a worker that died is
    not a verdict on whichever transaction it was evaluating.
    """
    import tau_guard
    import tau_speculation
    from errors import EvaluatorLost, ProposalIsolationFailure

    try:
        yield
    except tau_guard.GlobalStateLeak as leak:
        if proposal is not None and not getattr(proposal, "poisoned", None):
            proposal.poison(f"isolation breach: {leak}")
        logger.error("%s: isolation breach, abandoning the proposal: %s", label, leak)
        raise ProposalIsolationFailure(str(leak)) from None
    except tau_speculation.WorkerLost as lost:
        if proposal is not None and not getattr(proposal, "poisoned", None):
            proposal.poison(f"evaluator lost: {lost}")
        logger.error("%s: evaluator lost, abandoning the proposal: %s", label, lost)
        # The owner of a timed-out round needs the transaction that held the worker.
        raise EvaluatorLost(
            f"evaluator lost: {lost}",
            tx_id=getattr(proposal, "open_tx", None),
            timed_out=isinstance(lost, tau_speculation.WorkerTimeout),
            limit=getattr(lost, "limit", None),
            setting=getattr(lost, "setting", None),
        ) from None


class ProposalPoisoned(RuntimeError):
    """The proposal's own bookkeeping became inconsistent.

    Operational and terminal for this proposal: discard it and rebuild from the
    committed anchor. Never a verdict about a transaction.
    """


class UnitRefused(RuntimeError):
    """The evaluator refused a unit of a collapse.

    Every node collapses to the same units, so this is a verdict on the block. It
    is no `ProposalPoisoned`, because that class names a fault of this node.
    """


class TxBranch:
    """A transaction's private deltas, committed together or discarded whole."""

    def __init__(self, proposal: "ProposalContext", tx_id: str):
        self.proposal = proposal
        self.tx_id = tx_id
        self.journal = proposal.journal.child(tx_id)
        self.allocation = proposal.allocator.child(tx_id)
        # The branch points the session at its own children, and points it back on
        # resolve. Leaving that to the caller means the session keeps writing into
        # a child that was merged or discarded -- a discarded allocator refuses,
        # which surfaces as a confusing intern failure somewhere unrelated.
        self._bind()
        self.state_delta: dict = {}
        self._lifecycle = None
        self._lifecycle_parent = None
        self.resolved = False
        self.accepted = False

    # --- lifecycle ------------------------------------------------------------

    @property
    def lifecycle(self):
        """This transaction's private lifecycle state, forked on first use.

        A fork replaces the state, because the books change in place with no undo.
        """
        if self._lifecycle is None and self.proposal.lifecycle is not None:
            # Kept by identity: a clone adopted into another lifecycle would
            # write a history that never happened.
            self._lifecycle_parent = self.proposal.lifecycle
            self._lifecycle = self._lifecycle_parent.fork()
        return self._lifecycle

    @property
    def touched_lifecycle(self) -> bool:
        return self._lifecycle is not None

    def _adopt_lifecycle(self) -> None:
        """Adopt the child into the proposal's lifecycle object."""
        child = self._lifecycle
        if child is None:
            return
        parent = self.proposal.lifecycle
        if parent is None:
            self.proposal.lifecycle = child
            return
        if parent is not self._lifecycle_parent:
            raise ProposalPoisoned(
                f"{self.tx_id}: the proposal's lifecycle was replaced while this "
                "transaction held a clone of the previous one"
            )
        parent.adopt(child)

    def _bind(self) -> None:
        session = getattr(self.proposal, "session", None)
        if session is not None:
            session.allocation = self.allocation
            session.journal = self.journal
            if hasattr(session, "request_budget"):
                session.request_budget = self.proposal.budget
        self.proposal.open_tx = self.tx_id

    def _unbind(self) -> None:
        session = getattr(self.proposal, "session", None)
        if session is not None:
            session.allocation = self.proposal.allocator
            session.journal = self.proposal.journal
            if hasattr(session, "request_budget"):
                session.request_budget = None
        self.proposal.open_tx = None

    # --- evaluator effects ----------------------------------------------------

    @property
    def touched_evaluator(self) -> bool:
        """Whether this branch caused ANY authoritative-semantic step.

        Not `spec_revision`: an accepted no-op leaves it unchanged and still
        advances execution, and so does an ordinary input step.
        """
        return len(self.journal) > 0

    # --- resolution -----------------------------------------------------------

    def accept(self) -> None:
        if self.resolved:
            raise ProposalPoisoned(f"transaction {self.tx_id} was already resolved")
        # Validate BOTH children before mutating either: a half-applied merge
        # leaves the proposal describing a history that never happened.
        for child, parent in ((self.journal, self.proposal.journal),
                              (self.allocation, self.proposal.allocator)):
            if getattr(child, "_parent", None) is not parent:
                raise ProposalPoisoned(f"{self.tx_id}: child belongs to another parent")
            if getattr(child, "_discarded", False):
                raise ProposalPoisoned(f"{self.tx_id}: child was already discarded")
        try:
            self.proposal.journal.merge(self.journal)
            self.proposal.allocator.merge(self.allocation)
        except Exception as exc:
            self.proposal.poison(f"{self.tx_id}: partial merge ({exc})")
            raise
        self.proposal.state.update(self.state_delta)
        self._adopt_lifecycle()
        self.resolved = True
        self.accepted = True
        self._unbind()

    def reject(self, reason: str = "") -> None:
        if self.resolved:
            raise ProposalPoisoned(f"transaction {self.tx_id} was already resolved")
        self.proposal.journal.discard(self.journal)
        self.proposal.allocator.discard(self.allocation)
        self.state_delta.clear()
        # Dropped, never unwound: the parent was never mutated.
        self._lifecycle = None
        self._lifecycle_parent = None
        self.resolved = True
        self.accepted = False
        self._unbind()
        if self.touched_evaluator:
            # It ran. There is no undo, so the evaluator no longer corresponds to
            # the accepted history and has to be rebuilt from it.
            self.proposal.mark_dirty(f"{self.tx_id} rejected after stepping the evaluator")
        logger.info("proposal %s: rejected %s (%s)", self.proposal.label,
                    self.tx_id, reason or "no reason given")

    # --- context manager ------------------------------------------------------

    def __enter__(self) -> "TxBranch":
        return self

    def __exit__(self, exc_type, exc, tb):
        if not self.resolved:
            # An exception mid-transaction is a rejection: nothing half-applied.
            self.reject(f"unresolved ({exc_type.__name__})" if exc_type else "unresolved")
        return False


class ProposalContext:
    """The owner of everything a candidate block touches before it commits."""

    def __init__(self, *, session, journal, allocator, plan, descriptor=None,
                 rebuild=None, lifecycle=None, label="proposal", respawn=None,
                 planner=None):
        #: Gives one plan over the committed history and the rules that it gets.
        self._planner = planner
        self.session = session
        self.journal = journal
        self.allocator = allocator
        self.plan = plan
        self.descriptor = descriptor
        self.label = label
        self.state: dict = {}
        # Point the session at THIS proposal's journal and allocation overlay.
        # Without it a session created by `begin_proposal` keeps the private
        # journal that call gave it, and anything recorded outside a transaction
        # branch -- block-level governance activation, most importantly -- lands
        # in a journal nobody reads. A reconstruction from `self.journal` would
        # then come back missing the activated consensus rule.
        self._bind_session()
        # The proposal's lifecycle manager: clause registry, approval book, offer
        # book, governance queues. Owned like every other proposal state -- a
        # transaction mutates a clone and the proposal adopts it on acceptance.
        self.lifecycle = lifecycle
        self._rebuild = rebuild
        # A fresh worker at the program baseline, NO history, under a given plan.
        # What a governance activation's collapse is built from.
        self._respawn = respawn
        self._dirty = False
        self._poisoned = None
        self._retries = 0
        #: Called when the proposal is disposed while still holding its session
        #: -- i.e. abandoned rather than promoted. The authoritative owner uses it
        #: when it LENT its own worker to this proposal: that worker has now been
        #: stepped with a block that will never commit, so the owner must stop
        #: claiming to serve committed state.
        self.on_abandon = None
        #: Per-request deadline in seconds, set by the owner and applied only while
        #: a transaction branch is open. Block-level work and replays never
        #: carry one, so only the worker request ceiling bounds them.
        self.budget = None
        #: Deadline of a recheck in seconds. Only the proposer of a new block
        #: sets it. None: no timer over the recheck, so nodes agree. Each of its
        #: requests still has the worker request ceiling.
        self.recheck_budget = None
        #: The transaction whose branch is open, to name it if the worker is lost.
        self.open_tx = None

    def _bind_session(self) -> None:
        if self.session is None:
            return
        if hasattr(self.session, "journal"):
            self.session.journal = self.journal
        if hasattr(self.session, "allocation"):
            self.session.allocation = self.allocator

    # --- health ---------------------------------------------------------------

    @property
    def dirty(self) -> bool:
        return self._dirty

    @property
    def poisoned(self):
        return self._poisoned

    def poison(self, reason: str) -> None:
        self._poisoned = reason
        logger.error("proposal %s poisoned: %s", self.label, reason)

    def mark_dirty(self, reason: str) -> None:
        self._dirty = True
        logger.info("proposal %s needs reconstruction: %s", self.label, reason)

    def _check_usable(self) -> None:
        if self._poisoned:
            raise ProposalPoisoned(self._poisoned)

    # --- transactions ---------------------------------------------------------

    def transaction(self, tx_id: str) -> TxBranch:
        self._check_usable()
        if self._dirty:
            self.reconstruct()
        return TxBranch(self, tx_id)

    # --- reconstruction -------------------------------------------------------

    def reconstruct(self) -> None:
        """Rebuild the evaluator from the ACCEPTED proposal journal.

        By construction that journal never contained a rejected transaction, so
        there is nothing to filter out -- which is the whole reason the branch is
        the unit rather than the record.
        """
        self._check_usable()
        if self._rebuild is None:
            raise ProposalPoisoned("no reconstruction available for this proposal")
        try:
            old = self.session
            self.session = self._rebuild(self.journal, self.plan)
            if old is not None and old is not self.session:
                try:
                    old.dispose()
                except Exception:
                    pass
        except tau_reconstruction.ReconstructionMismatch:
            # The anchors disagree. That is not a transaction verdict and not a
            # thing to continue past.
            self.poison("reconstruction mismatch")
            raise
        except Exception as exc:
            self.poison(f"reconstruction failed: {exc}")
            raise
        # The replacement session is a different object, so it needs the same
        # binding the original got. Missing it is silent: everything works until
        # the NEXT reconstruction, which replays a journal with a hole in it.
        self._bind_session()
        self._dirty = False

    def reset(self, units) -> None:
        """Collapse the evaluator to the program baseline plus `units`, recorded.

        Done for a governance activation, which layers through i0 on what the
        hashed state replaces. The collapse happens inside the proposal, before anything
        is durable, and is recorded as a RESET so a reconstruction collapses at
        the same point. The worker that gets promoted is the collapsed one.
        """
        import tau_journal as _tau_journal

        self._check_usable()
        if self._respawn is None:
            raise ProposalPoisoned("this proposal cannot re-initialize its evaluator")
        normalized = []
        for unit in units:
            if isinstance(unit, dict):
                normalized.append((str(unit.get("text") or ""), bool(unit.get("persist"))))
            else:
                normalized.append((str(unit[0]), bool(unit[1])))
        normalized = [(t, p) for t, p in normalized if t.strip()]

        fresh = self._respawn(self.plan)
        try:
            for text, persist in normalized:
                fresh.apply_rule(text, record=False, accumulate=persist)
                receipt = fresh.last_receipt() or {}
                if not receipt.get("accepted"):
                    raise UnitRefused(
                        f"reset could not apply a unit: {receipt.get('outcome')}"
                    )
        except BaseException:
            try:
                fresh.dispose()
            except Exception:
                pass
            raise
        old, self.session = self.session, fresh
        self._bind_session()
        self.journal.record(_tau_journal.RESET, phase=_tau_journal.PHASE_SPECULATIVE,
                            units=normalized, outcome=f"RESET:{len(normalized)}")
        if old is not None and old is not fresh:
            try:
                old.dispose()
            except Exception:
                pass

    def serve(self, rules) -> None:
        """Make sure that the plan of this proposal serves `rules`.

        A governance activation brings rules that the plan never saw. When the
        plan feeds a stream of them in another form than the rule reads, plan
        again over the committed history, the accepted prefix and `rules`, and
        replay the prefix on a new worker. The allocator stays, so each value
        keeps the id that it has. It also replays the prefix when a refused
        transaction stepped the worker.

        A failure is node-local and gives no verdict.
        """
        self._check_usable()
        texts = [str(rule) for rule in rules if rule and str(rule).strip()]
        if not tau_reconstruction.serves(self.plan, texts):
            if self._planner is None:
                raise tau_reconstruction.RepresentationConflict(
                    "the plan does not serve the rules, and this proposal cannot plan again",
                    plan=self.plan)
            prefix = [e.rule_text for e in self.journal.entries()
                      if e.kind == tau_journal.REVISION and e.rule_text]
            self.plan = self._planner(prefix + texts)
            self.mark_dirty("the plan does not serve the activated rules")
        # A refused last transaction leaves its rule and steps in the worker.
        if not self._dirty:
            return
        try:
            self.reconstruct()
        except tau_journal.DivergenceError as exc:
            raise tau_reconstruction.ReconstructionMismatch(
                f"the replay under a new plan differs from the journal: {exc}") from exc

    def replan(self, required_plain) -> None:
        """Extend the representation and rebuild, keeping the accepted prefix.

        A rule discovered DURING apply -- an accepted offer, an activated
        governance revision -- can need a representation the
        current worker cannot express. That is not a transaction rejection: the
        accepted journal and allocation plan are retained, the plan is widened,
        and the accepted prefix is replayed.
        """
        self._check_usable()
        self._retries += 1
        if self._retries > MAX_REPRESENTATION_RETRIES:
            raise ProposalPoisoned(
                f"representation still conflicting after {self._retries} attempts"
            )
        before = self.plan.plan_id
        interned = frozenset(self.plan.interned) - frozenset(required_plain)
        widths = self.plan.widths
        self.plan = tau_reconstruction.RepresentationPlan(
            width=self.plan.width,
            interned=interned,
            plain=frozenset(self.plan.plain) | frozenset(required_plain),
            widths=None if widths is None else tuple(
                (s, w) for s, w in widths if s in interned),
        )
        if self.plan.plan_id == before:
            raise ProposalPoisoned("representation retry made no progress")
        self.mark_dirty("representation plan widened")
        self.reconstruct()

    # --- recheck of a refused step --------------------------------------------

    def recheck_step(self, inputs, *, branch=None):
        """Step `inputs` once on a fresh full-width evaluator at this point.

        The evaluator replays the committed journal, this proposal's journal and
        the journal of `branch`. A fork of the warm worker at the committed base
        of this proposal replaces the committed replay when one is ready.
        Returns the outputs or raises StepRefused. The
        proposal session, journal and allocator do not change. The deadline is
        `recheck_budget`.
        """
        import threading

        import tau_admission
        import tau_session
        import tau_speculation

        self._check_usable()
        if self._rebuild is None:
            raise ProposalPoisoned("no reconstruction available for this proposal")
        plan, scratch = tau_admission.recheck_representation(self.plan.width,
                                                             label="recheck")
        spawned = []
        expired = threading.Event()
        lock = threading.Lock()

        def watch(session):
            with lock:
                spawned.append(session)
                late = expired.is_set()
            if late:
                session.dispose()

        def expire():
            with lock:
                expired.set()
                victims = list(spawned)
            for session in victims:
                session.dispose()

        budget = self.recheck_budget
        timer = None
        if budget is not None:
            timer = threading.Timer(budget, expire)
            timer.daemon = True
            timer.start()
        try:
            extra = list(branch.journal.entries()) if branch is not None else []
            try:
                session = self._warm_fork(plan, scratch, extra)
                if session is not None:
                    watch(session)
                    session = tau_session.replay_entries(
                        session, list(self.journal.entries()) + extra,
                        respawn=_no_respawn)
                else:
                    session = self._rebuild(self.journal, plan, allocation=scratch,
                                            on_spawn=watch, extra=extra)
            except tau_session.StepRefused as exc:
                # Only the step under recheck may give a refusal verdict.
                raise RuntimeError(
                    f"the full-width replay refused a recorded step: {exc}") from exc
            return session.evaluate(inputs, multi=True, record=False)
        except tau_session.StepRefused:
            raise
        # The timer kills the worker, and a killed worker raises WorkerLost.
        except (Exception, tau_speculation.WorkerLost) as exc:
            if expired.is_set():
                raise TimeoutError(f"the recheck ran out of its {budget}s budget") from exc
            raise
        finally:
            if timer is not None:
                timer.cancel()
            for session in spawned:
                try:
                    session.dispose()
                except Exception:
                    pass

    def _warm_fork(self, plan, allocation, extra):
        """A fork of the warm worker at the committed base of this proposal, or None."""
        import tau_admission

        entries = list(self.journal.entries()) + list(extra)
        # A RESET needs a fresh worker at the program baseline.
        if any(e.kind == tau_journal.RESET for e in entries):
            return None
        return tau_admission.warm_recheck_fork(
            width=plan.width, head=self.journal.base_head, seq=self.journal.base_seq,
            allocation=allocation)

    # --- outcome --------------------------------------------------------------

    def summary(self) -> dict:
        entries = self.journal.entries()
        return {
            "label": self.label,
            "journal_entries": len(entries),
            "journal_head": entries[-1].link if entries else None,
            "allocation_delta": dict(self.allocator.delta()),
            "state": dict(self.state),
            "plan_id": self.plan.plan_id if self.plan else None,
            "dirty": self._dirty,
            "poisoned": self._poisoned,
        }

    def release(self):
        """Give up ownership of the evaluator, returning it.

        Promotion is an ownership TRANSFER, not a copy: the exact worker that
        computed the committed state becomes authoritative. After that this
        proposal must not be able to kill it -- and `dispose()` is called on
        proposals routinely, in `finally` blocks that know nothing about whether
        the block committed. One-shot: a second release answers None.
        """
        session, self.session = self.session, None
        # Promoted, not abandoned: whoever lent the worker gets it back through
        # promotion, so the abandon hook must not fire on a later dispose().
        self.on_abandon = None
        return session

    def dispose(self) -> None:
        if self.session is not None:
            try:
                self.session.dispose()
            except Exception:
                pass
            self.session = None
            hook, self.on_abandon = self.on_abandon, None
            if hook is not None:
                try:
                    hook(self)
                except Exception:
                    logger.warning("proposal %s: abandon hook failed", self.label,
                                   exc_info=True)
