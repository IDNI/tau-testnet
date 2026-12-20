"""Admission evaluates every request in a context of its own.

The contamination this removes. Stepping an evaluator is not read-only: each
step advances logical time, so under a history-dependent policy (`o5[t]` reading
`i1[t-1]`) the inputs one request feeds become the history the next request is
judged against. Step 5E took the authority off the shared in-process
interpreter; admission stayed on it. So a valid transaction could be refused
because of what an unrelated submission fed a moment earlier -- or admitted
under a history inclusion never sees, which is the original incident's
user-visible shape: `sendtx` says yes, inclusion says no.

The contract:

    admission request -> isolated evaluation context
                      -> reconstructed from the committed journal + allocator anchor
                      -> discarded after the request

never a stateful evaluator shared by independent submissions.

A context is a proposal without a block: the same replay of the committed
journal, the same representation planning over history plus the request's own
candidate, an allocator overlay of its own -- pinned to the committed mapping,
never published -- and no promotion. It is disposed of whatever the verdict.

What an answer means, exactly: the request was evaluated as the next thing to
run after the committed state the context was built from. Apply revalidates
against the block's actual ordered prefix, which can differ -- another
transaction may run first. That is a property of the block, not of admission.
"""
from __future__ import annotations

import contextlib
import logging
import threading
import time

logger = logging.getLogger(__name__)


class RequestRefused(RuntimeError):
    """The precheck of a request refused it. `verdict` is its answer."""

    def __init__(self, verdict: dict):
        super().__init__(verdict.get("message", ""))
        self.verdict = verdict


class AdmissionUnavailable(RuntimeError):
    """No context could answer. Operational: never a verdict about the request.

    The caller reports unavailability. It does not fall back to the in-process
    interpreter -- that fallback IS the shared evaluator this module removes.
    """


class AdmissionTimeout(AdmissionUnavailable):
    """The request ran out of its end-to-end budget and its worker was killed."""


class JournalReplaced(AdmissionUnavailable):
    """A chain rebuild replaces the journal that the request reads, so its
    verdict would count for nothing."""


class AdmissionBusy(AdmissionUnavailable):
    """The node did no work for the request: no context slot was free. A later
    try on the same node can judge it."""


#: The internal `retry` of a node-side refusal. WAIT (no free slot), READY (Tau
#: is not ready) and REBUILD (a rebuild blocks the journal): the node did no
#: work, and the request waits for that. AGAIN: the try failed, a later counts.
RETRY_WAIT = "wait"
RETRY_READY = "ready"
RETRY_REBUILD = "rebuild"
RETRY_AGAIN = "again"


class NodeCannotJudge(AdmissionUnavailable):
    """This node cannot judge the request on this head: only its shrunk
    evaluator refuses a step, or its plan cannot represent a rule. Another try
    on the same head gives the same answer."""


class EstimateBusy(AdmissionUnavailable):
    """The fee estimate slot is taken. The caller retries; it does not queue."""


class WidthStep(AdmissionUnavailable):
    """The shrink width must grow. The node re-execs after the client has its answer."""


from tau_session import StepRefused  # noqa: E402 - re-exported: the engine refused
# one step's inputs. The same inputs against the same history are refused
# wherever they run, so it is about the request, not the node.
from tau_speculation import WorkerLost  # noqa: E402


@contextlib.contextmanager
def _width_step():
    import tau_manager
    import tau_shrink
    try:
        yield
    except tau_shrink.ShrinkWidthOverflow as exc:
        tau_manager.defer_width_reexec(exc)
        raise WidthStep(f"the shrink width grows: {exc}") from exc


#: A standby replays the history since the last reset, which no request is asked
#: to wait for, so its build gets this many request budgets.
STANDBY_BUDGET_FACTOR = 3

#: Contexts evaluating at once. Each is a process holding a native interpreter,
#: so a burst of submissions must queue for a slot rather than fork without bound.
MAX_CONCURRENT = 4
_slots = threading.BoundedSemaphore(MAX_CONCURRENT)
#: `held` is True while this thread keeps a slot for its next request.
_reserved = threading.local()


def reserve_slot(timeout: float) -> bool:
    """Keep a context slot for the next request of this thread. False when
    no slot got free in `timeout`. A caller that waits for slots apart from the
    budget of its requests waits here, and gives the slot back with
    `release_reserved_slot` when no request used it."""
    if getattr(_reserved, "held", False):
        return True
    if not _slots.acquire(timeout=max(0.0, timeout)):
        return False
    _reserved.held = True
    return True


def release_reserved_slot() -> None:
    if getattr(_reserved, "held", False):
        _reserved.held = False
        _slots.release()


def _take_slot(timeout: float):
    """Take the reserved slot of this thread, or a slot that gets free in
    `timeout`, and return its release. AdmissionBusy when none is free."""
    if getattr(_reserved, "held", False):
        _reserved.held = False
        return _slots.release
    if not _slots.acquire(timeout=max(0.0, timeout)):
        raise AdmissionBusy("every admission context is busy")
    return _slots.release

#: Fee estimates run apart from admission, one at a time, so a burst of
#: estimates cannot hold the slots or the standby that sendtx needs.
_estimate_slot = threading.BoundedSemaphore(1)

#: Counters for diagnostics and tests: what admission actually cost.
stats = {"opened": 0, "replayed": 0, "standby_hits": 0, "disposed": 0}
_stats_lock = threading.Lock()


def _count(name, n=1):
    with _stats_lock:
        stats[name] = stats.get(name, 0) + n


def enabled() -> bool:
    """Whether admission must use isolated contexts.

    Exactly when the authority is worker-backed. Mock and unit-test
    configurations keep the in-process path: there is no native evaluator whose
    history could be contaminated.
    """
    try:
        import tau_authority
        return bool(tau_authority.owner().enabled)
    except Exception:
        return False


def default_budget() -> float:
    """One end-to-end budget per request, below the shipped client's timeout."""
    try:
        import tau_native
        return float(tau_native.admission_compile_timeout())
    except Exception:
        return 8.0


# --- the deadline ---------------------------------------------------------------

class _Deadline:
    """Kills every worker of one request when its budget runs out.

    A worker blocked inside a native call cannot be interrupted any other way,
    and the result channel has no timeout of its own. Killing the process makes
    the blocked read return, and `expired` tells the caller why.
    """

    def __init__(self, seconds: float):
        self.deadline = time.monotonic() + max(0.0, float(seconds))
        self.expired = False
        self._stopped = False
        self._victims = []
        self._lock = threading.Lock()
        self._timer = threading.Timer(max(0.0, float(seconds)), self._fire)
        self._timer.daemon = True
        self._timer.start()

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def watch(self, session) -> None:
        with self._lock:
            if not self.expired:
                self._victims.append(session)
                return
        session.dispose()
        raise AdmissionTimeout("the admission budget ran out")

    def _fire(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self.expired = True
            victims = list(self._victims)
        for session in victims:
            try:
                session.dispose()
            except Exception:
                pass

    def cancel(self) -> None:
        self._timer.cancel()

    def stop(self) -> bool:
        """Stop the timer, and answer whether the deadline expired before.

        A fire that the timer thread already started kills nothing after this.
        """
        self._timer.cancel()
        with self._lock:
            self._stopped = True
            return self.expired


# --- a context --------------------------------------------------------------------

class AdmissionContext:
    """One request's evaluator. Used once, then disposed."""

    def __init__(self, session, *, anchor, plan, label, deadline, release,
                 rebuild=None):
        self._session = session
        self.anchor = dict(anchor)
        self.plan = plan
        self.label = label
        self._deadline = deadline
        self._release = release
        self._closed = False
        #: plan -> (session, anchor, plan) at the committed head, for a recheck.
        self._rebuild = rebuild
        #: What this context fed, in order, so a recheck can feed it again.
        self._feed = []

    # --- evaluation ---------------------------------------------------------------

    def _operational(self, exc):
        import tau_reconstruction
        import tau_shrink
        if self._deadline is not None and self._deadline.expired:
            return AdmissionTimeout(f"{self.label}: the admission budget ran out")
        if isinstance(exc, (tau_reconstruction.RepresentationConflict,
                            tau_shrink.ShrinkTypeConflict)):
            return NodeCannotJudge(f"{self.label}: the plan cannot represent the rule: {exc}")
        return AdmissionUnavailable(f"{self.label}: {exc}")

    def _check(self):
        if self._closed:
            raise AdmissionUnavailable(f"{self.label} was already disposed")
        if self._deadline is not None and self._deadline.expired:
            raise AdmissionTimeout(f"{self.label}: the admission budget ran out")

    def revise(self, rule_text: str) -> dict:
        """Offer a candidate revision exactly as apply would.

        Prepared under THIS context's plan and overlay -- never the node
        process's shrink state, which describes the in-process mirror and not the
        representation the authority runs under. Returns the normalized receipt
        (`accepted`, `outcome`, diagnostics).
        """
        self._check()
        try:
            with _width_step():
                self._session.apply_rule(rule_text, target=0, record=False)
        except WidthStep:
            raise
        except (Exception, WorkerLost) as exc:
            # Preparation that cannot represent the rule, a capacity overflow, a
            # dead worker: all node-local, none of them the author's fault.
            raise self._operational(exc) from exc
        self._feed.append(("rule", rule_text))
        return self._session.last_receipt() or {}

    def step(self, inputs: dict, *, recheck=False) -> dict:
        """One evaluation step; the indexed outputs, or StepRefused.

        With `recheck`, a refusal is StepRefused only when a fresh full-width
        evaluator refuses the step too. Else it is AdmissionUnavailable.
        """
        self._check()
        try:
            with _width_step():
                outputs = self._session.evaluate(inputs, multi=True, record=False)
        except StepRefused as refused:
            if recheck:
                self._recheck(inputs, refused)
            raise
        except WidthStep:
            raise
        except (Exception, WorkerLost) as exc:
            raise self._operational(exc) from exc
        self._feed.append(("step", dict(inputs or {})))
        return outputs

    def _recheck(self, inputs, refused) -> None:
        """Return when the full-width evaluator refuses `inputs` too."""
        session = None
        try:
            plan, scratch = recheck_representation(self.plan.width,
                                                   label="admission-recheck")
            session = warm_recheck_fork(
                width=plan.width, head=self.anchor.get("journal_head"),
                seq=self.anchor.get("journal_sequence"), allocation=scratch)
            if session is not None:
                if self._deadline is not None:
                    self._deadline.watch(session)
            elif self._rebuild is None:
                raise AdmissionUnavailable(
                    f"{self.label}: a refused step cannot be checked again")
            else:
                session, anchor, _ = self._rebuild(plan)
                if _anchor_key(anchor) != _anchor_key(self.anchor):
                    raise AdmissionUnavailable("a block committed during the recheck")
            for kind, item in self._feed:
                if kind == "rule":
                    session.apply_rule(item, target=0, record=False)
                else:
                    session.evaluate(item, multi=True, record=False)
            try:
                session.evaluate(inputs, multi=True, record=False)
            except StepRefused:
                return
        except (Exception, WorkerLost) as exc:
            # A timeout too: admission waits for no slow recheck.
            raise AdmissionUnavailable(
                f"{self.label}: the full-width recheck of a refused step failed: {exc}"
            ) from exc
        finally:
            if session is not None:
                session.dispose()
        raise NodeCannotJudge(
            f"{self.label}: only the shrunk evaluator refuses the step") from refused

    # --- disposal -----------------------------------------------------------------

    def dispose(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._deadline is not None:
            self._deadline.cancel()
        try:
            self._session.dispose()
        except Exception:
            pass
        _count("disposed")
        if self._release is not None:
            release, self._release = self._release, None
            release()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.dispose()
        return False


# --- construction -----------------------------------------------------------------

def _anchor_key(anchor) -> tuple:
    # A block with no journal entry can store a new plan.
    return (anchor.get("journal_head"), anchor.get("journal_sequence"),
            anchor.get("epoch"), anchor.get("plan_id"))


def _committed_key(store=None):
    """The `_anchor_key` of the committed head now, or None when it cannot be read."""
    try:
        import tau_authority
        return _anchor_key((store or tau_authority.owner().store)
                           .committed_anchor(rows=False))
    except Exception:
        return None


def _fork_worker(session, *, allocation, label):
    """A fork of the kept worker `session`, or None when the worker refuses to
    fork and lives. WorkerLost when the worker is gone: the caller drops it."""
    import tau_speculation

    missing = tau_speculation.fork_unavailable()
    if missing is not None:
        return None
    try:
        return session.fork(allocation=allocation)
    except tau_speculation.SpeculationError as exc:
        logger.info("%s worker did not fork: %s", label, exc)
        return None
    except tau_speculation.WorkerLost:
        raise
    except Exception as exc:
        # The caller logs the label.
        raise tau_speculation.WorkerLost(f"{type(exc).__name__}: {exc}") from exc


def _conflicts(plan, candidate_rules) -> bool:
    """Whether a candidate needs PLAIN a stream this plan interns -- the same
    test that decides whether the authority can be lent."""
    if not candidate_rules:
        return False
    import tau_reconstruction
    with _width_step():
        needs = tau_reconstruction.plan_representation(candidate_rules=list(candidate_rules))
    return bool(set(needs.plain) & set(plan.interned))


def _plan_serves(anchor, plan, candidate_rules) -> bool:
    """Whether a new context at `anchor` for `candidate_rules` is sure to have `plan`.

    `plan` is what `_plan_for` gives at `anchor` with no candidate."""
    if not candidate_rules:
        return True
    # With no stored plan, a candidate changes the plan of a new context.
    return bool(anchor.get("plan_json")) and not _conflicts(plan, candidate_rules)


def _plan_for(anchor, entries, candidate_rules):
    """The representation a block built now would run this request under.

    The committed plan -- the one the authority runs, and lends to the next
    proposal -- unless a candidate needs plain a stream it interns; then, as a
    proposal that cannot borrow the authority would, one plan over history and
    the candidate together. Semantically every plan is the same computation;
    matching apply's choice keeps admission from differing in anything else.
    """
    import tau_journal
    import tau_reconstruction

    history = [e.rule_text for e in entries
               if e.kind == tau_journal.REVISION and e.rule_text]
    if anchor.get("plan_json"):
        committed = tau_reconstruction.RepresentationPlan.from_json(anchor["plan_json"])
        if anchor.get("plan_id") and committed.plan_id != anchor["plan_id"]:
            raise AdmissionUnavailable(
                "the stored representation plan does not hash to its recorded id")
        if committed.widths is None:
            committed = committed.with_declared_widths(history)
        if not _conflicts(committed, candidate_rules):
            return committed
    with _width_step():
        return tau_reconstruction.plan_representation(
            history_rules=history, candidate_rules=list(candidate_rules or ()),
        )


def _build(*, candidate_rules, label, deadline, cwd, env, store, plan=None,
           allocator=None):
    """A session at the committed head: (session, anchor, plan).

    `plan` replaces the plan that a block built now would use, and `allocator`
    the allocator over the committed mapping.
    """
    import tau_allocator
    import tau_authority
    import tau_journal
    import tau_session
    import tau_shrink

    owner = tau_authority.owner()
    baseline = getattr(owner, "_baseline", None) or tau_authority.program_baseline()
    if not baseline:
        raise AdmissionUnavailable("no program baseline to evaluate against")
    store = store or owner.store

    anchor = store.committed_anchor()
    journal = tau_journal.journal_from_rows(anchor["rows"])
    try:
        journal.verify_chain()
    except Exception as exc:
        raise AdmissionUnavailable(f"the committed journal does not verify: {exc}") from exc
    entries = journal.entries()
    if plan is None:
        plan = _plan_for(anchor, entries, candidate_rules)
    if allocator is None:
        # Pinned to the anchor it was read with: a block committing while this
        # context evaluates must not hand it bindings from a later state.
        snapshot = tau_allocator.PinnedDbMappingSnapshot(
            epoch=anchor["epoch"], high_water=anchor["high_water"], store=store,
        )
        allocator = tau_allocator.Allocator(
            snapshot, width=tau_shrink.allocator_width(plan), label=label)

    def respawn():
        session = tau_session.WorkerSession.spawn(
            baseline, cwd=cwd, env=env, plan=plan, allocation=allocator,
        )
        if deadline is not None:
            deadline.watch(session)
        return session

    try:
        session = tau_session.replay_entries(
            None, entries, respawn=respawn, expected=journal.fingerprints(),
            start_at_last_reset=True,
        )
    except AdmissionUnavailable:
        raise
    except (Exception, WorkerLost) as exc:
        if deadline is not None and deadline.expired:
            raise AdmissionTimeout("the admission budget ran out during replay") from exc
        raise AdmissionUnavailable(
            f"the committed journal could not be replayed: {exc}") from exc
    _count("replayed", len(entries))
    return session, {k: anchor[k] for k in ("journal_head", "journal_sequence",
                                            "epoch", "high_water", "plan_id",
                                            "plan_json")}, plan


def _build_kept(seconds, *, label, **build):
    """`_build` for a worker that is kept after the build: its deadline of
    `seconds` ends with the build. AdmissionTimeout when it ran out."""
    deadline = _Deadline(seconds)
    try:
        session, anchor, plan = _build(label=label, deadline=deadline, **build)
    finally:
        # Before the worker is kept: a live timer would later kill it.
        expired = deadline.stop()
    if expired:
        session.dispose()
        raise AdmissionTimeout(f"{label}: the build ran out of time as it finished")
    return session, anchor, plan


def open_context(*, candidate_rules=(), budget=None, label="admission",
                 cwd=None, env=None, store=None, estimate=False,
                 precheck=None, standby=True, base=None) -> AdmissionContext:
    """A fresh context at the committed head, for ONE request.

    `precheck` runs after the request gets its slot and before it takes the
    standby or builds. It returns None or the verdict that refuses the request.

    `candidate_rules` are the revisions the request will offer: the plan has to
    see them before the worker is built, or the replay pins a representation the
    candidate cannot be typed under.

    `estimate` takes the single estimate slot, or raises EstimateBusy at once.
    An estimate always builds its own context: it never takes the standby and
    never starts a refill, so it cannot delay the next sendtx.

    With `standby=False` the request also builds its own context and starts no
    refill, so a background caller leaves the standby to the next sendtx.

    A `base` (a ForkBase) replaces the standby: the request forks it, and builds
    its own context only when the base cannot serve. The owner of a base waits
    for slots itself, so such a request takes the reserved slot of its thread
    or a free one at once, else it raises AdmissionBusy. The precheck and the
    base build run after the slot and before the budget of the request starts:
    a busy node builds no base, and a late slot shortens no budget.
    """
    use_standby = standby and not estimate and base is None
    budget = default_budget() if budget is None else budget
    deadline = None
    release = None
    try:
        if estimate:
            deadline = _Deadline(budget)
            if not _estimate_slot.acquire(blocking=False):
                raise EstimateBusy("another fee estimate is running")
            release = _estimate_slot.release
        elif base is not None:
            release = _take_slot(0.0)
        else:
            deadline = _Deadline(budget)
            release = _take_slot(deadline.remaining())
        verdict = precheck() if precheck is not None else None
        if verdict is not None:
            raise RequestRefused(verdict)
        if base is not None:
            base.prepare()
            deadline = _Deadline(budget)
            taken = base.fork(candidate_rules=candidate_rules, label=label)
        elif use_standby:
            taken = _standby.take(store=store, candidate_rules=candidate_rules)
        else:
            taken = None
        if taken is not None:
            session, anchor, plan = taken
            try:
                deadline.watch(session)
            except AdmissionTimeout:
                raise
            if base is None:
                _count("standby_hits")
        else:
            session, anchor, plan = _build(
                candidate_rules=candidate_rules, label=label, deadline=deadline,
                cwd=cwd, env=env, store=store,
            )
        _count("opened")

        def rebuild(recheck_plan):
            return _build(candidate_rules=candidate_rules, label=f"{label}-recheck",
                          deadline=deadline, cwd=cwd, env=env, store=store,
                          plan=recheck_plan)

        context = AdmissionContext(session, anchor=anchor, plan=plan, label=label,
                                   deadline=deadline, release=release, rebuild=rebuild)
        release = None
        return context
    except BaseException:
        if deadline is not None:
            deadline.cancel()
        raise
    finally:
        if release is not None:
            release()
        if use_standby:
            _standby.refill(store=store, cwd=cwd, env=env)


# --- a pre-built context, waiting --------------------------------------------------

class _Standby:
    """At most one context, built at the committed head before anyone asks.

    Building a context replays the committed journal, which costs time
    proportional to the history since the last reset -- paid inside the
    request's budget, that makes admission slower as the chain grows. A standby
    moves the replay off the request path. It is still used exactly once: taken,
    evaluated, disposed; and taken only if nothing has committed since it was
    built, which is checked against the store, not remembered.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._ready = None          # (anchor_key, session, anchor, plan)
        self._building = False
        # A reset starts a new generation. An older build keeps nothing.
        self._generation = 0
        self.enabled = False

    def take(self, *, store=None, candidate_rules=()):
        if not self.enabled:
            return None
        with self._lock:
            entry, self._ready = self._ready, None
        if entry is None:
            return None
        key, session, anchor, plan = entry
        current = _committed_key(store)
        usable = False
        try:
            usable = current == key and _plan_serves(anchor, plan, candidate_rules)
        finally:
            # Also when _plan_serves raises: nobody else holds this session.
            if not usable:
                try:
                    session.dispose()
                except Exception:
                    pass
        if not usable:
            return None
        return session, anchor, plan

    def refill(self, *, store=None, cwd=None, env=None) -> None:
        with self._lock:
            # Under the lock, so a refill beside a reset starts no build.
            if not self.enabled or self._building or self._ready is not None:
                return
            self._building = True
            generation = self._generation

        def _run():
            try:
                session, anchor, plan = _build_kept(
                    STANDBY_BUDGET_FACTOR * default_budget(), label="admission-standby",
                    candidate_rules=(), cwd=cwd, env=env, store=store,
                )
            except (Exception, WorkerLost) as exc:
                if isinstance(exc, AdmissionTimeout):
                    logger.warning("admission standby build ran out of time: %s", exc)
                else:
                    logger.info("admission standby not built: %s", exc)
                with self._lock:
                    if generation == self._generation:
                        self._building = False
                return
            with self._lock:
                current = generation == self._generation
                if current:
                    self._building = False
                if current and self.enabled:
                    stale, self._ready = self._ready, (_anchor_key(anchor), session,
                                                       anchor, plan)
                else:
                    stale = (None, session)
            if stale is not None:
                try:
                    stale[1].dispose()
                except Exception:
                    pass

        threading.Thread(target=_run, name="admission-standby", daemon=True).start()

    def committed(self, *, store=None, cwd=None, env=None) -> None:
        """Committed state moved: the waiting context describes the past."""
        with self._lock:
            stale, self._ready = self._ready, None
        if stale is not None:
            try:
                stale[1].dispose()
            except Exception:
                pass
        self.refill(store=store, cwd=cwd, env=env)

    def discard(self) -> None:
        with self._lock:
            stale, self._ready = self._ready, None
        if stale is not None:
            try:
                stale[1].dispose()
            except Exception:
                pass

    def reset(self) -> None:
        """Off, and no build that runs now stores its worker."""
        with self._lock:
            self.enabled = False
            self._generation += 1
            self._building = False
        self.discard()


_standby = _Standby()


# --- a base worker that each request of a batch forks -------------------------

#: A base that is lost this often ends for its batch: no peer or client input
#: ends it, so a host that keeps killing it gets no more builds.
BASE_LOSSES_PER_BATCH = 2

class ForkBase:
    """One worker at the committed head, under the plan of a new context, for a
    batch of requests on one thread. Each request forks it, so the batch replays
    the journal once, and no step of one request reaches the next one.

    The base takes no step. It builds while the first request that needs it
    holds its slot, so a busy node builds no base. Its build has the deadline
    of a warm build, not the budget of one request. The owner disposes it
    after the batch, also before it waits for a slot. When the base cannot
    serve, a request builds its own context.

    A chain rebuild makes the base worthless, also when the journal then has the
    same head again. `rebuild_mark` gives a mark before a build, and
    `rebuild_overlaps(mark)` is true when a rebuild ran at or after that mark.
    """

    def __init__(self, *, store=None, cwd=None, env=None, rebuild_mark=None,
                 rebuild_overlaps=None):
        import tau_speculation

        self._store, self._cwd, self._env = store, cwd, env
        self._mark = rebuild_mark or (lambda: 0)
        self._overlaps = rebuild_overlaps or (lambda _mark: False)
        # (anchor key, session, anchor, plan, mark)
        self._held = None
        self._losses = 0
        # A failed build ends the base for the batch.
        self._failed = tau_speculation.fork_unavailable() is not None

    def _end(self, why) -> None:
        """No base for the rest of the batch: each request builds its own context."""
        logger.warning("admission base ends for this batch: %s", why)
        self.dispose()
        self._failed = True

    def _stop_on_rebuild(self, mark) -> None:
        if self._overlaps(mark):
            self.dispose()
            raise JournalReplaced("a rebuild replaces the journal of the admission base")

    def prepare(self) -> None:
        """Build the base when none is at the committed head. JournalReplaced
        while a rebuild blocks the journal, or when one overlaps the build."""
        if self._failed:
            return
        mark = self._mark()
        key = _committed_key(self._store)
        self._stop_on_rebuild(mark)
        if key is None:
            # No fork could ever be checked against the head.
            self._end("the committed head cannot be read")
            return
        if (self._held is not None and self._held[0] == key
                and not self._overlaps(self._held[-1])):
            return
        self.dispose()
        try:
            session, anchor, plan = _build_kept(
                _warm_build_seconds(), label="admission-base", candidate_rules=(),
                cwd=self._cwd, env=self._env, store=self._store)
        except (Exception, WorkerLost) as exc:
            # The rebuild can be the reason: the next request may build again.
            self._stop_on_rebuild(mark)
            logger.warning("admission base not built; each request builds its own "
                           "context: %s", exc)
            self._failed = True
            return
        self._held = (_anchor_key(anchor), session, anchor, plan, mark)
        _count("base_builds")
        self._stop_on_rebuild(mark)

    def fork(self, *, candidate_rules=(), label="admission"):
        """(session, anchor, plan) on a fork at the committed head, or None.
        JournalReplaced when a rebuild ran since the build of the base."""
        held = self._held
        if held is None:
            return None
        key, session, anchor, plan, mark = held
        current = _committed_key(self._store)
        self._stop_on_rebuild(mark)
        if current is None:
            self._end("the committed head cannot be read")
            return None
        if key != current:
            self.dispose()
            return None
        if not _plan_serves(anchor, plan, candidate_rules):
            return None
        try:
            child = _fork_worker(session, allocation=session.allocation.child(label),
                                 label="admission base")
        except WorkerLost as exc:
            self._losses += 1
            if self._losses >= BASE_LOSSES_PER_BATCH:
                self._end(f"lost {self._losses} times, last: {exc}")
            else:
                logger.warning("admission base lost: %s", exc)
                self.dispose()
            return None
        if child is None:
            return None
        _count("base_forks")
        return child, anchor, plan

    def dispose(self) -> None:
        held, self._held = self._held, None
        if held is not None:
            try:
                held[1].dispose()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.dispose()
        return False


# --- a warm worker for the recheck of a refused step --------------------------

#: The deadline of a warm build: a fixed part for the worker start, and a part
#: for each committed entry, about 4 times the measured replay rate of 5.7 ms.
WARM_BUILD_BASE_SECONDS = 60.0
WARM_BUILD_SECONDS_PER_ENTRY = 0.025
#: The fixed part of the deadline of a follow. It adds the same rate per entry.
WARM_FOLLOW_BASE_SECONDS = 60.0


def recheck_representation(width, *, label):
    """The plan and the allocator of a full-width recheck: (plan, allocator).

    The warm worker runs under them, so each fork of it must get the same."""
    import tau_allocator
    import tau_reconstruction

    plan = tau_reconstruction.RepresentationPlan.no_shrink(width)
    scratch = tau_allocator.Allocator(
        tau_allocator.MappingSnapshot(epoch="recheck"), width=plan.width, label=label)
    return plan, scratch


def _warm_build_seconds() -> float:
    import tau_authority

    _, entries = tau_authority.owner().store.committed_journal_head()
    return WARM_BUILD_BASE_SECONDS + WARM_BUILD_SECONDS_PER_ENTRY * entries


def _no_respawn():
    raise RuntimeError("a warm worker does not replay a RESET")


def _entries_after(store, head, seq):
    """The committed entries after (`head`, `seq`), checked as a run of the chain.

    DivergenceError when the entry at `seq` is no longer `head`."""
    import tau_journal

    rows = store.committed_journal_entries(after=max(seq - 1, 0))
    entries = tau_journal.journal_from_rows(rows).entries()
    if seq:
        if not entries or entries[0].seq != seq or entries[0].link != head:
            raise tau_journal.DivergenceError(
                f"the committed entry {seq} is not the head of the warm worker")
        entries = entries[1:]
    tau_journal.verify_entries(entries, start_prev=head, start_seq=seq)
    return entries


class _WarmRecheck:
    """One worker for each width at the committed head, under a plan that
    interns nothing. A recheck forks it and replays only its own proposal.

    Unlike the standby, it is never handed out: it follows each commit, and a
    RESET, a mismatch or an error replaces it with a new build.
    """

    def __init__(self):
        # Held for a fork and for a follow, so no child starts between two
        # entries of one block.
        self._lock = threading.Lock()
        self._ready = {}            # width -> [session, journal head, sequence]
        self._building = set()
        self.enabled = False
        self._cwd = self._env = None

    def enable(self, on: bool, *, cwd=None, env=None) -> None:
        self.enabled = bool(on)
        self._cwd, self._env = cwd, env
        if not on:
            self.discard()

    def fork(self, *, width, head, seq, allocation):
        """A session on a fork at the committed (`head`, `seq`), or None.

        None also starts a build when no worker of `width` exists and the
        platform can fork a worker.
        """
        import tau_speculation

        if not self.enabled:
            return None
        # A worker that can never fork is not worth its process.
        if tau_speculation.fork_unavailable() is not None:
            return None
        # A follow can hold the lock for long. The recheck then takes the
        # fresh path, under its own timer.
        if not self._lock.acquire(blocking=False):
            return None
        try:
            warm = self._ready.get(width)
            if warm is None:
                self._start(width)
                return None
            if (warm[1], warm[2]) != (head, seq):
                return None
            try:
                child = _fork_worker(warm[0], allocation=allocation, label="warm recheck")
            except tau_speculation.WorkerLost as exc:
                logger.warning("warm recheck worker lost: %s", exc)
                self._drop(width)
                self._start(width)
                return None
        finally:
            self._lock.release()
        if child is None:
            return None
        _count("warm_forks")
        return child

    def ready(self, width) -> bool:
        with self._lock:
            return width in self._ready

    def _start(self, width) -> None:
        """Under `_lock`."""
        if width in self._building:
            return
        self._building.add(width)
        threading.Thread(target=self._build_one, args=(width,),
                         name=f"warm-recheck-{width}", daemon=True).start()

    def _build_one(self, width) -> None:
        import tau_speculation

        plan, scratch = recheck_representation(width, label="warm-recheck")
        try:
            session, anchor, _ = _build_kept(
                _warm_build_seconds(), label="warm-recheck", candidate_rules=(),
                cwd=self._cwd, env=self._env, store=None, plan=plan, allocator=scratch)
        except (Exception, tau_speculation.WorkerLost) as exc:
            logger.info("warm recheck worker not built: %s", exc)
            with self._lock:
                self._building.discard(width)
            return
        with self._lock:
            self._building.discard(width)
            if not self.enabled:
                session.dispose()
                return
            self._drop(width)
            self._ready[width] = [session, anchor["journal_head"],
                                  anchor["journal_sequence"]]
        _count("warm_builds")
        # A block that committed during the build.
        self.follow()

    def _drop(self, width) -> None:
        """Under `_lock`."""
        warm = self._ready.pop(width, None)
        if warm is not None:
            warm[0].dispose()

    def follow(self) -> None:
        """Step each warm worker over the entries committed after its anchor."""
        import tau_authority
        import tau_session
        import tau_speculation

        store = tau_authority.owner().store
        with self._lock:
            for width, warm in list(self._ready.items()):
                session, head, seq = warm
                try:
                    new = _entries_after(store, head, seq)
                    # A hung step holds the lock: the deadline kills it.
                    deadline = _Deadline(WARM_FOLLOW_BASE_SECONDS
                                         + WARM_BUILD_SECONDS_PER_ENTRY * len(new))
                    try:
                        deadline.watch(session)
                        # A RESET reaches _no_respawn: a new build.
                        tau_session.replay_entries(
                            session, new, respawn=_no_respawn,
                            expected=[(e.seq, e.result_fingerprint) for e in new])
                    finally:
                        expired = deadline.stop()
                    if expired:
                        raise AdmissionTimeout("the follow ran out as it finished")
                except (Exception, tau_speculation.WorkerLost) as exc:
                    logger.info("warm recheck worker of width %s is built again: %s",
                                width, exc)
                    self._drop(width)
                    self._start(width)
                    continue
                if new:
                    warm[1], warm[2] = new[-1].link, new[-1].seq

    def committed(self) -> None:
        threading.Thread(target=self._follow_quietly, name="warm-recheck-follow",
                         daemon=True).start()

    def _follow_quietly(self) -> None:
        try:
            self.follow()
        except Exception:
            logger.warning("warm recheck worker could not follow", exc_info=True)

    def discard(self) -> None:
        with self._lock:
            for width in list(self._ready):
                self._drop(width)


_warm = _WarmRecheck()


def enable_standby(on: bool = True, *, cwd=None, env=None) -> None:
    """Keep one context pre-built at the committed head (the node does)."""
    _standby.enabled = bool(on)
    if on:
        _standby.refill(cwd=cwd, env=env)
    else:
        _standby.discard()


def enable_warm_recheck(on: bool = True, *, cwd=None, env=None) -> None:
    """Keep a warm worker for the recheck of a refused step (the node does).
    A worker of a width is built at the first recheck that asks for it."""
    _warm.enable(on, cwd=cwd, env=env)


def warm_recheck_fork(*, width, head, seq, allocation):
    """A fork of the warm worker of `width` at the committed (`head`, `seq`), or None."""
    return _warm.fork(width=width, head=head, seq=seq, allocation=allocation)


def committed() -> None:
    """Called after a block commits. Best effort: never raises into the commit."""
    try:
        if _standby.enabled:
            _standby.committed()
    except Exception:
        logger.warning("admission standby could not be refreshed", exc_info=True)
    if _warm.enabled:
        _warm.committed()


def reset() -> None:
    """Tests and shutdown."""
    _standby.reset()
    _warm.enable(False)
    with _stats_lock:
        for key in list(stats):
            stats[key] = 0
