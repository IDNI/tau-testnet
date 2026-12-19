"""Admission refuses a sender for a time after its clauses fail to build.

Each clause that does not build drops the admission policy worker and its cache.
A sender gets `clause_build_failures` such builds at once, then one more each
`clause_build_cooldown` seconds. A repeat of a failed clause of the same sender
gets the first answer for one cooldown, with no build. The clock is injected.
"""
import hashlib
import json
import threading

import pytest

import chain_state
import config
import db
import rate_limit
import tau_admission
from commands import sendtx
from consensus import sender_policy
from consensus.policy_mock import MockPolicyEvaluator
from rate_limit import KeyedBuckets, RecentAnswers, TokenBucket
from tau_speculation import WorkerLost, WorkerTimeout
from tests import test_checktx_estimate as checktx_estimate
from tests.test_checktx_estimate import (  # noqa: F401
    BASE_FEE, CUSTOM_FEE, SECRET_KEYS, _payload, node,
)
from bls_keys import sign_payload

FAILURES = 3
COOLDOWN = 60.0
ALICE = "a1" * 48
BOB = "b2" * 48
GOOD = "GOOD clause"
BAD = "BAD clause"


def _bad(i):
    return f"BAD clause {i}"


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class _Evaluator(MockPolicyEvaluator):
    """Every clause fails to build, except one that starts with GOOD."""

    def __init__(self, raises=None):
        super().__init__(pool="admission")
        self.raises = raises

    def validate(self, body, *, timeout=None):
        if self.raises is not None:
            self.validate_calls.append(body)
            raise self.raises
        return super().validate(body, timeout=timeout)

    def _build_error(self, body):
        return "" if str(body).startswith("GOOD") else f"mock build failure of {body}"


@pytest.fixture
def node_clock(monkeypatch):
    """The clock of each limits object that the node builds from its settings."""
    clock = _Clock()
    monkeypatch.setattr(sendtx, "_clause_build_clock", clock)
    sendtx.reset_clause_build_limits()
    return clock


@pytest.fixture
def clock(node_clock, monkeypatch):
    monkeypatch.setattr(config.settings.authority, "clause_build_failures", FAILURES)
    monkeypatch.setattr(config.settings.authority, "clause_build_cooldown", COOLDOWN)
    return node_clock


@pytest.fixture
def evaluator():
    ev = _Evaluator()
    sender_policy.set_evaluator("admission", ev)
    yield ev
    sender_policy.set_evaluator("admission", None)


def _submit(body, sender=ALICE):
    return sendtx._clause_build_refusal(body, 5.0, sender)


def _limited(result):
    return result is not None and result["code"] == "RATE_LIMITED"


def _rejected(result):
    return result is not None and result["code"] == "TX_REJECTED"


def test_under_the_limit_each_clause_is_built(clock, evaluator):
    for i in range(FAILURES - 1):
        assert _rejected(_submit(_bad(i)))
    assert _submit(GOOD) is None
    assert len(evaluator.validate_calls) == FAILURES


def test_at_the_limit_the_sender_is_refused_without_a_build(clock, evaluator):
    for i in range(FAILURES):
        assert _rejected(_submit(_bad(i)))
    refused = _submit(GOOD)
    assert _limited(refused), refused
    assert refused["details"] == {"retry_after": int(COOLDOWN)}
    assert f"{int(COOLDOWN)} s" in refused["message"]
    assert len(evaluator.validate_calls) == FAILURES


def test_the_wait_counts_down(clock, evaluator):
    for i in range(FAILURES):
        _submit(_bad(i))
    clock.now += 20.5
    assert _submit(GOOD)["details"] == {"retry_after": 40}


def test_after_the_cooldown_the_sender_gets_one_more_build(clock, evaluator):
    for i in range(FAILURES):
        _submit(_bad(i))
    clock.now += COOLDOWN
    assert _rejected(_submit(_bad(FAILURES)))
    assert _limited(_submit(GOOD))
    clock.now += COOLDOWN
    assert _submit(GOOD) is None
    assert _submit(GOOD) is None, "a good build gives its token back"


def test_a_second_sender_stays_free(clock, evaluator):
    for i in range(FAILURES):
        _submit(_bad(i), ALICE)
    assert _limited(_submit(GOOD, ALICE))
    assert _submit(GOOD, BOB) is None
    assert _rejected(_submit(_bad(0), BOB))


def test_a_good_clause_does_not_reset_the_count(clock, evaluator):
    for i in range(FAILURES - 1):
        _submit(_bad(i))
    assert _submit(GOOD) is None
    assert _rejected(_submit(_bad(FAILURES)))
    assert _limited(_submit(GOOD))


def test_another_spelling_of_the_key_shares_the_count(clock, evaluator):
    for i in range(FAILURES):
        _submit(_bad(i), ALICE.upper())
    assert _limited(_submit(GOOD, ALICE))


@pytest.mark.parametrize("error, raised", [
    (WorkerTimeout("build timed out"), tau_admission.AdmissionTimeout),
    (WorkerLost("worker killed"), tau_admission.AdmissionUnavailable),
])
def test_a_timeout_or_a_lost_worker_counts_as_a_failed_build(clock, error, raised):
    ev = _Evaluator(raises=error)
    sender_policy.set_evaluator("admission", ev)
    try:
        for _ in range(FAILURES):
            with pytest.raises(raised):
                _submit(GOOD)
        assert _limited(_submit(GOOD))
        assert len(ev.validate_calls) == FAILURES
    finally:
        sender_policy.set_evaluator("admission", None)


def test_two_requests_at_the_same_time_cannot_pass_the_last_token(clock):
    entered, release = threading.Event(), threading.Event()
    slow = threading.Event()

    class _Slow(_Evaluator):
        def validate(self, body, *, timeout=None):
            if slow.is_set():
                entered.set()
                assert release.wait(10)
            return super().validate(body, timeout=timeout)

    ev = _Slow()
    sender_policy.set_evaluator("admission", ev)
    try:
        for i in range(FAILURES - 1):
            _submit(_bad(i))
        slow.set()
        first = []
        worker = threading.Thread(target=lambda: first.append(_submit(_bad(FAILURES))))
        worker.start()
        assert entered.wait(10)
        second = _submit(GOOD)
        release.set()
        worker.join(10)
        assert _limited(second), second
        assert _rejected(first[0])
        assert len(ev.validate_calls) == FAILURES
    finally:
        release.set()
        sender_policy.set_evaluator("admission", None)


def test_a_restart_forgets_the_count(node_clock, evaluator, monkeypatch):
    monkeypatch.setattr(config.settings.authority, "clause_build_failures", 1)
    sendtx.reset_clause_build_limits()
    assert _rejected(_submit(BAD))
    assert _limited(_submit(GOOD))
    sendtx.reset_clause_build_limits()
    assert sendtx._clause_build_limits().tokens.clock is node_clock
    assert _submit(GOOD) is None


def test_the_limits_come_from_the_config(monkeypatch):
    monkeypatch.setattr(config.settings.authority, "clause_build_failures", 4)
    monkeypatch.setattr(config.settings.authority, "clause_build_cooldown", 8.0)
    sendtx.reset_clause_build_limits()
    limits = sendtx._clause_build_limits()
    assert limits.tokens.capacity == 4.0
    assert limits.tokens.refill_per_second == pytest.approx(1 / 8)
    assert limits.failed.ttl == 8.0


def test_the_defaults_and_the_env_names(monkeypatch):
    assert config.AuthoritySettings().clause_build_failures == 10
    assert config.AuthoritySettings().clause_build_cooldown == 60.0
    monkeypatch.setenv("TAU_CLAUSE_BUILD_FAILURES", "7")
    monkeypatch.setenv("TAU_CLAUSE_BUILD_COOLDOWN", "2.5")
    loaded = config.load_settings(env="test")
    assert loaded.authority.clause_build_failures == 7
    assert loaded.authority.clause_build_cooldown == 2.5


@pytest.mark.parametrize("field, value", [
    ("clause_build_failures", 0),
    ("clause_build_failures", True),
    ("clause_build_failures", 2.0),
    ("clause_build_cooldown", 0),
    ("clause_build_cooldown", -1.0),
    ("clause_build_cooldown", True),
    ("clause_build_cooldown", "60"),
    ("clause_build_cooldown", float("inf")),
    ("clause_build_cooldown", float("nan")),
])
def test_a_bad_limit_value_is_refused(field, value):
    settings = config.AuthoritySettings(mining_enabled=False, **{field: value})
    with pytest.raises(config.ConfigurationError, match=field):
        settings.validate()


def test_the_bucket_waits_for_a_whole_token():
    bucket = TokenBucket(2.0, 0.5, now=0.0)
    assert bucket.seconds_until_token(0.0) == 0.0
    bucket.charge(2.0, 0.0)
    assert bucket.seconds_until_token(1.0) == pytest.approx(1.0)
    bucket.give(5.0, 1.0)
    assert bucket.seconds_until_token(1.0) == 0.0
    assert bucket.take(1.0) and bucket.take(1.0) and not bucket.take(1.0)
    assert TokenBucket(1.0, 0.0, now=0.0).take(0.0) is True
    empty = TokenBucket(1.0, 0.0, now=0.0)
    empty.charge(1.0, 0.0)
    assert empty.seconds_until_token(100.0) == float("inf")


def test_keyed_take_or_wait_and_give():
    clock = _Clock()
    buckets = KeyedBuckets(1.0, 0.25, 4, clock=clock)
    assert buckets.take_or_wait("k") == 0.0
    assert buckets.take_or_wait("k") == pytest.approx(4.0)
    clock.now = 1.0
    assert buckets.take_or_wait("k") == pytest.approx(3.0)
    buckets.give("k")
    assert buckets.take_or_wait("k") == 0.0


# --- a repeat of a clause that did not build ----------------------------------

def test_a_repeated_bad_clause_gets_the_first_answer_with_one_build_and_one_token(
        clock, evaluator):
    first = _submit(BAD)
    assert _rejected(first)
    for _ in range(2 * FAILURES):
        assert _submit(BAD) == first
    assert len(evaluator.validate_calls) == 1
    for i in range(FAILURES - 1):
        assert _rejected(_submit(_bad(i))), "the repeats took no token"
    assert _limited(_submit(_bad(FAILURES)))


def test_a_kept_answer_is_a_copy(clock, evaluator):
    first = _submit(BAD)
    first["message"] = "changed by a caller"
    assert _submit(BAD)["message"] != "changed by a caller"


def test_a_good_clause_still_builds_after_the_repeats(clock, evaluator):
    for _ in range(2 * FAILURES):
        _submit(BAD)
    assert _submit(GOOD) is None
    assert evaluator.validate_calls == [BAD, GOOD]


def test_a_known_bad_clause_at_the_limit_gets_its_first_answer(clock, evaluator):
    first = _submit(BAD)
    for i in range(FAILURES - 1):
        _submit(_bad(i))
    assert _limited(_submit(GOOD))
    assert _submit(BAD) == first
    assert len(evaluator.validate_calls) == FAILURES


def test_a_second_sender_with_the_same_bad_clause_gets_its_own_build(clock, evaluator):
    assert _rejected(_submit(BAD, ALICE))
    assert _rejected(_submit(BAD, BOB))
    assert len(evaluator.validate_calls) == 2
    for i in range(FAILURES - 1):
        assert _rejected(_submit(_bad(i), BOB)), "the answer of ALICE took no token of BOB"
    assert _limited(_submit(GOOD, BOB))


def test_after_the_cooldown_the_bad_clause_is_built_again(clock, evaluator):
    assert _rejected(_submit(BAD))
    clock.now += COOLDOWN - 1
    _submit(BAD)
    assert len(evaluator.validate_calls) == 1
    clock.now += 1
    assert _rejected(_submit(BAD))
    assert len(evaluator.validate_calls) == 2


@pytest.mark.parametrize("error, raised", [
    (WorkerTimeout("build timed out"), tau_admission.AdmissionTimeout),
    (WorkerLost("worker killed"), tau_admission.AdmissionUnavailable),
])
def test_a_timeout_or_a_lost_worker_is_not_kept(clock, error, raised):
    ev = _Evaluator(raises=error)
    sender_policy.set_evaluator("admission", ev)
    try:
        for _ in range(2):
            with pytest.raises(raised):
                _submit(BAD)
        assert len(ev.validate_calls) == 2
    finally:
        sender_policy.set_evaluator("admission", None)


def test_a_rate_limited_answer_is_not_kept(clock, evaluator):
    for i in range(FAILURES):
        _submit(_bad(i))
    assert _limited(_submit(BAD))
    clock.now += COOLDOWN
    assert _rejected(_submit(BAD))
    assert evaluator.validate_calls[-1] == BAD


def test_the_same_bad_clause_at_the_same_time_builds_once(clock):
    entered, release, waiting = threading.Event(), threading.Event(), threading.Event()

    class _Slow(_Evaluator):
        def validate(self, body, *, timeout=None):
            entered.set()
            assert release.wait(10)
            return super().validate(body, timeout=timeout)

    ev = _Slow()
    sender_policy.set_evaluator("admission", ev)
    answers = []
    try:
        first = threading.Thread(target=lambda: answers.append(_submit(BAD)))
        first.start()
        assert entered.wait(10)
        pending = list(sendtx._clause_build_limits().failed._pending.values())
        assert len(pending) == 1
        plain_wait = pending[0].wait

        def wait(timeout=None):
            waiting.set()
            return plain_wait(timeout)

        pending[0].wait = wait
        second = threading.Thread(target=lambda: answers.append(
            sendtx._clause_build_refusal(BAD, 60.0, ALICE)))
        second.start()
        assert waiting.wait(10)
        release.set()
        first.join(10)
        second.join(10)
        assert not second.is_alive(), "the release wakes the waiting request"
        assert len(answers) == 2 and _rejected(answers[0]) and answers[0] == answers[1]
        assert len(ev.validate_calls) == 1
        for i in range(FAILURES - 1):
            assert _rejected(_submit(_bad(i)))
        assert _limited(_submit(_bad(FAILURES)))
    finally:
        release.set()
        sender_policy.set_evaluator("admission", None)


def test_each_outcome_releases_its_claim(clock, evaluator):
    pending = sendtx._clause_build_limits().failed._pending
    assert _submit(GOOD) is None and not pending
    for i in range(FAILURES):
        assert _rejected(_submit(_bad(i))) and not pending
    assert _limited(_submit(GOOD)) and not pending
    sender_policy.set_evaluator("admission", _Evaluator(raises=WorkerLost("killed")))
    with pytest.raises(tau_admission.AdmissionUnavailable):
        _submit(GOOD, BOB)
    assert not pending


def test_the_kept_answers_of_a_sender_have_a_bound(clock, evaluator):
    failed = sendtx._clause_build_limits().failed
    assert failed.per_owner == FAILURES + 1
    assert failed.ttl == COOLDOWN
    assert failed.max_owners == sendtx._CLAUSE_BUILD_MAX_KEYS
    assert failed.max_bytes == sendtx._CLAUSE_BUILD_MAX_ANSWER_BYTES
    for i in range(FAILURES):
        _submit(_bad(i))
    assert failed.items(ALICE) == FAILURES


def test_the_table_drops_the_oldest_item_of_an_owner():
    clock = _Clock()
    table = RecentAnswers(2, 10.0, 8, 1000, clock=clock)
    for item in ("a", "b", "c"):
        table.remember("k", item, item.upper(), 1)
    assert table.items("k") == 2
    assert table.claim("k", "a", 0) == (None, True)
    assert table.claim("k", "c", 0) == ("C", False)


def test_the_table_drops_the_owner_used_least_recently():
    clock = _Clock()
    table = RecentAnswers(4, 10.0, 2, 1000, clock=clock)
    table.remember("k1", "x", 1, 1)
    table.remember("k2", "x", 2, 1)
    assert table.claim("k1", "x", 0) == (1, False)
    table.remember("k3", "x", 3, 1)
    assert table.owners() == 2
    assert table.claim("k2", "x", 0) == (None, True)
    assert table.claim("k1", "x", 0) == (1, False)


def test_the_table_stays_within_its_byte_bound():
    clock = _Clock()
    table = RecentAnswers(4, 10.0, 8, 100, clock=clock)
    table.remember("k1", "x", "one", 60)
    table.remember("k2", "x", "two", 60)
    assert table.size() == 60 and table.owners() == 1
    table.remember("k3", "x", "big", 101)
    assert table.size() == 60
    assert table.claim("k3", "x", 0) == (None, True)


def test_the_table_forgets_an_answer_after_its_ttl():
    clock = _Clock()
    table = RecentAnswers(4, 10.0, 8, 1000, clock=clock)
    table.remember("k", "x", "answer", 5)
    clock.now = 9.9
    assert table.claim("k", "x", 0) == ("answer", False)
    clock.now = 10.0
    assert table.claim("k", "x", 0) == (None, True)
    assert table.size() == 0 and table.owners() == 0


def test_the_table_replaces_an_item_and_drops_expired_items():
    clock = _Clock()
    table = RecentAnswers(4, 10.0, 8, 1000, clock=clock)
    table.remember("k", "x", "first", 5)
    table.remember("k", "x", "second", 7)
    assert table.items("k") == 1 and table.size() == 7
    assert table.claim("k", "x", 0) == ("second", False)
    clock.now = 10.0
    table.remember("k", "y", "other", 3)
    assert table.items("k") == 1 and table.size() == 3


def test_a_waiting_caller_goes_on_without_the_claim_after_its_wait():
    table = RecentAnswers(4, 10.0, 8, 1000)
    assert table.claim("k", "x", 0) == (None, True)
    assert table.claim("k", "x", 0.01) == (None, False)
    table.release("k", "x")
    assert table.claim("k", "x", 0) == (None, True)


# --- the waiting callers of one owner -----------------------------------------

def _hold_the_wait(table, owner, item, gate, end=lambda: False):
    """The next waits for (owner, item) block until `gate`, then call `end`."""
    entered = threading.Semaphore(0)
    event = table._pending[(owner, item)]

    def wait(timeout=None):
        entered.release()
        assert gate.wait(10)
        return end()

    event.wait = wait
    return entered


def _claim_in_thread(table, owner, item, out):
    def run():
        try:
            out.append(table.claim(owner, item, None))
        except BaseException as exc:  # noqa: BLE001
            out.append(exc)
    thread = threading.Thread(target=run)
    thread.start()
    return thread


def test_the_waiting_callers_of_an_owner_have_a_limit():
    table = RecentAnswers(4, 10.0, 8, 1000, max_waiting=2)
    assert table.claim("k", "x", 0) == (None, True)
    gate, out = threading.Event(), []
    entered = _hold_the_wait(table, "k", "x", gate)
    threads = [_claim_in_thread(table, "k", "x", out) for _ in range(2)]
    assert entered.acquire(timeout=10) and entered.acquire(timeout=10)
    assert table.waiting("k") == 2
    with pytest.raises(rate_limit.WaitersFull):
        table.claim("k", "x", 0)
    assert table.waiting("k") == 2
    table.remember("k", "x", "answer", 6)
    table.release("k", "x")
    gate.set()
    for thread in threads:
        thread.join(10)
    assert out == [("answer", False), ("answer", False)]
    assert table.waiting("k") == 0


def test_a_wait_that_ends_by_its_time_limit_frees_its_place():
    table = RecentAnswers(4, 10.0, 8, 1000, max_waiting=1)
    assert table.claim("k", "x", 0) == (None, True)
    gate, out = threading.Event(), []
    entered = _hold_the_wait(table, "k", "x", gate)
    thread = _claim_in_thread(table, "k", "x", out)
    assert entered.acquire(timeout=10)
    with pytest.raises(rate_limit.WaitersFull):
        table.claim("k", "x", 0)
    gate.set()
    thread.join(10)
    assert out == [(None, False)], "the holder still holds the claim"
    assert table.waiting("k") == 0
    assert table.claim("k", "x", 0) == (None, False)


def test_a_wait_that_ends_by_an_exception_frees_its_place():
    table = RecentAnswers(4, 10.0, 8, 1000, max_waiting=1)
    assert table.claim("k", "x", 0) == (None, True)
    gate, out = threading.Event(), []

    def fail():
        raise RuntimeError("stopped in the wait")

    entered = _hold_the_wait(table, "k", "x", gate, end=fail)
    thread = _claim_in_thread(table, "k", "x", out)
    assert entered.acquire(timeout=10)
    assert table.waiting("k") == 1
    gate.set()
    thread.join(10)
    assert isinstance(out[0], RuntimeError)
    assert table.waiting("k") == 0
    table.release("k", "x")
    assert table.claim("k", "x", 0) == (None, True)


def test_the_items_of_one_owner_share_its_waiting_places():
    table = RecentAnswers(4, 10.0, 8, 1000, max_waiting=1)
    assert table.claim("k", "x", 0) == (None, True)
    assert table.claim("k", "y", 0) == (None, True)
    gate, out = threading.Event(), []
    entered = _hold_the_wait(table, "k", "x", gate)
    thread = _claim_in_thread(table, "k", "x", out)
    assert entered.acquire(timeout=10)
    try:
        with pytest.raises(rate_limit.WaitersFull):
            table.claim("k", "y", 0)
        assert table.claim("k", "z", 0) == (None, True), "a free item needs no wait"
    finally:
        gate.set()
        thread.join(10)


def test_the_waiting_callers_of_one_owner_leave_the_places_of_another():
    table = RecentAnswers(4, 10.0, 8, 1000, max_waiting=1)
    assert table.claim("k1", "x", 0) == (None, True)
    assert table.claim("k2", "x", 0) == (None, True)
    gate, out = threading.Event(), []
    entered = _hold_the_wait(table, "k1", "x", gate)
    thread = _claim_in_thread(table, "k1", "x", out)
    assert entered.acquire(timeout=10)
    try:
        with pytest.raises(rate_limit.WaitersFull):
            table.claim("k1", "x", 0)
        assert table.claim("k2", "x", 0) == (None, False)
        assert table.waiting("k1") == 1 and table.waiting("k2") == 0
    finally:
        gate.set()
        thread.join(10)


def test_a_kept_answer_comes_back_also_when_the_owner_has_no_waiting_place():
    table = RecentAnswers(4, 10.0, 8, 1000, max_waiting=1)
    table.remember("k", "y", "kept", 4)
    assert table.claim("k", "x", 0) == (None, True)
    gate, out = threading.Event(), []
    entered = _hold_the_wait(table, "k", "x", gate)
    thread = _claim_in_thread(table, "k", "x", out)
    assert entered.acquire(timeout=10)
    try:
        assert table.claim("k", "y", 0) == ("kept", False)
    finally:
        gate.set()
        thread.join(10)


class _HeldBuild:
    """A build of BAD that waits for the test, and the requests of ALICE for it."""

    def __init__(self, raises=None):
        self.started = threading.Semaphore(0)
        self.release = threading.Event()
        self.waits = threading.Semaphore(0)
        self.answers = {}
        self.threads = {}
        held = self

        class _Slow(_Evaluator):
            def validate(self, body, *, timeout=None):
                if body == BAD:
                    held.started.release()
                    assert held.release.wait(60)
                return super().validate(body, timeout=timeout)

        self.evaluator = _Slow(raises=raises)
        sender_policy.set_evaluator("admission", self.evaluator)

    def request(self, name, body=BAD):
        def run():
            try:
                self.answers[name] = sendtx._clause_build_refusal(body, 60.0, ALICE)
            except BaseException as exc:  # noqa: BLE001
                self.answers[name] = exc
        self.threads[name] = threading.Thread(target=run)
        self.threads[name].start()
        return self.threads[name]

    def start(self):
        """Starts the holder, and counts each request that waits for its answer."""
        self.request("holder")
        assert self.started.acquire(timeout=10)
        self.limits = sendtx._clause_build_limits()
        event = self.limits.failed._pending[(ALICE, _digest(BAD))]
        plain_wait = event.wait

        def wait(timeout=None):
            self.waits.release()
            return plain_wait(timeout)

        event.wait = wait

    def wait_for(self, *names):
        for name in names:
            self.request(name)
        for _ in names:
            assert self.waits.acquire(timeout=10)

    def answer_now(self, name, body=BAD):
        thread = self.request(name, body)
        thread.join(10)
        assert not thread.is_alive(), "the request waits for the build"
        return self.answers[name]

    def finish(self):
        self.release.set()
        for thread in self.threads.values():
            thread.join(10)
        assert not any(thread.is_alive() for thread in self.threads.values())

    def close(self):
        self.release.set()
        sender_policy.set_evaluator("admission", None)


def _digest(body):
    return hashlib.sha256(repr(body).encode("utf-8")).hexdigest()


@pytest.fixture
def held(clock):
    holds = []

    def make(raises=None):
        holds.append(_HeldBuild(raises))
        return holds[-1]

    yield make
    for hold in holds:
        hold.close()


def test_a_request_over_the_waiting_limit_gets_rate_limited_while_the_build_runs(held):
    build = held()
    build.start()
    names = [f"waiter {i}" for i in range(FAILURES)]
    build.wait_for(*names)
    over = build.answer_now("over")
    assert _limited(over), over
    assert build.limits.failed.waiting(ALICE) == FAILURES
    assert over["details"] == {"retry_after": 1}, "a token is still there"
    assert "1 s" in over["message"]
    assert build.started.acquire(timeout=0) is False, "no second build started"
    build.finish()
    first = build.answers["holder"]
    assert _rejected(first)
    assert [build.answers[name] for name in names] == [first] * FAILURES
    assert build.evaluator.validate_calls == [BAD]
    assert build.limits.failed.waiting(ALICE) == 0
    for i in range(FAILURES - 1):
        assert _rejected(_submit(_bad(i))), "the request over the limit took no token"
    assert _limited(_submit(_bad(FAILURES)))


def test_retry_after_over_the_waiting_limit_is_the_time_until_a_token(held, clock):
    build = held()
    for i in range(FAILURES - 1):
        assert _rejected(_submit(_bad(i)))
    build.start()
    build.wait_for(*[f"waiter {i}" for i in range(FAILURES)])
    assert build.answer_now("over")["details"] == {"retry_after": int(COOLDOWN)}
    clock.now += 20.5
    assert build.answer_now("later")["details"] == {"retry_after": 40}
    assert _rejected(build.answer_now("kept", _bad(0))), "a kept answer needs no place"
    build.finish()
    assert len(build.evaluator.validate_calls) == FAILURES


def test_a_holder_that_ends_with_an_exception_frees_the_waiting_places(held):
    build = held(raises=WorkerLost("worker killed"))
    build.start()
    build.wait_for(*[f"waiter {i}" for i in range(FAILURES)])
    build.finish()
    lost = [a for a in build.answers.values()
            if isinstance(a, tau_admission.AdmissionUnavailable)]
    assert len(lost) == FAILURES, build.answers
    assert [a for a in build.answers.values() if a not in lost] == [
        sendtx._clause_build_rate_limited(COOLDOWN)], "each waiter goes on with its own token"
    assert len(build.evaluator.validate_calls) == FAILURES
    assert build.limits.failed.waiting(ALICE) == 0
    assert not build.limits.failed._pending


def test_one_failure_gives_one_waiting_place(held, monkeypatch):
    monkeypatch.setattr(config.settings.authority, "clause_build_failures", 1)
    build = held()
    build.start()
    build.wait_for("waiter")
    assert build.answer_now("over")["details"] == {"retry_after": int(COOLDOWN)}
    build.finish()
    assert build.answers["waiter"] == build.answers["holder"]
    assert len(build.evaluator.validate_calls) == 1


def test_a_reload_of_the_config_while_requests_wait(held, monkeypatch):
    build = held()
    build.start()
    build.wait_for(*[f"waiter {i}" for i in range(FAILURES)])
    old = build.limits
    monkeypatch.setattr(config.settings.authority, "clause_build_failures", FAILURES + 1)
    assert sendtx._clause_build_limits() is not old
    assert _rejected(build.answer_now("after the reload", _bad(0)))
    assert sendtx._clause_build_limits().failed.waiting(ALICE) == 0
    build.finish()
    first = build.answers["holder"]
    assert all(build.answers[f"waiter {i}"] == first for i in range(FAILURES))
    assert old.failed.waiting(ALICE) == 0 and not old.failed._pending


# --- the settings of the running node -----------------------------------------

def test_the_limits_follow_a_reload_of_the_config(node_clock, evaluator, monkeypatch):
    try:
        monkeypatch.setenv("TAU_CLAUSE_BUILD_FAILURES", "2")
        config.reload_settings(env="test")
        limits = sendtx._clause_build_limits()
        assert limits.tokens.clock is node_clock and limits.failed.clock is node_clock
        assert _rejected(_submit(_bad(0)))
        assert _rejected(_submit(_bad(1)))
        assert _limited(_submit(_bad(2)))
        monkeypatch.setenv("TAU_CLAUSE_BUILD_FAILURES", "4")
        config.reload_settings(env="test")
        for i in range(10, 14):
            assert _rejected(_submit(_bad(i)))
        assert _limited(_submit(_bad(14)))
    finally:
        monkeypatch.delenv("TAU_CLAUSE_BUILD_FAILURES", raising=False)
        config.reload_settings(env="test")


# --- through admission --------------------------------------------------------

def _signed_offer(rule_text):
    payload = _payload("rule_offer", fee_limit="1000")
    payload["rule_text"] = rule_text
    return json.dumps(sign_payload(payload, SECRET_KEYS[payload["sender_pubkey"]]))


def _rule(i):
    return f"always ( o5[t]:bv[24] = {{ #x00000{i} }}:bv[24] )."


def test_admission_answers_rate_limited_after_the_failed_builds(node, clock, evaluator):
    from commands import checktx

    for i in range(FAILURES):
        verdict = sendtx.queue_transaction(_signed_offer(_rule(i)), propagate=False,
                                           dry_run=True, skip_tau_eval=True)
        assert verdict["code"] == "TX_REJECTED", verdict
    answer = json.loads(checktx.execute(f"checktx {_signed_offer(_rule(FAILURES))}", None))
    assert answer["error"]["code"] == "RATE_LIMITED", answer
    assert answer["error"]["details"]["retry_after"] == int(COOLDOWN)
    assert len(evaluator.validate_calls) == FAILURES


def test_admission_answers_a_repeated_bad_clause_byte_for_byte(node, clock, evaluator):
    from commands import checktx

    tx = _signed_offer(_rule(0))
    answers = [checktx.execute(f"checktx {tx}", None) for _ in range(FAILURES + 2)]
    assert json.loads(answers[0])["error"]["code"] == "TX_REJECTED", answers[0]
    assert set(answers) == {answers[0]}
    assert len(evaluator.validate_calls) == 1


# --- the funds check comes before the build --------------------------------

O5_DECLARE_RULE = (
    "always ( (i1[t]:bv[24] > { #x0003e8 }:bv[24]) "
    "? (o5[t]:bv[24] = { #x000000 }:bv[24]) "
    ": (o5[t]:bv[24] = { #x000001 }:bv[24]) )."
)
CLAUSE_KINDS = ["rule_offer", "rule_offer_accept", "rule_change_request", "o5_declare"]


def _clause_tx(kind, fee_limit="1000"):
    """A transaction of each place that builds a clause. No clause of it builds."""
    if kind == "o5_declare":
        payload = _payload("user_tx", fee_limit=fee_limit)
        payload["operations"] = {"0": O5_DECLARE_RULE}
    else:
        payload = _payload(kind, fee_limit=fee_limit)
    return payload["sender_pubkey"], json.dumps(
        sign_payload(payload, SECRET_KEYS[payload["sender_pubkey"]]))


def _evaluate(tx):
    return sendtx.queue_transaction(tx, propagate=False, dry_run=True)


@pytest.mark.parametrize("kind", CLAUSE_KINDS)
def test_a_sender_that_cannot_pay_the_fee_gets_no_build_and_uses_no_token(
        node, clock, evaluator, monkeypatch, kind):
    sender, tx = _clause_tx(kind)
    monkeypatch.setitem(chain_state._balances, sender, BASE_FEE + CUSTOM_FEE - 1)
    verdict = _evaluate(tx)
    assert verdict["code"] == "INSUFFICIENT_FUNDS", verdict
    assert verdict["message"] == (
        f"Sender balance {BASE_FEE + CUSTOM_FEE - 1} cannot cover transfers 0 "
        f"plus estimated fee {BASE_FEE + CUSTOM_FEE}.")
    assert verdict["details"] == {"balance": BASE_FEE + CUSTOM_FEE - 1,
                                  "required": BASE_FEE + CUSTOM_FEE}
    assert evaluator.validate_calls == []
    assert sender.lower() not in sendtx._clause_build_limits().tokens

    monkeypatch.setitem(chain_state._balances, sender, BASE_FEE + CUSTOM_FEE)
    verdict = _evaluate(tx)
    assert verdict["code"] == "TX_REJECTED", verdict
    assert len(evaluator.validate_calls) == 1


@pytest.mark.parametrize("kind", CLAUSE_KINDS)
def test_a_sender_with_no_balance_on_a_network_with_no_fee_gets_the_build(
        node, clock, evaluator, monkeypatch, kind):
    def no_fee_outputs(self, inputs, *, multi, record):
        self.script["steps"].append(dict(inputs))
        return {1: str(inputs.get(1, "0")), 5: self.script["o5"]}

    monkeypatch.setattr(checktx_estimate._Session, "evaluate", no_fee_outputs)
    sender, tx = _clause_tx(kind)
    monkeypatch.setitem(chain_state._balances, sender, 0)
    verdict = _evaluate(tx)
    assert verdict["code"] == "TX_REJECTED", verdict
    assert verdict["fee_checked"] is True
    assert len(evaluator.validate_calls) == 1


@pytest.mark.parametrize("kind", CLAUSE_KINDS)
def test_a_fee_limit_below_the_fee_gets_no_build_and_uses_no_token(
        node, clock, evaluator, kind):
    sender, tx = _clause_tx(kind, fee_limit=str(BASE_FEE + CUSTOM_FEE - 1))
    verdict = _evaluate(tx)
    assert verdict["code"] == "FEE_LIMIT_TOO_LOW", verdict
    assert evaluator.validate_calls == []
    assert sender.lower() not in sendtx._clause_build_limits().tokens


@pytest.mark.parametrize("kind", CLAUSE_KINDS)
def test_an_estimate_with_a_balance_below_the_fee_gets_no_build_and_uses_no_token(
        node, clock, evaluator, monkeypatch, kind):
    sender, tx = _clause_tx(kind)
    monkeypatch.setitem(chain_state._balances, sender, BASE_FEE + CUSTOM_FEE - 1)
    verdict = sendtx.queue_transaction(tx, propagate=False, dry_run=True, estimate=True)
    assert verdict["code"] == "INSUFFICIENT_FUNDS", verdict
    assert verdict["details"] == {"balance": BASE_FEE + CUSTOM_FEE - 1,
                                  "required": BASE_FEE + CUSTOM_FEE}
    assert evaluator.validate_calls == []
    assert sender.lower() not in sendtx._clause_build_limits().tokens


# --- the answers that need no build come before the Tau steps ---------------

@pytest.mark.parametrize("kind", CLAUSE_KINDS)
def test_a_sender_in_the_cooldown_gets_rate_limited_with_no_tau_step(
        node, clock, evaluator, kind):
    script, _ = node
    sender, tx = _clause_tx(kind)
    for i in range(FAILURES):
        assert _rejected(_submit(_bad(i), sender))
    verdict = _evaluate(tx)
    assert verdict["code"] == "RATE_LIMITED", verdict
    assert verdict["details"] == {"retry_after": int(COOLDOWN)}
    assert script["built"] == 0
    assert script["steps"] == [] and script["revisions"] == []
    assert len(evaluator.validate_calls) == FAILURES


@pytest.mark.parametrize("kind", CLAUSE_KINDS)
def test_a_repeat_of_a_failed_clause_gets_its_answer_with_no_tau_step(
        node, clock, evaluator, kind):
    script, _ = node
    sender, tx = _clause_tx(kind)
    first = _evaluate(tx)
    assert first["code"] == "TX_REJECTED", first
    assert script["steps"]
    built, steps, revisions = script["built"], list(script["steps"]), list(script["revisions"])
    again = _evaluate(tx)
    assert (again["code"], again["message"]) == (first["code"], first["message"])
    assert script["built"] == built
    assert script["steps"] == steps and script["revisions"] == revisions
    assert len(evaluator.validate_calls) == 1


def test_the_early_answer_waits_for_a_build_of_the_same_clause(clock, evaluator):
    for i in range(FAILURES - 1):
        assert _rejected(_submit(_bad(i)))
    limits = sendtx._clause_build_limits()
    key = ALICE.lower()
    assert limits.failed.claim(key, sendtx._clause_digest(BAD), 0) == (None, True)
    assert limits.tokens.take_or_wait(key) == 0.0
    try:
        assert sendtx._clause_build_early_refusal(BAD, ALICE) is None
        assert _limited(sendtx._clause_build_early_refusal(_bad(99), ALICE))
    finally:
        limits.failed.release(key, sendtx._clause_digest(BAD))


def test_the_early_answer_is_the_answer_of_the_build_path(clock, evaluator):
    first = _submit(BAD)
    assert sendtx._clause_build_early_refusal(BAD, ALICE) == first
    for i in range(FAILURES - 1):
        assert _rejected(_submit(_bad(i)))
    assert sendtx._clause_build_early_refusal(_bad(99), ALICE) == _submit(_bad(99))
    assert len(evaluator.validate_calls) == FAILURES


def test_the_early_answer_adds_no_bucket(clock, evaluator):
    assert sendtx._clause_build_early_refusal(BAD, BOB) is None
    assert BOB.lower() not in sendtx._clause_build_limits().tokens
    assert evaluator.validate_calls == []


def test_a_peek_claims_nothing():
    table = RecentAnswers(2, 10.0, 4, 1000, clock=_Clock())
    assert table.peek("a", "x") == (None, False)
    assert table.claim("a", "x", 0) == (None, True)
    assert table.peek("a", "x") == (None, True)
    table.remember("a", "x", "answer", 6)
    table.release("a", "x")
    assert table.peek("a", "x") == ("answer", False)


def test_a_bucket_peek_adds_no_key():
    clock = _Clock()
    buckets = KeyedBuckets(1.0, 0.5, 4, clock=clock)
    assert buckets.seconds_until_token_if_known("a") == 0.0
    assert "a" not in buckets
    assert buckets.take_or_wait("a") == 0.0
    assert buckets.seconds_until_token_if_known("a") == 2.0


# --- a check that runs again after a change of the rules --------------------

def _queue_with_one_rule_change(monkeypatch, tx, between=lambda: None):
    """Queues `tx`. The rules in force change one time in the first check, so
    the check runs again. `between` runs at the change. Gives the verdict and
    the count of reads of the rules."""
    reads = []

    def rules_in_force(_payload):
        reads.append(None)
        if len(reads) == 2:
            between()
        return ("rules", min(len(reads), 2))

    monkeypatch.setattr(sendtx, "_rules_in_force", rules_in_force)
    return sendtx.queue_transaction(tx, propagate=False), len(reads)


def test_a_check_after_a_rule_change_builds_the_clause_again_and_gives_each_token_back(
        node, clock, monkeypatch):
    builds = sender_policy.evaluator("admission")
    sender, tx = _clause_tx("o5_declare")
    verdict, reads = _queue_with_one_rule_change(monkeypatch, tx)
    assert verdict["ok"] is True, verdict
    assert reads == 4, "two checks"
    assert db.get_mempool_entry(verdict["tx_hash"]) is not None
    assert len(builds.validate_calls) == 2
    assert builds.validate_calls[0] == builds.validate_calls[1]
    sender_policy.set_evaluator("admission", _Evaluator())
    for i in range(FAILURES):
        assert _rejected(_submit(_bad(i), sender)), "each check gave its token back"
    assert _limited(_submit(_bad(FAILURES), sender))


def test_a_failed_build_of_the_sender_between_two_checks_rate_limits_the_second_check(
        node, clock, monkeypatch):
    monkeypatch.setattr(config.settings.authority, "clause_build_failures", 1)
    builds = sender_policy.evaluator("admission")
    builds.fail_build(BAD)
    sender, tx = _clause_tx("o5_declare")
    other = []
    verdict, reads = _queue_with_one_rule_change(
        monkeypatch, tx, between=lambda: other.append(_submit(BAD, sender)))
    assert _rejected(other[0])
    assert verdict.get("code") == "RATE_LIMITED", verdict
    assert verdict["details"] == {"retry_after": int(COOLDOWN)}
    assert reads == 3, "the second check ends before the window"
    assert len(builds.validate_calls) == 2 and builds.validate_calls.count(BAD) == 1


def test_a_timeout_of_the_build_in_a_repeated_check_keeps_the_token(node, clock, monkeypatch):
    builds = sender_policy.evaluator("admission")
    sender, tx = _clause_tx("o5_declare")

    def time_out(body, *, timeout=None):
        builds.validate_calls.append(body)
        raise WorkerTimeout("build timed out")

    verdict, reads = _queue_with_one_rule_change(
        monkeypatch, tx, between=lambda: monkeypatch.setattr(builds, "validate", time_out))
    assert verdict.get("code") == "ADMISSION_UNAVAILABLE", verdict
    assert verdict["message"] == "The rules changed during admission; please resubmit."
    assert reads == 3
    assert len(builds.validate_calls) == 2
    sender_policy.set_evaluator("admission", _Evaluator())
    for i in range(FAILURES - 1):
        assert _rejected(_submit(_bad(i), sender))
    assert _limited(_submit(_bad(FAILURES), sender)), "the timeout kept its token"
