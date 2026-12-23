"""Token buckets for the RPC limiter and for limits on each key, and a table of
recent answers for each key."""
import threading
import time
from collections import OrderedDict


class TokenBucket:
    """Token bucket over an injected clock.

    The clock is a parameter because the two transports measure time
    differently: the WebSocket loop runs under trio and must use
    `trio.current_time()`, while the TCP handler is a plain thread using
    `time.monotonic()`.

    Not thread-safe: the caller holds a lock or owns the instance alone.
    """

    __slots__ = ("capacity", "refill_per_second", "_tokens", "_last")

    def __init__(self, capacity: float, refill_per_second: float, now: float):
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self._tokens = capacity
        self._last = now

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self._last)
        self._last = now
        self._tokens = min(self.capacity, self._tokens + elapsed * self.refill_per_second)

    def take(self, now: float) -> bool:
        """Consume one token. False when the caller is over budget."""
        self._refill(now)
        if self._tokens < 1.0:
            return False
        self._tokens -= 1.0
        return True

    def has_credit(self, now: float) -> bool:
        self._refill(now)
        return self._tokens > 0.0

    def charge(self, amount: float, now: float) -> None:
        """Deduct `amount`. The balance can go below zero."""
        self._refill(now)
        self._tokens -= amount

    def give(self, amount: float, now: float) -> None:
        """Add `amount`, up to the capacity."""
        self._refill(now)
        self._tokens = min(self.capacity, self._tokens + amount)

    def seconds_until_token(self, now: float) -> float:
        """Seconds until one whole token is there; 0.0 when it is there now."""
        self._refill(now)
        missing = 1.0 - self._tokens
        if missing <= 0.0:
            return 0.0
        if self.refill_per_second <= 0.0:
            return float("inf")
        return missing / self.refill_per_second


class KeyedBuckets:
    """One TokenBucket for each key, behind one lock.

    At most `max_keys` buckets stay. The key used least recently goes first.
    """

    def __init__(self, capacity: float, refill_per_second: float, max_keys: int,
                 clock=time.monotonic):
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.max_keys = max_keys
        self.clock = clock
        self._buckets: "OrderedDict[str, TokenBucket]" = OrderedDict()
        self._lock = threading.Lock()

    def _bucket(self, key: str, now: float) -> TokenBucket:
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = TokenBucket(self.capacity, self.refill_per_second, now)
            self._buckets[key] = bucket
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
        else:
            self._buckets.move_to_end(key)
        return bucket

    def admit(self, key: str) -> bool:
        """True when the bucket of `key` is above zero. Takes nothing."""
        with self._lock:
            now = self.clock()
            return self._bucket(key, now).has_credit(now)

    def charge(self, key: str, amount: float) -> None:
        with self._lock:
            now = self.clock()
            self._bucket(key, now).charge(amount, now)

    def take_or_wait(self, key: str) -> float:
        """Takes one token of `key` and returns 0.0, or takes nothing and
        returns the seconds until a token is there."""
        with self._lock:
            now = self.clock()
            bucket = self._bucket(key, now)
            if bucket.take(now):
                return 0.0
            return bucket.seconds_until_token(now)

    def give(self, key: str, amount: float = 1.0) -> None:
        with self._lock:
            now = self.clock()
            self._bucket(key, now).give(amount, now)

    def seconds_until_token(self, key: str) -> float:
        """Seconds until a token of `key` is there. Takes nothing."""
        with self._lock:
            now = self.clock()
            return self._bucket(key, now).seconds_until_token(now)

    def seconds_until_token_if_known(self, key: str) -> float:
        """As `seconds_until_token`, but 0.0 for a key with no bucket.

        Adds no bucket, so keys that only ask cannot push other keys out.
        """
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                return 0.0
            self._buckets.move_to_end(key)
            return bucket.seconds_until_token(self.clock())

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()

    def __contains__(self, key: str) -> bool:
        with self._lock:
            return key in self._buckets

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)


class WaitersFull(Exception):
    """The callers that wait for the claims of one owner are at their limit."""


class RecentAnswers:
    """The answers about the last items of each owner key, each for `ttl`
    seconds or for its own time.

    At most `per_owner` items stay for one owner and at most `max_owners`
    owners stay. The sizes of the answers stay at `max_bytes` or less in total,
    and at `owner_bytes` or less for one owner (None: no share). An owner over
    its count or its share loses its own oldest item first. Over a bound of
    the table, the owner used least recently loses its oldest item first. One
    caller at a time holds the claim of an item; the others wait for its
    answer. At most `max_waiting` callers of one owner wait at a time (None:
    no limit).
    """

    def __init__(self, per_owner: int, ttl: float, max_owners: int, max_bytes: int,
                 clock=time.monotonic, max_waiting: "int | None" = None,
                 owner_bytes: "int | None" = None):
        self.per_owner = per_owner
        self.ttl = ttl
        self.max_owners = max_owners
        self.max_bytes = max_bytes
        self.clock = clock
        self.max_waiting = max_waiting
        self.owner_bytes = owner_bytes
        self._owners: "OrderedDict[str, OrderedDict[str, tuple]]" = OrderedDict()
        self._bytes = 0
        self._owner_sizes: "dict[str, int]" = {}
        self._pending: "dict[tuple[str, str], threading.Event]" = {}
        self._waiting: "dict[str, int]" = {}
        self._lock = threading.Lock()

    def _drop(self, owner: str, item: str) -> None:
        items = self._owners[owner]
        size = items.pop(item)[1]
        self._bytes -= size
        self._owner_sizes[owner] -= size
        if not items:
            del self._owners[owner]
            del self._owner_sizes[owner]

    def _fresh(self, owner: str, item: str, now: float):
        entry = self._owners.get(owner, {}).get(item)
        if entry is None:
            return None
        if now >= entry[0]:
            self._drop(owner, item)
            return None
        self._owners.move_to_end(owner)
        return entry[2]

    def answer(self, owner: str, item: str, now: "float | None" = None):
        """The kept answer of the item at the time `now` (None: the clock), or
        None. Takes no claim."""
        with self._lock:
            return self._fresh(owner, item, self.clock() if now is None else now)

    def claim(self, owner: str, item: str, wait):
        """(answer, claimed). A kept answer comes back with claimed False.

        Else the caller gets the claim and must `release` it. While another
        caller holds the claim, this caller waits up to `wait` seconds (None:
        no limit) and looks again once. Then it goes on with no claim. Raises
        `WaitersFull`, with no wait, when `max_waiting` callers of the owner wait.
        """
        key = (owner, item)
        waited = False
        while True:
            with self._lock:
                answer = self._fresh(owner, item, self.clock())
                if answer is not None:
                    return answer, False
                event = self._pending.get(key)
                if event is None:
                    self._pending[key] = threading.Event()
                    return None, True
                if waited:
                    return None, False
                waiting = self._waiting.get(owner, 0)
                if self.max_waiting is not None and waiting >= self.max_waiting:
                    raise WaitersFull(owner)
                self._waiting[owner] = waiting + 1
            waited = True
            try:
                event.wait(wait)
            finally:
                with self._lock:
                    left = self._waiting[owner] - 1
                    if left:
                        self._waiting[owner] = left
                    else:
                        del self._waiting[owner]

    def peek(self, owner: str, item: str):
        """(answer, claimed): the kept answer or None, and True while a caller
        holds the claim of the item. Claims nothing and waits for nothing."""
        with self._lock:
            answer = self._fresh(owner, item, self.clock())
            return answer, (owner, item) in self._pending

    def release(self, owner: str, item: str) -> None:
        with self._lock:
            event = self._pending.pop((owner, item), None)
        if event is not None:
            event.set()

    def remember(self, owner: str, item: str, answer, size: int,
                 ttl: "float | None" = None, now: "float | None" = None) -> None:
        """Keep `answer` for `ttl` seconds (None: the `ttl` of the table) from
        the time `now` (None: the clock).

        An answer over `max_bytes` or over `owner_bytes` is not kept.
        """
        with self._lock:
            if now is None:
                now = self.clock()
            items = self._owners.get(owner)
            if items is not None:
                if item in items:
                    self._drop(owner, item)
                for old in [k for k, entry in items.items() if now >= entry[0]]:
                    self._drop(owner, old)
            if size > self.max_bytes or (
                    self.owner_bytes is not None and size > self.owner_bytes):
                return
            items = self._owners.setdefault(owner, OrderedDict())
            items[item] = (now + (self.ttl if ttl is None else ttl), size, answer)
            self._bytes += size
            self._owner_sizes[owner] = self._owner_sizes.get(owner, 0) + size
            self._owners.move_to_end(owner)
            while len(items) > self.per_owner or (
                    self.owner_bytes is not None
                    and self._owner_sizes[owner] > self.owner_bytes):
                self._drop(owner, next(iter(items)))
            while len(self._owners) > self.max_owners or self._bytes > self.max_bytes:
                oldest_owner = next(iter(self._owners))
                self._drop(oldest_owner, next(iter(self._owners[oldest_owner])))

    def owners(self) -> int:
        with self._lock:
            return len(self._owners)

    def items(self, owner: str) -> int:
        with self._lock:
            return len(self._owners.get(owner, ()))

    def waiting(self, owner: str) -> int:
        with self._lock:
            return self._waiting.get(owner, 0)

    def size(self, owner: "str | None" = None) -> int:
        """The sizes of the kept answers of the owner, or of all owners."""
        with self._lock:
            if owner is None:
                return self._bytes
            return self._owner_sizes.get(owner, 0)
