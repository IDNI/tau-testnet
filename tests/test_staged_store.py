"""A replay keeps its writes private until the complete state can commit."""

from copy import deepcopy
import pytest

import db
import tau_allocator
from tau_staging import StagedStore


def _canonical(tip):
    return dict(head_hash=tip, head_num=2, balances={tip: 17}, sequences={tip: 3},
                last_transfer_ts={tip: 9}, application_rules=tip, consensus_rules=tip,
                active_consensus_id=tip, pending_updates=[], votes=[], scheduled=[],
                archival=[])


def _commit(store, number, **overrides):
    head, sequence = store.committed_journal_head()
    args = dict(
        execution_id=f'exec-{number}', tip=f'tip-{number}', parent=f'tip-{number - 1}',
        journal_entries=[dict(seq=sequence + 1, kind='revision', phase='apply',
                              rule_text=f'rule-{number}', inputs={'i1': ['1']},
                              units=[('rule', True)], identity={'source': ['replay']},
                              prev=head, link=f'link-{number}')],
        expected_journal_seq=sequence, allocation_delta={f'key-{number}': number + 1},
        expected_epoch=store.shrink_mapping_epoch(), journal_head=f'link-{number}',
        allocator_digest=f'digest-{number}', plan_id=f'plan-{number}',
        plan_json='{}', spec_revision=number, time_point=number,
        timestamp=100 - number,
    )
    args.update(overrides)
    return store.commit_prepared_block(**args)


def _seed():
    with db._db_lock, db._db_conn:
        for table in ('tau_journal_v1', 'block_commits_v1', 'tau_shrink_ids',
                      'chain_state', 'accounts'):
            db._db_conn.execute(f'DELETE FROM {table}')
    _commit(db, 0, canonical=_canonical('old'))
    db.set_chain_state_value('full_tau_spec', 'old-spec')


def _staged():
    store = StagedStore()
    _commit(store, 1)
    _commit(store, 2)
    store.full_tau_spec = 'new-spec'
    return store


def _disk():
    with db._db_lock:
        tables = db._db_conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
        ).fetchall()
        return {name: db._db_conn.execute(f'SELECT * FROM "{name}" ORDER BY rowid').fetchall()
                for (name,) in tables}


class _Writes:
    def __init__(self, connection, fail_after=None):
        self.connection = connection
        self.fail_after = fail_after
        self.statements = []

    def __getattr__(self, name):
        return getattr(self.connection, name)

    def __enter__(self):
        self.connection.__enter__()
        return self

    def __exit__(self, *args):
        return self.connection.__exit__(*args)

    def execute(self, sql, *args):
        return self._execute(self.connection, sql, *args)

    def _execute(self, target, sql, *args):
        result = target.execute(sql, *args)
        if sql.split()[0].upper() in {'INSERT', 'UPDATE', 'DELETE', 'REPLACE'}:
            self.statements.append(sql)
            if len(self.statements) == self.fail_after:
                raise RuntimeError('swap write failed')
        return result

    def cursor(self):
        outer = self

        class Cursor:
            def __init__(self):
                self.inner = outer.connection.cursor()

            def __getattr__(self, name):
                return getattr(self.inner, name)

            def execute(self, sql, *args):
                return outer._execute(self.inner, sql, *args)

        return Cursor()


def test_swap_publishes_all_rows_in_one_transaction(temp_database):
    _seed()
    store = _staged()
    trace = []
    db._db_conn.set_trace_callback(trace.append)
    try:
        store.swap(_canonical('new'))
    finally:
        db._db_conn.set_trace_callback(None)
    assert sum(sql.startswith('BEGIN') for sql in trace) == 1
    assert trace[-1] == 'COMMIT'
    assert db.committed_journal_entries() == store.committed_journal_entries()
    assert db.lookup_shrink_id('key-0') == 1
    assert db.lookup_shrink_id('key-1') == 2
    assert db.lookup_shrink_id('key-2') == 3
    assert db.get_chain_state_value('full_tau_spec') == 'new-spec'
    assert db.get_chain_state_value('canonical_head_hash') == 'new'
    with db._db_lock:
        assert db._db_conn.execute('SELECT * FROM accounts').fetchall() == [('new', 17, 3, 9)]
    assert db.find_block_commit('exec-0') is None
    assert db.find_block_commit('exec-2') == store.latest_block_commit()


def test_each_swap_write_rolls_back_the_complete_old_state(temp_database, monkeypatch):
    _seed()
    store = _staged()
    real = db._db_conn
    writes = _Writes(real)
    with monkeypatch.context() as patch:
        patch.setattr(db, '_db_conn', writes)
        store.swap(_canonical('new'))
    assert len(writes.statements) > 10
    for step in range(1, len(writes.statements) + 1):
        _seed()
        store = _staged()
        before = _disk()
        with monkeypatch.context() as patch:
            patch.setattr(db, '_db_conn', _Writes(real, fail_after=step))
            with pytest.raises(RuntimeError, match='swap write failed'):
                store.swap(_canonical('new'))
        assert _disk() == before, f'write {step}: {writes.statements[step - 1]}'
    print(f'rollback coverage: {len(writes.statements)} write steps')


def test_without_an_owner_the_journal_and_records_stay(temp_database):
    _seed()
    before = _disk()
    store = _staged()
    store.full_tau_spec = None
    store.swap(_canonical('mock'), has_owner=False)
    after = _disk()
    for table in ('tau_journal_v1', 'block_commits_v1'):
        assert after[table] == before[table]
    assert db.get_chain_state_value('canonical_head_hash') == 'mock'
    assert db.get_chain_state_value('full_tau_spec') == 'old-spec'


@pytest.mark.parametrize('has_owner, with_delta', [(True, True), (True, False),
                                                (False, True)])
def test_a_moved_epoch_refuses_without_writes(temp_database, with_delta, has_owner):
    _seed()
    store = _staged() if with_delta else StagedStore()
    db.get_shrink_id('another-writer')
    before = _disk()
    trace = []
    db._db_conn.set_trace_callback(trace.append)
    try:
        with pytest.raises(ValueError, match='shrink mapping moved'):
            store.swap(_canonical('new'), has_owner=has_owner)
    finally:
        db._db_conn.set_trace_callback(None)
    assert not [sql for sql in trace if sql.split()[0].upper() in
                {'INSERT', 'UPDATE', 'DELETE', 'REPLACE'}]
    assert _disk() == before


def test_without_an_owner_interning_does_not_block_the_swap(temp_database):
    _seed()
    store = StagedStore()
    db.get_shrink_id('inprocess-constant')
    before = _disk()
    store.swap(_canonical('mock'), has_owner=False)
    after = _disk()
    assert db.get_chain_state_value('canonical_head_hash') == 'mock'
    for table in ('tau_journal_v1', 'block_commits_v1', 'tau_shrink_ids'):
        assert after[table] == before[table]


def test_swap_rows_match_the_database_commit_format(temp_database):
    entries = [
        dict(kind='revision', phase='apply', rule_text='rule-one',
             inputs={'z': ['last'], 'a': {'z': 2, 'a': 1}},
             identity={'z': ('last', 2), 'a': {'z': 2, 'a': 1}},
             units=[('unit-z', False), ('unit-a', True)],
             accumulate=None, target=0, outcome='ACCEPTED_CHANGED',
             result_fingerprint='fingerprint-one', prev=None, link='link-1'),
        dict(kind='revision', phase='apply', rule_text='rule-two',
             inputs={'second': '2', 'first': '1'}, identity={},
             units=[('unit-two', True)], prev='link-1', link='link-2'),
    ]
    _seed()
    with db._db_lock, db._db_conn:
        db._db_conn.execute("DELETE FROM tau_journal_v1")
        db._db_conn.execute("DELETE FROM block_commits_v1")
    for number, entry in enumerate(entries, start=1):
        _commit(db, number, journal_entries=[entry], canonical={})
    direct = _disk()
    direct_input_keys = [list(row['inputs']) for row in db.committed_journal_entries()]
    _seed()
    store = StagedStore()
    for number, entry in enumerate(entries, start=1):
        _commit(store, number, journal_entries=[entry], canonical={})
    assert [list(row['inputs']) for row in store.committed_journal_entries()] == direct_input_keys
    store.swap(_canonical('new'))
    staged = _disk()
    for table in ('tau_journal_v1', 'block_commits_v1', 'tau_shrink_ids'):
        assert staged[table] == direct[table]


def test_records_follow_replay_order_even_when_times_decrease(temp_database):
    _seed()
    store = _staged()
    _commit(store, 3, tip='tip-2')
    store.swap(_canonical('tip-2'))
    with db._db_lock:
        rows = db._db_conn.execute(
            'SELECT execution_id FROM block_commits_v1 ORDER BY rowid'
        ).fetchall()
        last = db._db_conn.execute(
            'SELECT execution_id FROM block_commits_v1 WHERE tip=? ORDER BY rowid DESC LIMIT 1',
            ('tip-2',),
        ).fetchone()
    assert rows == [('exec-1',), ('exec-2',), ('exec-3',)]
    assert last == ('exec-3',)


def test_snapshots_see_only_their_store_and_the_base_stays_pinned(temp_database):
    _seed()
    store = _staged()
    staged = tau_allocator.DbMappingSnapshot(store=store)
    committed = tau_allocator.DbMappingSnapshot()
    assert staged.lookup('key-0') == committed.lookup('key-0') == 1
    assert staged.lookup('key-2') == 3
    assert committed.lookup('key-2') is None
    assert staged.high_water == 3 and committed.high_water == 1
    assert staged.epoch != committed.epoch
    db.get_shrink_id('later')
    assert store.lookup_shrink_id('later') is None
    assert store.shrink_mapping_epoch() == staged.epoch


def test_two_staged_blocks_write_nothing_durable(temp_database):
    _seed()
    before = _disk()
    trace = []
    db._db_conn.set_trace_callback(trace.append)
    try:
        store = _staged()
        assert store.current_tip() == 'tip-2'
        assert store.committed_anchor()['journal_sequence'] == 2
    finally:
        db._db_conn.set_trace_callback(None)
    writes = [sql for sql in trace if sql.split()[0].upper() in
              {'INSERT', 'UPDATE', 'DELETE', 'REPLACE'}]
    assert writes == []
    assert _disk() == before


def test_store_and_swap_reopen_the_database(temp_database):
    _seed()
    db._db_conn.close()
    db._db_conn = None
    store = StagedStore()
    assert store.lookup_shrink_id('key-0') == 1
    _commit(store, 1)
    db._db_conn.close()
    db._db_conn = None
    store.swap(_canonical('reopened'))
    assert db.get_chain_state_value('canonical_head_hash') == 'reopened'
    assert db.lookup_shrink_id('key-1') == 2


@pytest.mark.parametrize('method', ['reconstruct_from_committed', 'build_proposal',
                                  '_commit_genesis'])
def test_each_owner_snapshot_sees_the_staged_mapping(temp_database, monkeypatch, method):
    from types import SimpleNamespace

    import chain_state
    import tau_authority
    import tau_reconstruction

    _seed()
    store = _staged()
    owner = tau_authority.AuthoritativeTauOwner(store=store, program_baseline='baseline')
    monkeypatch.setattr(store, 'committed_journal_entries', lambda: [])
    plan = SimpleNamespace(width=8)
    monkeypatch.setattr(owner, '_committed_plan', lambda *args: plan)
    monkeypatch.setattr(tau_reconstruction, 'plan_representation', lambda **kwargs: plan)
    monkeypatch.setattr(chain_state, 'get_tau_restore_plan', lambda **kwargs: [])
    real_snapshot = tau_allocator.DbMappingSnapshot
    observed = []

    class SnapshotReached(Exception):
        pass

    def snapshot(*args, **kwargs):
        observed.append(real_snapshot(*args, **kwargs).lookup('key-2'))
        raise SnapshotReached

    monkeypatch.setattr(tau_allocator, 'DbMappingSnapshot', snapshot)
    args = ('genesis',) if method == '_commit_genesis' else ()
    with pytest.raises(SnapshotReached):
        getattr(owner, method)(*args)
    assert observed == [3]


def test_empty_store_and_copies_match_store_reads(temp_database):
    _seed()
    store = StagedStore()
    assert store.current_tip() is None
    assert store.latest_block_commit() is None
    assert store.committed_journal_head() == (None, 0)
    assert store.committed_anchor(rows=False)['rows'] is None
    assert store.find_block_commit('absent') is None
    _commit(store, 1)
    rows = store.committed_journal_entries()
    rows[0]['inputs']['i1'].append('changed')
    rows[0]['identity']['source'].append('changed')
    assert store.committed_journal_entries()[0]['inputs'] == {'i1': ['1']}
    assert store.committed_journal_entries()[0]['identity'] == {'source': ['replay']}
    assert store.committed_journal_entries(limit=0) == []
    assert len(store.committed_journal_entries(limit=-1)) == 1
    assert _commit(store, 1, expected_epoch='stale')['committed'] is False
    assert len(store.committed_journal_entries()) == 1


@pytest.mark.parametrize('overrides, message', [
    ({'canonical': _canonical('unexpected')}, 'canonical rows'),
    ({'block': {}}, 'canonical rows'),
    ({'expected_journal_seq': 9}, 'journal base moved'),
    ({'expected_epoch': 'stale'}, 'shrink mapping moved'),
    ({'journal_entries': [dict(seq=9)]}, 'journal entry sequence'),
    ({'allocation_delta': {'key-0': 9}}, 'already bound'),
    ({'allocation_delta': {'other': 1}}, 'unavailable'),
    ({'allocation_delta': {'other': 0}}, 'unavailable'),
    ({'allocation_delta': {'one': 2, 'two': 2}}, 'unavailable'),
])
def test_a_failed_staged_commit_leaves_memory_unchanged(temp_database, overrides, message):
    _seed()
    store = StagedStore()
    before = deepcopy(vars(store))
    with pytest.raises(ValueError, match=message):
        _commit(store, 1, **overrides)
    assert vars(store) == before


def test_a_staged_block_extends_only_the_tip_of_the_last_record(temp_database):
    _seed()
    store = _staged()
    before = deepcopy(vars(store))
    with pytest.raises(ValueError, match='is not the tip of the last commit record'):
        _commit(store, 3, parent='tip-1')
    assert vars(store) == before
    assert _commit(store, 3, parent=None)['committed'] is True
    assert _commit(store, 4)['committed'] is True


def _anchor(head, sequence, high_water, plan_id):
    from consensus.admission_view import JournalAnchor
    return JournalAnchor(journal_head=head, journal_sequence=sequence, high_water=high_water,
                         epoch=db.shrink_mapping_epoch(), plan_id=plan_id, plan_json='{}')


def test_a_commit_returns_the_anchor_that_its_transaction_wrote(temp_database):
    _seed()
    outcome = _commit(db, 1)
    assert outcome['anchor'] == _anchor('link-1', 2, 2, 'plan-1')
    assert _commit(db, 1)['committed'] is False


def test_a_swap_returns_the_anchor_of_the_swapped_journal(temp_database):
    _seed()
    anchor = _staged().swap(_canonical('tip-2'))
    assert anchor == _anchor('link-2', 2, 3, 'plan-2')
    assert db.head_anchor('tip-2') == anchor


def test_a_swap_with_no_owner_returns_no_anchor(temp_database):
    _seed()
    store = StagedStore()
    assert store.swap(_canonical('mock'), has_owner=False) is None


def test_the_head_anchor_is_the_last_commit_record_with_the_tip_of_the_head(temp_database):
    from dataclasses import FrozenInstanceError

    _seed()
    anchor = db.head_anchor('tip-0')
    assert anchor == _anchor('link-0', 1, 1, 'plan-0')
    with pytest.raises(FrozenInstanceError):
        anchor.high_water = 0
    assert db.head_anchor('old') is None
    assert db.head_anchor('') is None
    _commit(db, 1)
    assert db.head_anchor('tip-0') is None
    assert db.head_anchor('tip-1') == _anchor('link-1', 2, 2, 'plan-1')
    with db._db_lock, db._db_conn:
        db._db_conn.execute('DELETE FROM block_commits_v1')
    assert db.head_anchor('tip-1') is None


def test_an_empty_head_has_no_anchor_also_with_an_empty_tip(temp_database):
    _seed()
    _commit(db, 1, tip='')
    db._db_conn.close()
    db._db_conn = None
    assert db.head_anchor('') is None
    assert db._db_conn is not None
    assert db.head_anchor('tip-0') is None
