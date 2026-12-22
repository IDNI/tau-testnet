"""Keep replay writes in memory until one transaction publishes the state."""

from copy import deepcopy
import hashlib
import json
import time

import db


class StagedStore:
    """An empty journal over the shrink mapping at the start of a replay."""

    def __init__(self):
        if db._db_conn is None:
            db.init_db()
        with db._db_lock:
            cur = db._db_conn.cursor()
            self.base_epoch = db._mapping_epoch(cur)
            self._base_mapping = {
                key: int(id_num) for id_num, key in
                cur.execute('SELECT id, key FROM tau_shrink_ids').fetchall()
            }
        self._rows = []
        self._records = []
        self._shrink = {}
        self.full_tau_spec = None

    def get_genesis_hash(self):
        return db.get_genesis_hash()

    def get_block_by_hash(self, block_hash):
        return db.get_block_by_hash(block_hash)

    def current_tip(self):
        return self._records[-1]['tip'] if self._records else None

    def committed_journal_entries(self, limit=None):
        rows = [row for row, _ in self._rows]
        if limit is not None and int(limit) >= 0:
            rows = rows[:int(limit)]
        return deepcopy(rows)

    def committed_journal_head(self):
        if not self._rows:
            return None, 0
        row = self._rows[-1][0]
        return row['link'], row['seq']

    def latest_block_commit(self):
        return deepcopy(self._records[-1]) if self._records else None

    def find_block_commit(self, execution_id):
        for record in self._records:
            if record['execution_id'] == execution_id:
                return deepcopy(record)
        return None

    def lookup_shrink_id(self, key):
        return self._shrink.get(key, self._base_mapping.get(key))

    def get_max_shrink_id(self):
        return max((*self._base_mapping.values(), *self._shrink.values()), default=0)

    def snapshot_mapping(self):
        mapping = {**self._base_mapping, **self._shrink}
        digest = hashlib.sha256()
        for key, id_num in sorted(mapping.items(), key=lambda item: item[1]):
            digest.update(f'{id_num}\x00{key}\x00'.encode('utf-8'))
        return f'{len(mapping)}:{digest.hexdigest()[:32]}', mapping

    def shrink_mapping_epoch(self):
        return self.snapshot_mapping()[0]

    def committed_anchor(self, rows=True):
        latest = self.latest_block_commit() or {}
        head, sequence = self.committed_journal_head()
        return {
            'rows': self.committed_journal_entries() if rows else None,
            'journal_head': head, 'journal_sequence': sequence,
            'epoch': self.shrink_mapping_epoch(), 'high_water': self.get_max_shrink_id(),
            'plan_id': latest.get('plan_id'), 'plan_json': latest.get('plan_json'),
        }

    def commit_prepared_block(self, *, execution_id, tip, parent, journal_entries,
                              expected_journal_seq, allocation_delta, expected_epoch,
                              journal_head, allocator_digest, plan_id, spec_revision=None,
                              time_point=None, canonical=None, block=None, plan_json=None,
                              timestamp=None):
        if canonical or block is not None:
            raise ValueError('a staged commit cannot write canonical rows or block rows')
        existing = self.find_block_commit(execution_id)
        if existing is not None:
            return {'committed': False, 'already': existing}
        _, sequence = self.committed_journal_head()
        if sequence != int(expected_journal_seq):
            raise ValueError('journal base moved during staged replay')
        if allocation_delta and expected_epoch != self.shrink_mapping_epoch():
            raise ValueError('shrink mapping moved during staged replay')
        last_tip = self.current_tip()
        if parent is not None and last_tip is not None and last_tip != parent:
            raise ValueError(
                f"parent {parent} is not the tip of the last commit record ({last_tip})"
            )

        new_rows = []
        for entry in journal_entries:
            sequence += 1
            if entry.get('seq') is not None and int(entry['seq']) != sequence:
                raise ValueError('journal entry sequence differs from the staged sequence')
            new_rows.append(({
                'seq': sequence, 'kind': entry['kind'], 'phase': entry['phase'],
                'rule_text': entry.get('rule_text'),
                'inputs': json.loads(json.dumps(entry.get('inputs') or {}, sort_keys=True)),
                'target': entry.get('target'), 'accumulate': bool(entry.get('accumulate', True)),
                'units': [tuple(unit) for unit in (entry.get('units') or ())],
                'outcome': entry.get('outcome'),
                'result_fingerprint': entry.get('result_fingerprint'),
                'identity': deepcopy(entry.get('identity') or None),
                'prev': entry.get('prev'), 'link': entry['link'],
            }, tip))
        mapping = {**self._base_mapping, **self._shrink}
        taken = {id_num: key for key, id_num in mapping.items()}
        delta = {key: int(id_num) for key, id_num in (allocation_delta or {}).items()}
        for key, id_num in delta.items():
            if key in mapping and mapping[key] != id_num:
                raise ValueError(f'{key!r} is already bound to {mapping[key]}')
            if id_num <= 0 or (id_num in taken and taken[id_num] != key):
                raise ValueError(f'shrink id {id_num} is unavailable')
            taken[id_num] = key
        record = {
            'execution_id': execution_id, 'tip': tip, 'parent': parent,
            'journal_head': journal_head, 'allocator_digest': allocator_digest,
            'plan_id': plan_id, 'plan_json': plan_json, 'spec_revision': spec_revision,
            'time_point': time_point,
            'committed_at': int(timestamp if timestamp is not None else time.time()),
        }
        self._rows.extend(new_rows)
        self._shrink.update(delta)
        self._records.append(record)
        return {'committed': True, 'execution_id': execution_id, 'tip': tip,
                'journal_head': journal_head, 'allocator_digest': allocator_digest}

    def swap(self, canonical, *, has_owner=True):
        """Publish the replay atomically. The caller handles all work after the commit.
        Returns the anchor of the swapped journal, or None with no owner, because
        then the swap does not write the journal."""
        if db._db_conn is None:
            db.init_db()
        with db._db_lock:
            with db._db_conn:
                cur = db._db_conn.cursor()
                # The replay depends on the original mapping.
                if has_owner or self._shrink:
                    db._publish_shrink_rows(cur, {}, self.base_epoch)
                if has_owner:
                    cur.execute('DELETE FROM tau_journal_v1')
                    cur.execute('DELETE FROM block_commits_v1')
                    for row, tip in self._rows:
                        cur.execute(
                            'INSERT INTO tau_journal_v1 (seq, kind, phase, rule_text, inputs, '
                            'target, accumulate, units, outcome, result_fp, identity, prev, link, tip) '
                            'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                            (row['seq'], row['kind'], row['phase'], row['rule_text'],
                             json.dumps(row['inputs'], sort_keys=True), row['target'],
                             int(row['accumulate']), json.dumps([list(u) for u in row['units']]),
                             row['outcome'], row['result_fingerprint'],
                             json.dumps(row['identity']) if row['identity'] else None,
                             row['prev'], row['link'], tip),
                        )
                if self._shrink:
                    db._publish_shrink_rows(cur, self._shrink, self.base_epoch)
                if has_owner:
                    for record in self._records:
                        cur.execute(
                            'INSERT INTO block_commits_v1 (execution_id, tip, parent, journal_head, '
                            'allocator_digest, plan_id, plan_json, spec_revision, time_point, '
                            'committed_at) VALUES (?,?,?,?,?,?,?,?,?,?)',
                            (record['execution_id'], record['tip'], record['parent'],
                             record['journal_head'], record['allocator_digest'], record['plan_id'],
                             record['plan_json'], record['spec_revision'], record['time_point'],
                             record['committed_at']),
                        )
                if self.full_tau_spec is not None:
                    cur.execute('INSERT OR REPLACE INTO chain_state (key, value) VALUES (?, ?)',
                                ('full_tau_spec', self.full_tau_spec))
                db._write_canonical_state_rows(**canonical)
                return db._journal_anchor(cur) if has_owner else None
