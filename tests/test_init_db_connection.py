"""init_db() leaves no sqlite connection open behind it."""
import gc
import sqlite3
import warnings

import pytest

import config
import db
from errors import DatabaseError


@pytest.fixture
def fresh_db(tmp_path):
    prev_path = config.STRING_DB_PATH
    prev_conn = db._db_conn
    config.set_database_path(str(tmp_path / "init.sqlite"))
    db._db_conn = None
    yield tmp_path / "init.sqlite"
    if db._db_conn is not None:
        db._db_conn.close()
    db._db_conn = prev_conn
    config.set_database_path(prev_path)


def _unclosed_database_warnings(action):
    # A connection that an earlier test dropped must not count here.
    gc.collect()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        action()
        gc.collect()
    return [w for w in caught
            if issubclass(w.category, ResourceWarning) and "unclosed database" in str(w.message)]


def _init_db_refused():
    try:
        db.init_db()
    except DatabaseError:
        return
    pytest.fail("init_db() accepted a database that it must refuse")


def test_a_second_init_db_closes_the_first_connection(fresh_db):
    db.init_db()
    first = db._db_conn
    db.init_db()
    assert db._db_conn is not first
    with pytest.raises(sqlite3.ProgrammingError):
        first.execute("SELECT 1")


def test_two_init_db_calls_leave_no_unclosed_database(fresh_db):
    def twice():
        db.init_db()
        db.init_db()

    assert _unclosed_database_warnings(twice) == []


def test_a_refused_second_init_db_keeps_the_first_connection(fresh_db):
    db.init_db()
    first = db._db_conn
    invalid = fresh_db.with_name("invalid.sqlite")
    invalid.write_bytes(b"this is no sqlite database file " * 64)
    config.set_database_path(str(invalid))

    with pytest.raises(DatabaseError):
        db.init_db()

    assert db._db_conn is first
    assert first.execute("SELECT 1").fetchone()[0] == 1


def test_a_refused_schema_version_closes_its_connection(fresh_db):
    db.init_db()
    db._db_conn.execute("UPDATE schema_version SET version = ?", (db.SCHEMA_VERSION + 1,))
    db._db_conn.commit()
    db._db_conn.close()
    db._db_conn = None

    assert _unclosed_database_warnings(_init_db_refused) == []
    assert db._db_conn is None


def test_a_file_that_is_no_database_closes_its_connection(fresh_db):
    fresh_db.write_bytes(b"this is no sqlite database file " * 64)

    assert _unclosed_database_warnings(_init_db_refused) == []
    assert db._db_conn is None
