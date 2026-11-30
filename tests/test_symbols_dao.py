import os
import sqlite3

from symbolicator_server.symbols_dao import LOAD_CACHE_KIB, LOAD_CACHE_MEMORY_SHARE, SymbolsDao

# what SQLite gives a connection which asks for nothing
SQLITE_CACHE_KIB = -sqlite3.connect(":memory:").execute("PRAGMA cache_size").fetchone()[0]


def get_cache_kib(dao: SymbolsDao) -> int:
    """ The memory the connection may cache the database in. SQLite tells it negative when in KiB. """
    return -dao.connection.execute("PRAGMA cache_size").fetchone()[0]


def test_load_cache_is_within_the_memory_of_this_machine(tmp_path):
    memory_kib = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 1024
    with SymbolsDao.open(tmp_path / "symbols.db", load_cache=True) as dao:
        dao.setup_schema()
        cache_kib = get_cache_kib(dao)
    # more than SQLite's own, so the memory of this machine was told
    assert SQLITE_CACHE_KIB < cache_kib <= LOAD_CACHE_KIB
    assert cache_kib <= memory_kib // LOAD_CACHE_MEMORY_SHARE


def test_a_connection_has_the_cache_of_sqlite_unless_asked(tmp_path):
    with SymbolsDao.open(tmp_path / "symbols.db") as dao:
        assert get_cache_kib(dao) == SQLITE_CACHE_KIB


def test_load_cache_is_not_of_a_connection_opened_during_the_load(tmp_path):
    path = tmp_path / "symbols.db"
    with SymbolsDao.open(path, load_cache=True) as loading:
        loading.setup_schema()
        with SymbolsDao.open(path) as symbolicating:
            assert get_cache_kib(symbolicating) == SQLITE_CACHE_KIB


def test_load_cache_is_not_saved_in_the_database(tmp_path):
    path = tmp_path / "symbols.db"
    with SymbolsDao.open(path, load_cache=True) as loading:
        loading.setup_schema()
        loading.commit()
    with SymbolsDao.open(path) as symbolicating:
        assert get_cache_kib(symbolicating) == SQLITE_CACHE_KIB
