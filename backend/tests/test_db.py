"""The schema version, refusing data from servers before 0.1.4, and the database threads."""

import asyncio
import sqlite3
import threading

import pytest
from fastapi.testclient import TestClient

from syncryption_server.__main__ import main
from syncryption_server.app import create_app
from syncryption_server.db import (
    BASE_VERSION,
    MIGRATIONS,
    OLD_DATA_MESSAGE,
    READERS,
    SCHEMA_VERSION,
    Database,
    OldDataError,
    check_file,
)
from syncryption_server.state import Notifier
from tests.helpers import SECRET, Device


def old_database(path, version: int = 4) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE memberships (vault_id TEXT, device_id TEXT)")
    conn.execute(f"PRAGMA user_version = {version}")
    conn.commit()
    conn.close()


def test_a_new_database_gets_the_schema(tmp_path):
    db = Database(tmp_path / "meta.db")
    db.migrate()
    assert db.one("PRAGMA user_version")[0] == SCHEMA_VERSION
    tables = {r[0] for r in db.all("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "devices" in tables and "memberships" not in tables
    db.migrate()  # again: nothing to do
    db.close()


@pytest.mark.parametrize("version", [0, 1, 4])
def test_old_data_is_refused(tmp_path, version):
    old_database(tmp_path / "meta.db", version)
    db = Database(tmp_path / "meta.db")
    with pytest.raises(OldDataError, match="predates server 0.1.4"):
        db.migrate()
    db.close()


def test_the_server_refuses_to_start_with_old_data(settings, caplog):
    old_database(settings.db_path)
    with pytest.raises(OldDataError), TestClient(create_app(settings)):
        pass
    assert OLD_DATA_MESSAGE in caplog.text


def test_data_survives_a_restart(settings, clock):
    with TestClient(create_app(settings, clock=clock)) as c:
        d = Device(c, "alice")
        d.login(SECRET)
        d.create_vault()
    with TestClient(create_app(settings, clock=clock)) as c:
        d.client = c
        assert d.login()["vaultId"] == d.vault_id


def test_check_data_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SHARED_SECRET", "x" * 16)
    monkeypatch.setenv("ADMIN_TOKEN", "a" * 32)
    monkeypatch.setenv("BEHIND_PROXY", "TRUE")
    monkeypatch.setenv("SYNCRYPTION_DATA_DIR", str(tmp_path))
    assert main(["check-data"]) == 0  # no database yet
    assert not (tmp_path / "meta.db").exists()
    db = Database(tmp_path / "meta.db")
    db.migrate()
    db.close()
    assert main(["check-data"]) == 0
    (tmp_path / "meta.db").unlink()
    old_database(tmp_path / "meta.db")
    assert main(["check-data"]) == 1
    assert "Delete ./data (or the S3 data)" in capsys.readouterr().err


def schema_5_database(path) -> None:
    """A schema 5 database (server 0.1.4): no `revisions.epoch`, with a few revisions."""
    db = Database(path)
    db.migrate()
    db.conn.execute("ALTER TABLE devices DROP COLUMN remote_only")
    db.conn.execute("ALTER TABLE devices DROP COLUMN locked")
    db.conn.execute("ALTER TABLE devices DROP COLUMN meta")
    db.conn.execute("ALTER TABLE vaults DROP COLUMN remote_only_grace")
    db.conn.execute("ALTER TABLE vaults DROP COLUMN blob_bytes")
    db.conn.execute("ALTER TABLE vaults DROP COLUMN blob_quota")
    db.conn.execute("DROP INDEX revisions_file_epoch")
    db.conn.execute("ALTER TABLE revisions DROP COLUMN epoch")
    for table in ("storage_samples", "billing_vaults", "billing_rates"):
        db.conn.execute(f"DROP TABLE {table}")
    db.conn.execute("PRAGMA foreign_keys = OFF")
    metas = [b"\x01\x00\x00\x00\x01ct", b"\x01\x00\x00\x00\x03ct", b"\x01\x00\x01\x00\x00", b"x"]
    for rev, meta in enumerate(metas, start=1):
        db.conn.execute(
            "INSERT INTO revisions (vault_id, rev, file_id, parent_rev, deleted, meta, size, "
            "device_id, created_at) VALUES ('v', ?, 'f', NULL, 0, ?, 1, 'd', 0)",
            (rev, meta),
        )
    db.conn.execute("INSERT INTO vaults (id, user_id, name, created_at) VALUES ('v', 'u', 'V', 0)")
    db.conn.execute("INSERT INTO blobs VALUES ('v', 'a', 100, 0), ('v', 'b', 23, 0)")
    db.conn.execute("PRAGMA user_version = 5")
    db.close()


def test_schema_5_migrates_to_14_with_epochs_remote_only_quotas_meta_and_billing(tmp_path):
    schema_5_database(tmp_path / "meta.db")
    db = Database(tmp_path / "meta.db")
    db.migrate()
    assert db.one("PRAGMA user_version")[0] == SCHEMA_VERSION == 14
    assert BASE_VERSION + len(MIGRATIONS) == SCHEMA_VERSION
    epochs = [r[0] for r in db.all("SELECT epoch FROM revisions ORDER BY rev")]
    assert epochs == [1, 3, 65536, 1]  # a header that can't be read keeps the default
    indexes = {r[0] for r in db.all("SELECT name FROM sqlite_master WHERE type = 'index'")}
    assert "revisions_file_epoch" in indexes
    assert {"remote_only", "locked", "meta"} <= {r[1] for r in db.all("PRAGMA table_info(devices)")}
    assert "remote_only_grace" in {r[1] for r in db.all("PRAGMA table_info(vaults)")}
    # The stored bytes are counted from the blobs; no quota.
    assert tuple(db.one("SELECT blob_bytes, blob_quota FROM vaults WHERE id = 'v'")) == (123, None)
    tables = {r[0] for r in db.all("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"storage_samples", "billing_vaults", "billing_rates"} <= tables
    rate_columns = {r[1] for r in db.all("PRAGMA table_info(billing_rates)")}
    assert {"s3_tier1_1k", "s3_tier2_10k"} <= rate_columns
    assert "s3_tier2_1k" not in rate_columns
    db.close()


def test_schema_5_data_is_accepted_and_migrated_on_start(settings, clock):
    schema_5_database(settings.db_path)
    check_file(settings.db_path)  # the entrypoint's check accepts it
    with TestClient(create_app(settings, clock=clock)):
        pass
    db = Database(settings.db_path)
    assert db.one("PRAGMA user_version")[0] == SCHEMA_VERSION
    db.close()


async def test_queries_on_the_event_loop_thread_are_refused(tmp_path):
    db = Database(tmp_path / "meta.db")
    try:
        with pytest.raises(RuntimeError, match="event loop thread"):
            db.one("SELECT 1")
        assert await db.run(lambda: db.one("SELECT 1")[0]) == 1
    finally:
        await asyncio.to_thread(db.close)


async def test_the_loop_runs_while_a_query_does(tmp_path):
    db = Database(tmp_path / "meta.db")
    ticks = 0

    async def ticker() -> None:
        nonlocal ticks
        while True:
            ticks += 1
            await asyncio.sleep(0.001)

    slow = (
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000000) "
        "SELECT COUNT(*) FROM n"
    )
    task = asyncio.create_task(ticker())
    try:
        await asyncio.sleep(0)
        start = ticks
        assert await db.run(lambda: db.one(slow)[0]) == 3000000
        assert ticks - start > 5
    finally:
        task.cancel()
        await asyncio.to_thread(db.close)


async def test_run_keeps_order_and_raises(tmp_path):
    db = Database(tmp_path / "meta.db")
    order: list[int] = []
    try:
        await asyncio.gather(*(db.run(lambda i=i: order.append(i)) for i in range(20)))
        assert order == list(range(20))
        with pytest.raises(sqlite3.OperationalError):
            await db.run(lambda: db.one("SELECT * FROM missing"))
    finally:
        await asyncio.to_thread(db.close)


async def test_a_notify_during_the_check_is_not_lost():
    notifier = Notifier()
    checks = 0

    async def changed() -> bool:
        nonlocal checks
        checks += 1
        if checks == 1:
            # Lands after the check has looked, before the waiter sleeps.
            await notifier.notify("v")
            return False
        return True

    moved = await asyncio.wait_for(notifier.wait("v", "d", changed, 10), timeout=2)
    assert moved


async def test_reads_run_beside_the_writer_and_each_other(tmp_path):
    db = Database(tmp_path / "meta.db")
    await db.run(db.migrate)
    inside = threading.Barrier(READERS + 1, timeout=5)

    def wait_for_all() -> int:
        inside.wait()  # passes only once every reader and the writer are in at once
        return db.one("SELECT COUNT(*) FROM users")[0]

    try:
        counts = await asyncio.gather(
            *(db.read(wait_for_all) for _ in range(READERS)), db.run(wait_for_all)
        )
        assert counts == [0] * (READERS + 1)
    finally:
        await asyncio.to_thread(db.close)


async def test_reads_see_committed_writes_and_refuse_to_write(tmp_path):
    db = Database(tmp_path / "meta.db")
    await db.run(db.migrate)

    def add() -> None:
        with db.transaction() as conn:
            conn.execute("INSERT INTO users (id, username, created_at) VALUES ('u', 'a', 0)")

    try:
        await db.run(add)
        assert await db.read(lambda: db.one("SELECT username FROM users")[0]) == "a"
        with pytest.raises(RuntimeError, match="Database.read"):
            await db.read(add)
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            await db.read(lambda: db.conn.execute("DELETE FROM users"))
    finally:
        await asyncio.to_thread(db.close)


def test_a_schema_12_database_with_one_request_rate_gets_the_two_tiers(tmp_path):
    """Server 0.1.47 took schema 12 with one rate for all S3 requests."""
    db = Database(tmp_path / "meta.db")
    db.migrate()
    db.conn.execute("ALTER TABLE billing_rates DROP COLUMN s3_tier1_1k")
    db.conn.execute("ALTER TABLE billing_rates DROP COLUMN s3_tier2_10k")
    db.conn.execute("ALTER TABLE billing_rates ADD COLUMN s3_1k_requests REAL NOT NULL DEFAULT 0")
    db.conn.execute(
        "INSERT INTO billing_rates (since, transfer_gb, local_gb_month, s3_gb_month, "
        "s3_1k_requests) VALUES (1, 0.09, 0.08, 0.023, 0.006)"
    )
    db.conn.execute("PRAGMA user_version = 12")
    db.migrate()
    assert db.one("PRAGMA user_version")[0] == SCHEMA_VERSION
    row = db.one("SELECT * FROM billing_rates")
    assert (row["s3_tier1_1k"], row["s3_tier2_10k"]) == (0.006, 0.004)
    assert "s3_1k_requests" not in row.keys()  # noqa: SIM118 (a Row is a sequence)
    db.close()


def test_a_schema_13_tier_2_rate_per_1000_becomes_per_10000(tmp_path):
    db = Database(tmp_path / "meta.db")
    db.migrate()
    db.conn.execute("ALTER TABLE billing_rates DROP COLUMN s3_tier2_10k")
    db.conn.execute("ALTER TABLE billing_rates ADD COLUMN s3_tier2_1k REAL NOT NULL DEFAULT 0")
    db.conn.execute(
        "INSERT INTO billing_rates (since, transfer_gb, local_gb_month, s3_gb_month, "
        "s3_tier1_1k, s3_tier2_1k) VALUES (1, 0.09, 0.08, 0.023, 0.005, 0.0005)"
    )
    db.conn.execute("PRAGMA user_version = 13")
    db.migrate()
    row = db.one("SELECT * FROM billing_rates")
    assert row["s3_tier2_10k"] == pytest.approx(0.005)
    assert "s3_tier2_1k" not in row.keys()  # noqa: SIM118 (a Row is a sequence)
    db.close()
