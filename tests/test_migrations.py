"""Run migrations/ on PostgreSQL, from the schema that came before them (#12).

Skipped unless USERS_TEST_DATABASE_URL is set; see conftest.py.
"""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

from users.models import Base

ROOT = Path(__file__).parent.parent
BASELINE = (ROOT / "tests/fixtures/schema_before_0001.sql").read_text()

ENV_PY = """
from alembic import context
context.configure(connection=context.config.attributes["connection"])
with context.begin_transaction():
    context.run_migrations()
"""


@pytest.fixture
def new_engine(request, postgres_server):
    """Factory for engines, each on its own empty database."""
    if postgres_server is None:
        pytest.skip("USERS_TEST_DATABASE_URL is not set")
    create_database = request.getfixturevalue("postgres_database")
    engines = []

    def _create():
        engines.append(create_engine(create_database()))
        return engines[-1]

    yield _create
    for engine in engines:
        engine.dispose()


@pytest.fixture
def migrate(tmp_path):
    """Run an Alembic command (upgrade, downgrade) with the package's migrations."""
    (tmp_path / "env.py").write_text(ENV_PY)
    config = Config()
    config.set_main_option("script_location", str(tmp_path))
    config.set_main_option("path_separator", "os")
    config.set_main_option("version_locations", str(ROOT / "migrations"))

    def _run(engine, action, revision):
        with engine.begin() as conn:
            config.attributes["connection"] = conn
            getattr(command, action)(config, revision)

    return _run


@pytest.fixture
def old_engine(new_engine):
    """A database as it was before migration 0001."""
    engine = new_engine()
    with engine.begin() as conn:
        conn.exec_driver_sql(BASELINE)
    return engine


def schema_of(engine):
    """Every column, constraint and index in the users schema, as PostgreSQL has it.

    Column order is left out: a migration can only add columns at the end.
    """
    with engine.connect() as conn:
        columns = conn.execute(text("""
            SELECT table_name, column_name, data_type, character_maximum_length,
                   is_nullable, column_default
            FROM information_schema.columns WHERE table_schema = 'users'
        """)).all()
        constraints = conn.execute(text("""
            SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid)
            FROM pg_constraint WHERE connamespace = 'users'::regnamespace
        """)).all()
        indexes = conn.execute(text("""
            SELECT tablename, indexname, indexdef FROM pg_indexes WHERE schemaname = 'users'
        """)).all()
    return {
        "columns": sorted(map(tuple, columns), key=str),
        # PostgreSQL 18 also lists NOT NULL here; is_nullable covers it.
        "constraints": sorted(
            (tuple(c) for c in constraints if not c[2].startswith("NOT NULL")), key=str
        ),
        "indexes": sorted(map(tuple, indexes), key=str),
    }


def test_migrated_schema_matches_the_models(new_engine, old_engine, migrate):
    fresh = new_engine()
    with fresh.begin() as conn:
        conn.execute(text("CREATE SCHEMA users"))
    Base.metadata.create_all(fresh)

    migrate(old_engine, "upgrade", "head")

    assert schema_of(old_engine) == schema_of(fresh)


def test_downgrade_restores_the_old_schema(old_engine, migrate):
    before = schema_of(old_engine)

    migrate(old_engine, "upgrade", "head")
    upgraded = schema_of(old_engine)
    migrate(old_engine, "downgrade", "base")
    assert schema_of(old_engine) == before

    migrate(old_engine, "upgrade", "head")
    assert schema_of(old_engine) == upgraded


def test_upgrade_keeps_accounts_and_clears_reset_tokens(old_engine, migrate):
    with old_engine.begin() as conn:
        conn.execute(text("""
            INSERT INTO users.users (email, username, hashed_password, status)
            VALUES (' Mixed@Example.com', 'mixed', 'hash', 'active')
        """))
        conn.execute(text("""
            INSERT INTO users.password_reset_tokens (user_id, token, expires_at)
            SELECT id, 'plaintext', now() FROM users.users
        """))

    migrate(old_engine, "upgrade", "head")

    with old_engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT email, username, status, scope FROM users.users"
        )).all()
        tokens = conn.scalar(text("SELECT count(*) FROM users.password_reset_tokens"))
    assert [tuple(r) for r in rows] == [("mixed@example.com", "mixed", "active", "")]
    assert tokens == 0


def test_upgrade_replaces_a_unique_constraint_on_email(old_engine, migrate):
    """A schema built from raw SQL has users_email_key, not a unique index (#83)."""
    with old_engine.begin() as conn:
        conn.execute(text("DROP INDEX users.ix_users_users_email"))
        conn.execute(text(
            "ALTER TABLE users.users ADD CONSTRAINT users_email_key UNIQUE (email)"
        ))

    migrate(old_engine, "upgrade", "head")

    names = {name for _, name, _ in schema_of(old_engine)["constraints"]}
    assert "users_email_key" not in names
    assert "uq_users_scope_email" in names
