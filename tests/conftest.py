import pytest
import tempfile
import os
import uuid
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker
from users.models import Base
from users.auth import AuthConfig, configure_auth
from users.database import DatabaseConfig, configure_sync_database
from users.repository import SQLAlchemyUserRepository, RoleRepository, PermissionRepository
from users.service import UserService, RoleService, PermissionService

@pytest.fixture
def auth_config():
    """Test authentication configuration"""
    return AuthConfig(
        secret_key="test_secret_key_for_testing_12345",
        algorithm="HS256",
        access_token_expire_minutes=30
    )

@pytest.fixture
def auth_manager(auth_config):
    """Configured auth manager for testing"""
    return configure_auth(auth_config)

def _sqlite_engine(database_url, schema_path):
    """Build a SQLite engine that can satisfy the models' `users` schema.

    The models declare schema='users' for PostgreSQL. SQLite has no schemas, but
    an ATTACHed database serves the same qualified-name role, so every pooled
    connection attaches one under the name `users`.

    SQLite also ignores foreign keys unless told otherwise, which hid #21: a
    delete that PostgreSQL rejects went through here. Enforce them.
    """
    engine = create_engine(database_url, echo=False)

    @event.listens_for(engine, "connect")
    def _attach_users_schema(dbapi_connection, _connection_record):
        dbapi_connection.execute(f"ATTACH DATABASE '{schema_path}' AS users")
        dbapi_connection.execute("PRAGMA foreign_keys = ON")

    return engine

@pytest.fixture(scope="session")
def postgres_server():
    """URL of a PostgreSQL server to test on, or None to use SQLite (#12).

    Set USERS_TEST_DATABASE_URL to a server whose user can CREATE DATABASE.
    The database it names is only connected to, never changed: tests run in
    throwaway databases made by postgres_database().
    """
    url = os.environ.get("USERS_TEST_DATABASE_URL")
    return make_url(url) if url else None

@pytest.fixture(scope="session")
def postgres_database(postgres_server):
    """Factory for empty throwaway databases, dropped when the session ends."""
    admin = create_engine(postgres_server, isolation_level="AUTOCOMMIT")
    created = []

    def _create():
        name = f"users_test_{uuid.uuid4().hex}"
        with admin.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{name}"'))
        created.append(name)
        return postgres_server.set(database=name)

    yield _create

    with admin.connect() as conn:
        for name in created:
            conn.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
    admin.dispose()

@pytest.fixture(scope="session")
def postgres_engine(postgres_database):
    """One PostgreSQL database, shared by the session. test_db() fills it."""
    engine = create_engine(
        postgres_database(), connect_args={"options": "-c lock_timeout=10s"}
    )
    yield engine
    engine.dispose()

@pytest.fixture
def test_db(request, postgres_server):
    """An empty database for one test: PostgreSQL if configured, else SQLite"""
    if postgres_server is not None:
        engine = request.getfixturevalue("postgres_engine")
        # Rebuilt each time, not just emptied: some tests drop tables.
        with engine.begin() as conn:
            conn.execute(text("DROP SCHEMA IF EXISTS users CASCADE"))
            conn.execute(text("CREATE SCHEMA users"))
            Base.metadata.create_all(bind=conn)
        yield sessionmaker(autocommit=False, autoflush=False, bind=engine)
        return

    # Create temporary file
    db_fd, db_path = tempfile.mkstemp(suffix='.db')
    schema_fd, schema_path = tempfile.mkstemp(suffix='.users.db')
    database_url = f"sqlite:///{db_path}"

    # Create engine and tables
    engine = _sqlite_engine(database_url, schema_path)
    Base.metadata.create_all(bind=engine)

    # Create session factory
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

    yield SessionLocal

    # Cleanup
    engine.dispose()
    os.close(db_fd)
    os.unlink(db_path)
    os.close(schema_fd)
    os.unlink(schema_path)

@pytest.fixture
def db_session(test_db):
    """Database session for testing"""
    session = test_db()
    try:
        yield session
    finally:
        session.close()

@pytest.fixture
def user_repository(db_session):
    """User repository for testing"""
    return SQLAlchemyUserRepository(db_session)

@pytest.fixture
def role_repository(db_session):
    """Role repository for testing"""
    return RoleRepository(db_session)

@pytest.fixture
def permission_repository(db_session):
    """Permission repository for testing"""
    return PermissionRepository(db_session)

@pytest.fixture
def user_service(user_repository, role_repository, permission_repository):
    """User service for testing"""
    return UserService(user_repository, role_repository, permission_repository)

@pytest.fixture
def role_service(role_repository):
    """Role service for testing"""
    return RoleService(role_repository)

@pytest.fixture
def permission_service(permission_repository):
    """Permission service for testing"""
    return PermissionService(permission_repository)

@pytest.fixture
def sample_user_data():
    """Sample user data for testing"""
    from users.models import UserCreate
    return UserCreate(
        email="test@example.com",
        username="testuser",
        password="test_password_123",
        first_name="Test",
        last_name="User"
    )

@pytest.fixture
def sample_role_data():
    """Sample role data for testing"""
    return {
        "name": "test_role",
        "description": "Test role for testing",
        "permissions": []
    }

@pytest.fixture
def sample_permission_data():
    """Sample permission data for testing"""
    return {
        "name": "test:read",
        "resource": "test",
        "action": "read",
        "description": "Test permission for reading"
    }

@pytest.fixture(autouse=True)
def setup_auth_for_tests(auth_manager):
    """Automatically setup auth manager for all tests"""
    # This ensures the global auth manager is configured for dependency injection
    pass

@pytest.fixture
def create_test_user(user_service, auth_manager):
    """Helper fixture to create a test user"""
    async def _create_user(email="test@example.com", password="test_password_123", **kwargs):
        from users.models import UserCreate
        user_data = UserCreate(
            email=email,
            password=password,
            **kwargs
        )
        return await user_service.create_user(user_data, trusted=True)

    return _create_user

@pytest.fixture
def create_test_role(role_service):
    """Helper fixture to create a test role"""
    async def _create_role(name="test_role", description=None, permissions=None):
        return await role_service.create_role(name, description, permissions or [])

    return _create_role

@pytest.fixture
def create_test_permission(permission_service):
    """Helper fixture to create a test permission"""
    async def _create_permission(name="test:read", resource="test", action="read", description=None):
        return await permission_service.create_permission(name, resource, action, description)

    return _create_permission

# Async test utilities
@pytest.fixture
def event_loop():
    """Create an instance of the default event loop for the test session."""
    import asyncio
    loop = asyncio.get_event_loop_policy().new_event_loop()
    yield loop
    loop.close()

# Database configuration for integration tests
@pytest.fixture
def db_config():
    """Database configuration for testing"""
    db_fd, db_path = tempfile.mkstemp(suffix='.db')
    database_url = f"sqlite:///{db_path}"

    config = DatabaseConfig(database_url, echo=False)

    yield config

    # Cleanup
    os.close(db_fd)
    os.unlink(db_path)

@pytest.fixture
def db_manager(db_config):
    """Database manager for testing"""
    manager = configure_sync_database(db_config)
    manager.create_tables()

    yield manager

# Test data factories
class UserFactory:
    @staticmethod
    def create_user_data(**overrides):
        from users.models import UserCreate
        defaults = {
            "email": "test@example.com",
            "password": "test_password_123",
            "username": "testuser",
            "first_name": "Test",
            "last_name": "User"
        }
        # Distinct emails should give distinct users, so derive the username
        # from the email unless one is passed
        if "email" in overrides and "username" not in overrides:
            defaults["username"] = overrides["email"].split("@")[0]
        defaults.update(overrides)
        return UserCreate(**defaults)

    @staticmethod
    def create_multiple_users(count=3):
        users = []
        for i in range(count):
            users.append(UserFactory.create_user_data(
                email=f"test{i}@example.com",
                username=f"testuser{i}"
            ))
        return users

class RoleFactory:
    @staticmethod
    def create_role_data(**overrides):
        defaults = {
            "name": "test_role",
            "description": "Test role",
            "permissions": []
        }
        defaults.update(overrides)
        return defaults

class PermissionFactory:
    @staticmethod
    def create_permission_data(**overrides):
        defaults = {
            "name": "test:read",
            "resource": "test",
            "action": "read",
            "description": "Test permission"
        }
        defaults.update(overrides)
        return defaults

@pytest.fixture
def user_factory():
    return UserFactory

@pytest.fixture
def role_factory():
    return RoleFactory

@pytest.fixture
def permission_factory():
    return PermissionFactory