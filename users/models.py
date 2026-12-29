from datetime import datetime
from typing import Optional, List, Annotated, Literal
from enum import Enum
from pydantic import BaseModel, EmailStr, Field, BeforeValidator, PrivateAttr
from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text, ForeignKey, Table, UniqueConstraint, event, inspect
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
from .scope import DEFAULT_SCOPE, SCOPE_MAX_LENGTH

# Default Base - can be overridden by configure_base()
Base = declarative_base()

def configure_base(custom_base=None):
    """Configure the SQLAlchemy Base class for the users package.

    Args:
        custom_base: Custom SQLAlchemy declarative base. If None, uses default.
    """
    global Base
    if custom_base is not None:
        Base = custom_base

def normalize_email(email):
    """Canonicalise an email address for storage and lookup.

    Domains are case-insensitive per RFC 5321, and while the local part is
    formally case-sensitive, no mail provider in practice treats
    User@example.com and user@example.com as different mailboxes. Without a
    single canonical form the same person can hold two accounts, and a password
    reset silently misses an account whose stored address differs only in case.

    Non-string input is passed through untouched for Pydantic to reject.
    """
    if isinstance(email, str):
        return email.strip().lower()
    return email

# Email fields normalize before validation, so every schema that carries an
# address - and therefore every route - agrees on one canonical form.
NormalizedEmail = Annotated[EmailStr, BeforeValidator(normalize_email)]
OptionalNormalizedEmail = Annotated[Optional[EmailStr], BeforeValidator(normalize_email)]
NormalizedEmailStr = Annotated[str, BeforeValidator(normalize_email)]

def known_time_zone(value):
    """An IANA time zone name the server can resolve, else None (#96).

    For display only, so a zone the server doesn't know (a typo, a name newer
    than its tz database, Python 3.8 without zoneinfo) is dropped, not refused:
    the email then gives the date in UTC, as it did before.
    """
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 64:
        return None
    try:
        from zoneinfo import ZoneInfo
        ZoneInfo(value)
    except Exception:
        return None
    return value

TimeZoneName = Annotated[Optional[str], BeforeValidator(known_time_zone)]

# A scope named in a request body (#70). None means "not given": the request's
# scope or the default applies. See users.scope.
OptionalScope = Annotated[Optional[str], Field(max_length=SCOPE_MAX_LENGTH)]

class UserStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    SUSPENDED = "suspended"
    PENDING = "pending"

class EmailChangeTokenPurpose(str, Enum):
    """What an email-change token lets its holder do (#41).

    CONFIRM goes to the new address and applies the change. CANCEL goes to the
    old address while the change is pending. REVERT goes to the old address once
    the change is applied, and puts the old address back.
    """
    CONFIRM = "confirm"
    CANCEL = "cancel"
    REVERT = "revert"

class AccountDeletionTokenPurpose(str, Enum):
    """What an account-deletion token lets its holder do (#29).

    CONFIRM and KEEP are sent when deletion is requested: confirm it, or cancel
    it and keep the account. RESTORE is sent once it's confirmed, and cancels it
    any time before the purge.
    """
    CONFIRM = "confirm"
    KEEP = "keep"
    RESTORE = "restore"

class Permission(str, Enum):
    READ = "read"
    WRITE = "write"
    DELETE = "delete"
    ADMIN = "admin"

# Association table for user roles (many-to-many)
user_roles = Table(
    'user_roles',
    Base.metadata,
    Column('user_id', Integer, ForeignKey('users.users.id'), primary_key=True),
    Column('role_id', Integer, ForeignKey('users.roles.id'), primary_key=True),
    schema='users'
)

# Association table for role permissions (many-to-many)
role_permissions = Table(
    'role_permissions',
    Base.metadata,
    Column('role_id', Integer, ForeignKey('users.roles.id'), primary_key=True),
    Column('permission_id', Integer, ForeignKey('users.permissions.id'), primary_key=True),
    schema='users'
)

class User(Base):
    __tablename__ = "users"
    # Email and username are unique within a scope, not across them (#70)
    __table_args__ = (
        UniqueConstraint('scope', 'email', name='uq_users_scope_email'),
        UniqueConstraint('scope', 'username', name='uq_users_scope_username'),
        {'schema': 'users'},
    )

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), index=True, nullable=False)
    username = Column(String(100), index=True, nullable=True)
    hashed_password = Column(String(255), nullable=False)
    first_name = Column(String(100), nullable=True)
    last_name = Column(String(100), nullable=True)
    status = Column(String(20), default=UserStatus.PENDING)
    is_superuser = Column(Boolean, default=False)
    is_verified = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_login = Column(DateTime, nullable=True)
    user_metadata = Column(Text, nullable=True)  # JSON field for additional data
    # Set while status is suspended (#48), cleared when the account leaves it
    suspension_reason = Column(Text, nullable=True)
    suspended_at = Column(DateTime, nullable=True)
    # The status the account had when it was suspended, so reactivating puts it
    # back there instead of always making it active (#75)
    status_before_suspension = Column(String(20), nullable=True)
    # The set of accounts this one belongs to (#70). "" for apps without scopes.
    scope = Column(
        String(SCOPE_MAX_LENGTH), nullable=False, default=DEFAULT_SCOPE, server_default=DEFAULT_SCOPE
    )
    # Access tokens carry the version they were issued at and stop working when
    # it moves on (#7). The listeners below move it.
    token_version = Column(Integer, nullable=False, default=0, server_default="0")

    roles = relationship("Role", secondary=user_roles, back_populates="users")

# Revoking access tokens (#7). Done on the model, not in the repository, so an app
# that sets hashed_password or status on a User itself revokes them too. A bulk
# Query.update() or raw SQL goes around these and must move token_version itself.

def _revoke_access_tokens(user: User) -> None:
    # Added up by the database, so two changes at once can't end on one version
    user.token_version = User.token_version + 1

@event.listens_for(User.hashed_password, "set", active_history=True)
def _password_changed(user, value, old_value, initiator):
    if inspect(user).persistent and value != old_value:
        _revoke_access_tokens(user)

@event.listens_for(User.status, "set", active_history=True)
def _status_changed(user, value, old_value, initiator):
    """Tokens from before a suspension or deactivation don't come back with the account.

    Moved on the way back, not on the way out: until then the status check
    refuses the token, and tells the user why (#61).
    """
    if (
        inspect(user).persistent
        and value == UserStatus.ACTIVE.value
        and old_value in (UserStatus.SUSPENDED.value, UserStatus.INACTIVE.value)
    ):
        _revoke_access_tokens(user)

class Role(Base):
    __tablename__ = "roles"
    __table_args__ = {'schema': 'users'}

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, index=True, nullable=False)
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    users = relationship("User", secondary=user_roles, back_populates="roles")
    permissions = relationship("PermissionModel", secondary=role_permissions, back_populates="roles")

class PermissionModel(Base):
    __tablename__ = "permissions"
    __table_args__ = {'schema': 'users'}

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, index=True, nullable=False)
    resource = Column(String(100), nullable=False)  # e.g., "users", "posts", "comments"
    action = Column(String(50), nullable=False)     # e.g., "read", "write", "delete"
    description = Column(Text, nullable=True)

    roles = relationship("Role", secondary=role_permissions, back_populates="permissions")

class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"
    __table_args__ = {'schema': 'users'}

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey('users.users.id'), nullable=False)
    # SHA-256 digest of the token, never the token itself. See users.verification.
    token = Column(String(255), unique=True, index=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User")

class EmailVerificationToken(Base):
    __tablename__ = "email_verification_tokens"
    __table_args__ = {'schema': 'users'}

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey('users.users.id'), nullable=False)
    # SHA-256 digest of the token, never the token itself. See users.verification.
    token = Column(String(255), unique=True, index=True, nullable=False)
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User")

class EmailChangeToken(Base):
    """A pending or recently applied email change, and the token that acts on it.

    Kept apart from EmailVerificationToken so that a change token can never be
    redeemed through /verify-email. Both addresses are stored on every row:
    confirm needs the new one, revert needs the old one.
    """
    __tablename__ = "email_change_tokens"
    __table_args__ = {'schema': 'users'}

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey('users.users.id'), nullable=False)
    # SHA-256 digest of the token, never the token itself. See users.verification.
    token = Column(String(255), unique=True, index=True, nullable=False)
    purpose = Column(String(20), nullable=False)  # an EmailChangeTokenPurpose value
    old_email = Column(String(255), nullable=False)
    new_email = Column(String(255), nullable=False)
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, default=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User")

class AccountDeletion(Base):
    """A user's own request to delete their account, until it's purged (#29).

    One row per account. The account is inactive while the row exists.
    purge_at is stored, not computed, so changing the configured periods later
    doesn't move a request already made.

    Neither this table nor its tokens are reachable from User, and both
    reference their parent with ON DELETE CASCADE. So an app that never turns
    self-delete on never reads them, and doesn't need migration 0005.
    """
    __tablename__ = "account_deletions"
    __table_args__ = {'schema': 'users'}

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(
        Integer, ForeignKey('users.users.id', ondelete='CASCADE'),
        unique=True, nullable=False
    )
    requested_at = Column(DateTime, nullable=False)
    confirmed_at = Column(DateTime, nullable=True)
    purge_at = Column(DateTime, index=True, nullable=False)

class AccountDeletionToken(Base):
    """A confirm, keep or restore link for an account deletion (#29)."""
    __tablename__ = "account_deletion_tokens"
    __table_args__ = {'schema': 'users'}

    id = Column(Integer, primary_key=True, index=True)
    deletion_id = Column(
        Integer, ForeignKey('users.account_deletions.id', ondelete='CASCADE'),
        nullable=False
    )
    # SHA-256 digest of the token, never the token itself. See users.verification.
    token = Column(String(255), unique=True, index=True, nullable=False)
    purpose = Column(String(20), nullable=False)  # an AccountDeletionTokenPurpose value
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class RateLimitAction(str, Enum):
    """What is counted per account (#6)."""
    LOGIN = "login"
    PASSWORD_RESET_EMAIL = "password_reset_email"
    VERIFICATION_EMAIL = "verification_email"

class RateLimit(Base):
    """Recent attempts at one action on one account (#6).

    Its own table, not columns on User, so a failed login doesn't change the
    account's updated_at, and an app that turns the limits off never reads it.
    """
    __tablename__ = "rate_limits"
    __table_args__ = {'schema': 'users'}

    user_id = Column(
        Integer, ForeignKey('users.users.id', ondelete='CASCADE'), primary_key=True,
        autoincrement=False
    )
    action = Column(String(50), primary_key=True)  # a RateLimitAction value
    window_started_at = Column(DateTime, nullable=False)
    count = Column(Integer, nullable=False)
    last_at = Column(DateTime, nullable=False)
    # Set when the limit is reached
    blocked_until = Column(DateTime, nullable=True)

# Pydantic schemas for API
class UserBase(BaseModel):
    email: NormalizedEmail
    scope: str = Field(DEFAULT_SCOPE, max_length=SCOPE_MAX_LENGTH)
    username: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    status: UserStatus = UserStatus.PENDING
    is_superuser: bool = False

class UserCreate(UserBase):
    password: str = Field(..., min_length=8)
    roles: Optional[List[str]] = []

class UserRegister(BaseModel):
    """Payload for public self-service registration.

    Deliberately excludes status, is_superuser and roles: those are attacker
    controlled on a public endpoint. Use UserCreate for admin or programmatic
    creation where those fields are meant to be settable.
    """
    email: NormalizedEmail
    username: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    password: str = Field(..., min_length=8)
    scope: OptionalScope = None

    def to_user_create(self, scope: Optional[str] = None) -> "UserCreate":
        """Convert to a UserCreate with privileged fields forced to defaults.

        scope overrides the body's, e.g. with the scope resolved for the request.
        """
        if scope is None:
            scope = self.scope if self.scope is not None else DEFAULT_SCOPE
        return UserCreate(
            email=self.email,
            scope=scope,
            username=self.username,
            first_name=self.first_name,
            last_name=self.last_name,
            password=self.password,
            status=UserStatus.PENDING,
            is_superuser=False,
            roles=[]
        )

class UserSelfUpdate(BaseModel):
    """Fields a user is allowed to change on their own account.

    Deliberately excludes status, is_superuser, is_verified and roles, so that
    the self-service endpoint cannot be used for privilege escalation.
    """
    email: OptionalNormalizedEmail = None
    username: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None

class UserUpdate(BaseModel):
    email: OptionalNormalizedEmail = None
    username: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    status: Optional[UserStatus] = None
    is_superuser: Optional[bool] = None
    roles: Optional[List[str]] = None

class UserResponse(UserBase):
    id: int
    is_verified: bool
    created_at: datetime
    updated_at: datetime
    last_login: Optional[datetime] = None
    suspension_reason: Optional[str] = None
    suspended_at: Optional[datetime] = None
    status_before_suspension: Optional[str] = None
    roles: List[str] = []
    # For checking a token against the account (#7). Private, so that no API
    # response includes it.
    _token_version: int = PrivateAttr(default=0)

    class Config:
        from_attributes = True

    @property
    def token_version(self) -> int:
        return self._token_version

class PendingDeletion(BaseModel):
    """A user's own deletion request, as an admin sees it (#92).

    state is "requested" until the user confirms, then "confirmed". The account
    is deleted for good at purge_at unless kept or restored first.
    """
    state: Literal["requested", "confirmed"]
    requested_at: datetime
    confirmed_at: Optional[datetime] = None
    purge_at: datetime

class AdminUserResponse(UserResponse):
    """A user as the admin routes return it (#92).

    pending_deletion is set only when self-delete is on and the account is
    inactive with a deletion request. Any other status means the request no
    longer counts: the purge drops it, because the admin's decision wins.
    """
    pending_deletion: Optional[PendingDeletion] = None

class UserSuspend(BaseModel):
    """Body of POST /users/{user_id}/suspend. The reason is optional, and is
    stored and included in the email to the user."""
    reason: Optional[str] = Field(None, max_length=1000)

class UserLogin(BaseModel):
    email: NormalizedEmailStr
    password: str
    scope: OptionalScope = None

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int

class TokenData(BaseModel):
    email: Optional[str] = None
    # The id of the user the token was issued to (#55). None for tokens issued
    # before it was added.
    user_id: Optional[int] = None
    # The scope of that user (#70). None for tokens issued before it was
    # added, which count as the default scope.
    scope: Optional[str] = None
    # The user's token_version when the token was issued (#7). None for tokens
    # issued before it was added, which count as version 0.
    token_version: Optional[int] = None
    permissions: List[str] = []

class RoleBase(BaseModel):
    name: str
    description: Optional[str] = None

class RoleCreate(RoleBase):
    permissions: Optional[List[str]] = []

class RoleResponse(RoleBase):
    id: int
    created_at: datetime
    permissions: List[str] = []

    class Config:
        from_attributes = True

class PermissionBase(BaseModel):
    name: str
    resource: str
    action: str
    description: Optional[str] = None

class PermissionCreate(PermissionBase):
    pass

class PermissionResponse(PermissionBase):
    id: int

    class Config:
        from_attributes = True

# Password reset schemas
class PasswordResetRequest(BaseModel):
    email: NormalizedEmail
    scope: OptionalScope = None

class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str = Field(..., min_length=8)

class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8)

# Email verification schemas
class EmailVerificationConfirm(BaseModel):
    token: str

class EmailVerificationResend(BaseModel):
    email: NormalizedEmail
    scope: OptionalScope = None

# Email change schemas (#41)
class EmailChangeRequest(BaseModel):
    current_password: str
    new_email: NormalizedEmail

class EmailChangeTokenAction(BaseModel):
    """A token from an email-change link: confirm, cancel or revert."""
    token: str

class AccountDeletionRequest(BaseModel):
    current_password: str
    # The client's IANA zone (e.g. "America/Chicago"); the email gives the
    # purge date in it. Unknown names are dropped, not refused (#96)
    time_zone: TimeZoneName = None

class AccountDeletionTokenAction(BaseModel):
    """A token from an account-deletion link: confirm, keep or restore."""
    token: str
    # Used by confirm only, for the purge date in its email (#96)
    time_zone: TimeZoneName = None
