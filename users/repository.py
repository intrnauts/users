from abc import ABC, abstractmethod
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from sqlalchemy import and_, or_
from .models import (
    User, Role, PermissionModel, PasswordResetToken, EmailVerificationToken, EmailChangeToken,
    AccountDeletion, AccountDeletionToken, AccountDeletionTokenPurpose, UserStatus, RateLimit,
    UserCreate, UserUpdate, normalize_email
)
from .deletion import run_on_user_delete
from .scope import DEFAULT_SCOPE

class UserRepositoryInterface(ABC):
    @abstractmethod
    async def create_user(self, user_data: UserCreate) -> User:
        pass

    @abstractmethod
    async def get_user_by_id(self, user_id: int) -> Optional[User]:
        pass

    # Lookups by email and username are within one scope (#70). The service
    # passes scope only when it isn't the default, so a custom repository
    # written before scopes keeps working in an app that doesn't use them.

    @abstractmethod
    async def get_user_by_email(self, email: str, scope: str = DEFAULT_SCOPE) -> Optional[User]:
        pass

    @abstractmethod
    async def get_user_by_username(self, username: str, scope: str = DEFAULT_SCOPE) -> Optional[User]:
        pass

    @abstractmethod
    async def update_user(self, user_id: int, user_data: UserUpdate) -> Optional[User]:
        pass

    @abstractmethod
    async def delete_user(self, user_id: int) -> bool:
        pass

    @abstractmethod
    async def list_users(self, skip: int = 0, limit: int = 100, filters: Dict[str, Any] = None) -> List[User]:
        pass

    @abstractmethod
    async def get_user_permissions(self, user_id: int) -> List[str]:
        pass

    @abstractmethod
    async def set_password(self, user_id: int, hashed_password: str) -> bool:
        pass

    @abstractmethod
    async def set_verified(self, user_id: int, is_verified: bool, status: str = None) -> Optional[User]:
        pass

    @abstractmethod
    async def touch_last_login(self, user_id: int) -> bool:
        pass

    @abstractmethod
    async def set_status(
        self, user_id: int, status: str,
        suspension_reason: Optional[str] = None, suspended_at: Optional[datetime] = None
    ) -> Optional[User]:
        pass

    # Tokens are passed and stored as digests, never as the value emailed to the
    # user. Callers hash with users.verification.hash_token first.

    @abstractmethod
    async def create_password_reset_token(self, user_id: int, token_hash: str, expires_at: datetime) -> PasswordResetToken:
        pass

    @abstractmethod
    async def get_password_reset_token(self, token_hash: str) -> Optional[PasswordResetToken]:
        pass

    @abstractmethod
    async def mark_token_as_used(self, token_hash: str) -> bool:
        pass

    @abstractmethod
    async def delete_user_reset_tokens(self, user_id: int) -> bool:
        pass

    @abstractmethod
    async def create_email_verification_token(self, user_id: int, token_hash: str, expires_at: datetime) -> EmailVerificationToken:
        pass

    @abstractmethod
    async def get_email_verification_token(self, token_hash: str) -> Optional[EmailVerificationToken]:
        pass

    @abstractmethod
    async def mark_verification_token_as_used(self, token_hash: str) -> bool:
        pass

    @abstractmethod
    async def delete_user_verification_tokens(self, user_id: int) -> bool:
        pass

    @abstractmethod
    async def create_email_change_token(
        self, user_id: int, token_hash: str, purpose: str,
        old_email: str, new_email: str, expires_at: datetime
    ) -> EmailChangeToken:
        pass

    @abstractmethod
    async def get_email_change_token(self, token_hash: str) -> Optional[EmailChangeToken]:
        pass

    @abstractmethod
    async def mark_email_change_token_as_used(self, token_hash: str) -> bool:
        pass

    @abstractmethod
    async def delete_user_email_change_tokens(
        self, user_id: int, purposes: Optional[List[str]] = None
    ) -> bool:
        pass

    # Self-delete (#29). Not abstract: a custom repository keeps working, and
    # needs these only if the app turns self-delete on.

    async def create_account_deletion(
        self, user_id: int, requested_at: datetime, purge_at: datetime,
        token_hashes: Dict[str, str]
    ) -> AccountDeletion:
        """Record the request, store its tokens ({purpose: digest}, each
        expiring at purge_at) and make the account inactive, all at once."""
        raise NotImplementedError

    async def get_account_deletion(self, user_id: int) -> Optional[AccountDeletion]:
        raise NotImplementedError

    async def get_account_deletions(self, user_ids: List[int]) -> Dict[int, AccountDeletion]:
        """The deletion requests of these users, by user id (#92). One lookup
        each by default; implementations can override it with one query."""
        found = {}
        for user_id in user_ids:
            deletion = await self.get_account_deletion(user_id)
            if deletion:
                found[user_id] = deletion
        return found

    async def get_account_deletion_by_id(self, deletion_id: int) -> Optional[AccountDeletion]:
        raise NotImplementedError

    async def get_account_deletion_token(self, token_hash: str) -> Optional[AccountDeletionToken]:
        raise NotImplementedError

    async def confirm_account_deletion(
        self, deletion_id: int, confirmed_at: datetime, purge_at: datetime, restore_token_hash: str
    ) -> AccountDeletion:
        """Mark the request confirmed with its new purge date, and replace its
        tokens with one restore token expiring then, all at once."""
        raise NotImplementedError

    async def cancel_account_deletion(self, deletion_id: int, status: Optional[str] = None) -> bool:
        """Remove the request and its tokens, and set the user's status if one
        is given, all at once."""
        raise NotImplementedError

    async def list_due_account_deletions(self, now: datetime, limit: int = 100) -> List[AccountDeletion]:
        raise NotImplementedError

    # Rate limits (#6). Not abstract: a custom repository keeps working, with no
    # limits until it implements both.

    async def count_attempt(
        self, user_id: int, action: str, now: datetime, *,
        max_attempts: int = 0, window: timedelta = timedelta(hours=1),
        block_for: Optional[timedelta] = None, min_interval: timedelta = timedelta(0)
    ) -> Optional[datetime]:
        """Count an attempt, unless it's over a limit.

        Returns None if it was counted and may go ahead, else when to try again.
        Once max_attempts are counted within window, later ones are refused for
        block_for, or until the window ends if it's None. min_interval is the
        shortest time between two attempts. 0 turns either limit off. A refused
        attempt isn't counted, so it doesn't extend the wait. Check and count
        must be one step, so attempts made at once can't pass the limit together.
        """
        return None

    async def clear_attempts(self, user_id: int, action: str) -> None:
        """Forget the attempts counted for an action, which lifts its block."""
        return None

class SQLAlchemyUserRepository(UserRepositoryInterface):
    def __init__(self, db_session: Session):
        self.db = db_session

    async def create_user(self, user_data: UserCreate) -> User:
        db_user = User(
            # Normalized again here, not just in the schema, so callers that
            # build a UserCreate by hand cannot store a mixed-case address.
            email=normalize_email(user_data.email),
            scope=getattr(user_data, "scope", DEFAULT_SCOPE),
            username=user_data.username,
            first_name=user_data.first_name,
            last_name=user_data.last_name,
            status=user_data.status,
            is_superuser=user_data.is_superuser,
            hashed_password=user_data.password  # This should be hashed before calling
        )

        self.db.add(db_user)
        self.db.commit()
        self.db.refresh(db_user)

        # Add roles if specified
        if user_data.roles:
            roles = self.db.query(Role).filter(Role.name.in_(user_data.roles)).all()
            db_user.roles.extend(roles)
            self.db.commit()
            self.db.refresh(db_user)

        return db_user

    async def get_user_by_id(self, user_id: int) -> Optional[User]:
        return self.db.query(User).filter(User.id == user_id).first()

    async def get_user_by_email(self, email: str, scope: str = DEFAULT_SCOPE) -> Optional[User]:
        return self.db.query(User).filter(
            User.scope == scope, User.email == normalize_email(email)
        ).first()

    async def get_user_by_username(self, username: str, scope: str = DEFAULT_SCOPE) -> Optional[User]:
        return self.db.query(User).filter(
            User.scope == scope, User.username == username
        ).first()

    async def update_user(self, user_id: int, user_data: UserUpdate) -> Optional[User]:
        db_user = await self.get_user_by_id(user_id)
        if not db_user:
            return None

        update_data = user_data.model_dump(exclude_unset=True)
        roles_to_update = update_data.pop('roles', None)

        if update_data.get('email') is not None:
            update_data['email'] = normalize_email(update_data['email'])

        for field, value in update_data.items():
            setattr(db_user, field, value)

        if roles_to_update is not None:
            roles = self.db.query(Role).filter(Role.name.in_(roles_to_update)).all()
            db_user.roles = roles

        self.db.commit()
        self.db.refresh(db_user)
        return db_user

    async def delete_user(self, user_id: int) -> bool:
        db_user = await self.get_user_by_id(user_id)
        if not db_user:
            return False

        # The token tables reference users without ON DELETE CASCADE, so their
        # rows must go first or the database rejects the delete. Done here, in
        # the same transaction, rather than through delete_user_*_tokens(),
        # which each commit on their own.
        self.db.query(EmailVerificationToken).filter(
            EmailVerificationToken.user_id == user_id
        ).delete(synchronize_session=False)
        self.db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user_id
        ).delete(synchronize_session=False)
        self.db.query(EmailChangeToken).filter(
            EmailChangeToken.user_id == user_id
        ).delete(synchronize_session=False)

        # The application's own cleanup (#49), in the same transaction. If it
        # fails, nothing is deleted, the token rows above included.
        try:
            await run_on_user_delete(self.db, db_user)
        except Exception:
            self.db.rollback()
            raise

        self.db.delete(db_user)
        self.db.commit()
        return True

    async def list_users(
        self,
        skip: int = 0,
        limit: int = 100,
        filters: Dict[str, Any] = None
    ) -> List[User]:
        query = self.db.query(User)

        if filters:
            filter_conditions = []
            for key, value in filters.items():
                if hasattr(User, key):
                    if isinstance(value, list):
                        filter_conditions.append(getattr(User, key).in_(value))
                    else:
                        filter_conditions.append(getattr(User, key) == value)

            if filter_conditions:
                query = query.filter(and_(*filter_conditions))

        return query.offset(skip).limit(limit).all()

    async def get_user_permissions(self, user_id: int) -> List[str]:
        user = await self.get_user_by_id(user_id)
        if not user:
            return []

        permissions = set()
        for role in user.roles:
            for permission in role.permissions:
                permissions.add(f"{permission.resource}:{permission.action}")

        return list(permissions)

    async def set_password(self, user_id: int, hashed_password: str) -> bool:
        """Set a user's password hash directly.

        Password is not a field on UserUpdate, so it cannot be routed through
        update_user() - doing so silently discards it.

        Must also revoke the access tokens already issued, by moving the user's
        token_version (#7). Here the User model does it when the hash changes.
        """
        db_user = await self.get_user_by_id(user_id)
        if not db_user:
            return False

        db_user.hashed_password = hashed_password
        self.db.commit()
        return True

    async def set_status(
        self, user_id: int, status: str,
        suspension_reason: Optional[str] = None, suspended_at: Optional[datetime] = None
    ) -> Optional[User]:
        """Set a user's status together with the suspension fields (#48).

        Both suspension fields are always written, so leaving suspended (by
        passing None) clears them. The suspension fields are not on UserUpdate,
        so an admin can't set them apart from the status.

        Moving into suspended also records the status the account had, and any
        other status clears it, so reactivating can put the account back (#75).
        Suspending an account that is already suspended keeps what was recorded.
        """
        db_user = await self.get_user_by_id(user_id)
        if not db_user:
            return None

        if status == UserStatus.SUSPENDED.value:
            if db_user.status != UserStatus.SUSPENDED.value:
                db_user.status_before_suspension = db_user.status
        else:
            db_user.status_before_suspension = None
        db_user.status = status
        db_user.suspension_reason = suspension_reason
        db_user.suspended_at = suspended_at

        self.db.commit()
        self.db.refresh(db_user)
        return db_user

    async def set_verified(self, user_id: int, is_verified: bool, status: str = None) -> Optional[User]:
        """Set a user's verified flag, and optionally their status.

        is_verified is not a field on UserUpdate for the same reason as above.
        """
        db_user = await self.get_user_by_id(user_id)
        if not db_user:
            return None

        db_user.is_verified = is_verified
        if status is not None:
            db_user.status = status

        self.db.commit()
        self.db.refresh(db_user)
        return db_user

    async def touch_last_login(self, user_id: int) -> bool:
        """Record that a user has just logged in, and commit it.

        Setting the attribute and leaving the commit to the caller loses it:
        the FastAPI db dependency closes the session without committing.
        """
        db_user = await self.get_user_by_id(user_id)
        if not db_user:
            return False

        db_user.last_login = datetime.utcnow()
        self.db.commit()
        return True

    async def create_password_reset_token(self, user_id: int, token_hash: str, expires_at: datetime) -> PasswordResetToken:
        """Create a new password reset token from its digest"""
        reset_token = PasswordResetToken(
            user_id=user_id,
            token=token_hash,
            expires_at=expires_at,
            used=False
        )
        self.db.add(reset_token)
        self.db.commit()
        self.db.refresh(reset_token)
        return reset_token

    async def get_password_reset_token(self, token_hash: str) -> Optional[PasswordResetToken]:
        """Get password reset token by its digest"""
        return self.db.query(PasswordResetToken).filter(
            PasswordResetToken.token == token_hash
        ).first()

    async def mark_token_as_used(self, token_hash: str) -> bool:
        """Mark a password reset token as used"""
        reset_token = await self.get_password_reset_token(token_hash)
        if not reset_token:
            return False

        reset_token.used = True
        self.db.commit()
        return True

    async def delete_user_reset_tokens(self, user_id: int) -> bool:
        """Delete all password reset tokens for a user"""
        tokens = self.db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user_id
        ).all()

        for token in tokens:
            self.db.delete(token)

        self.db.commit()
        return True

    async def create_email_verification_token(self, user_id: int, token_hash: str, expires_at: datetime) -> EmailVerificationToken:
        """Create a new email verification token from its digest"""
        verification_token = EmailVerificationToken(
            user_id=user_id,
            token=token_hash,
            expires_at=expires_at,
            used=False
        )
        self.db.add(verification_token)
        self.db.commit()
        self.db.refresh(verification_token)
        return verification_token

    async def get_email_verification_token(self, token_hash: str) -> Optional[EmailVerificationToken]:
        """Get email verification token by its digest"""
        return self.db.query(EmailVerificationToken).filter(
            EmailVerificationToken.token == token_hash
        ).first()

    async def mark_verification_token_as_used(self, token_hash: str) -> bool:
        """Mark an email verification token as used"""
        verification_token = await self.get_email_verification_token(token_hash)
        if not verification_token:
            return False

        verification_token.used = True
        self.db.commit()
        return True

    async def delete_user_verification_tokens(self, user_id: int) -> bool:
        """Delete all email verification tokens for a user"""
        tokens = self.db.query(EmailVerificationToken).filter(
            EmailVerificationToken.user_id == user_id
        ).all()

        for token in tokens:
            self.db.delete(token)

        self.db.commit()
        return True

    async def create_email_change_token(
        self, user_id: int, token_hash: str, purpose: str,
        old_email: str, new_email: str, expires_at: datetime
    ) -> EmailChangeToken:
        """Create an email-change token from its digest"""
        change_token = EmailChangeToken(
            user_id=user_id,
            token=token_hash,
            purpose=purpose,
            # Normalized here too, so a revert restores exactly what was stored
            old_email=normalize_email(old_email),
            new_email=normalize_email(new_email),
            expires_at=expires_at,
            used=False
        )
        self.db.add(change_token)
        self.db.commit()
        self.db.refresh(change_token)
        return change_token

    async def get_email_change_token(self, token_hash: str) -> Optional[EmailChangeToken]:
        """Get an email-change token by its digest"""
        return self.db.query(EmailChangeToken).filter(
            EmailChangeToken.token == token_hash
        ).first()

    async def mark_email_change_token_as_used(self, token_hash: str) -> bool:
        """Mark an email-change token as used"""
        change_token = await self.get_email_change_token(token_hash)
        if not change_token:
            return False

        change_token.used = True
        self.db.commit()
        return True

    async def delete_user_email_change_tokens(
        self, user_id: int, purposes: Optional[List[str]] = None
    ) -> bool:
        """Delete a user's email-change tokens, or only those with the given purposes"""
        query = self.db.query(EmailChangeToken).filter(
            EmailChangeToken.user_id == user_id
        )
        if purposes is not None:
            query = query.filter(EmailChangeToken.purpose.in_(purposes))
        tokens = query.all()

        for token in tokens:
            self.db.delete(token)

        self.db.commit()
        return True

    async def create_account_deletion(
        self, user_id: int, requested_at: datetime, purge_at: datetime,
        token_hashes: Dict[str, str]
    ) -> AccountDeletion:
        deletion = AccountDeletion(user_id=user_id, requested_at=requested_at, purge_at=purge_at)
        self.db.add(deletion)
        self.db.flush()
        for purpose, token_hash in token_hashes.items():
            self.db.add(AccountDeletionToken(
                deletion_id=deletion.id, token=token_hash, purpose=purpose, expires_at=purge_at
            ))
        # Deactivated in the same commit, so the account can't end up inactive
        # with no request and no way back
        self.db.query(User).filter(User.id == user_id).update(
            {User.status: UserStatus.INACTIVE.value}, synchronize_session=False
        )
        self.db.commit()
        self.db.refresh(deletion)
        return deletion

    async def get_account_deletion(self, user_id: int) -> Optional[AccountDeletion]:
        return self.db.query(AccountDeletion).filter(AccountDeletion.user_id == user_id).first()

    async def get_account_deletions(self, user_ids: List[int]) -> Dict[int, AccountDeletion]:
        if not user_ids:
            return {}
        rows = self.db.query(AccountDeletion).filter(AccountDeletion.user_id.in_(user_ids)).all()
        return {row.user_id: row for row in rows}

    async def get_account_deletion_by_id(self, deletion_id: int) -> Optional[AccountDeletion]:
        return self.db.query(AccountDeletion).filter(AccountDeletion.id == deletion_id).first()

    async def get_account_deletion_token(self, token_hash: str) -> Optional[AccountDeletionToken]:
        return self.db.query(AccountDeletionToken).filter(
            AccountDeletionToken.token == token_hash
        ).first()

    async def confirm_account_deletion(
        self, deletion_id: int, confirmed_at: datetime, purge_at: datetime, restore_token_hash: str
    ) -> AccountDeletion:
        deletion = await self.get_account_deletion_by_id(deletion_id)
        deletion.confirmed_at = confirmed_at
        deletion.purge_at = purge_at
        self.db.query(AccountDeletionToken).filter(
            AccountDeletionToken.deletion_id == deletion_id
        ).delete(synchronize_session=False)
        self.db.add(AccountDeletionToken(
            deletion_id=deletion_id, token=restore_token_hash,
            purpose=AccountDeletionTokenPurpose.RESTORE.value, expires_at=purge_at
        ))
        self.db.commit()
        self.db.refresh(deletion)
        return deletion

    async def cancel_account_deletion(self, deletion_id: int, status: Optional[str] = None) -> bool:
        deletion = await self.get_account_deletion_by_id(deletion_id)
        if not deletion:
            return False
        # Tokens go explicitly rather than through ON DELETE CASCADE, which
        # SQLite only honours with foreign keys turned on
        self.db.query(AccountDeletionToken).filter(
            AccountDeletionToken.deletion_id == deletion_id
        ).delete(synchronize_session=False)
        if status is not None:
            # A bulk update goes around the model's listeners, so this revokes
            # the tokens from before the deactivation itself (#7)
            self.db.query(User).filter(User.id == deletion.user_id).update(
                {User.status: status, User.token_version: User.token_version + 1},
                synchronize_session=False
            )
        self.db.delete(deletion)
        self.db.commit()
        return True

    async def list_due_account_deletions(self, now: datetime, limit: int = 100) -> List[AccountDeletion]:
        return self.db.query(AccountDeletion).filter(
            AccountDeletion.purge_at <= now
        ).order_by(AccountDeletion.purge_at).limit(limit).all()

    async def count_attempt(
        self, user_id: int, action: str, now: datetime, *,
        max_attempts: int = 0, window: timedelta = timedelta(hours=1),
        block_for: Optional[timedelta] = None, min_interval: timedelta = timedelta(0)
    ) -> Optional[datetime]:
        # Locks the account until the commit, so attempts made at once are
        # counted one by one, the first ever (which has no row yet) included
        if not self.db.query(User.id).filter(User.id == user_id).with_for_update().first():
            self.db.rollback()
            return None

        row = self.db.query(RateLimit).populate_existing().filter(
            RateLimit.user_id == user_id, RateLimit.action == action
        ).first()
        retry_at = None
        if row is None:
            row = RateLimit(
                user_id=user_id, action=action, window_started_at=now, count=0, last_at=now
            )
            self.db.add(row)
        else:
            if row.blocked_until is not None and now < row.blocked_until:
                retry_at = row.blocked_until
            elif min_interval and now < row.last_at + min_interval:
                retry_at = row.last_at + min_interval
            elif row.blocked_until is not None or now >= row.window_started_at + window:
                row.window_started_at, row.count, row.blocked_until = now, 0, None

        if retry_at is None:
            row.count += 1
            row.last_at = now
            if max_attempts and row.count >= max_attempts:
                row.blocked_until = now + block_for if block_for else row.window_started_at + window
        self.db.commit()
        return retry_at

    async def clear_attempts(self, user_id: int, action: str) -> None:
        self.db.query(RateLimit).filter(
            RateLimit.user_id == user_id, RateLimit.action == action
        ).delete(synchronize_session=False)
        self.db.commit()

class RoleRepository:
    def __init__(self, db_session: Session):
        self.db = db_session

    async def create_role(self, name: str, description: str = None, permissions: List[str] = None) -> Role:
        db_role = Role(name=name, description=description)
        self.db.add(db_role)
        self.db.commit()
        self.db.refresh(db_role)

        if permissions:
            perms = self.db.query(PermissionModel).filter(PermissionModel.name.in_(permissions)).all()
            db_role.permissions.extend(perms)
            self.db.commit()
            self.db.refresh(db_role)

        return db_role

    async def get_role_by_name(self, name: str) -> Optional[Role]:
        return self.db.query(Role).filter(Role.name == name).first()

    async def list_roles(self) -> List[Role]:
        return self.db.query(Role).all()

    async def delete_role(self, role_id: int) -> bool:
        role = self.db.query(Role).filter(Role.id == role_id).first()
        if not role:
            return False

        self.db.delete(role)
        self.db.commit()
        return True

class PermissionRepository:
    def __init__(self, db_session: Session):
        self.db = db_session

    async def create_permission(
        self,
        name: str,
        resource: str,
        action: str,
        description: str = None
    ) -> PermissionModel:
        db_permission = PermissionModel(
            name=name,
            resource=resource,
            action=action,
            description=description
        )
        self.db.add(db_permission)
        self.db.commit()
        self.db.refresh(db_permission)
        return db_permission

    async def get_permission_by_name(self, name: str) -> Optional[PermissionModel]:
        return self.db.query(PermissionModel).filter(PermissionModel.name == name).first()

    async def list_permissions(self) -> List[PermissionModel]:
        return self.db.query(PermissionModel).all()

    async def delete_permission(self, permission_id: int) -> bool:
        permission = self.db.query(PermissionModel).filter(PermissionModel.id == permission_id).first()
        if not permission:
            return False

        self.db.delete(permission)
        self.db.commit()
        return True