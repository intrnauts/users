from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Request, status, Query, Body
from .models import (
    UserCreate, UserUpdate, UserSelfUpdate, UserRegister, UserResponse, AdminUserResponse, UserLogin, Token,
    RoleCreate, RoleResponse, PermissionCreate, PermissionResponse,
    PasswordResetRequest, PasswordResetConfirm, PasswordChange,
    EmailVerificationConfirm, EmailVerificationResend,
    EmailChangeRequest, EmailChangeTokenAction, UserSuspend,
    AccountDeletionRequest, AccountDeletionTokenAction
)
from .service import UserService, RoleService, PermissionService
from .scope import check_scope_allowed, resolve_scope, scope_of, scopes_enabled
from .dependencies import (
    get_current_user, get_current_active_user, get_current_superuser,
    get_user_service, require_permission, require_role
)

async def _require_in_scope(user_id: int, current_user, user_service: UserService) -> None:
    """The scope boundary on admin routes (#70).

    With scopes on, an admin who isn't a superuser only acts on accounts in
    their own scope. An account in another scope gets the same 404 as one that
    doesn't exist, so its id gives nothing away. Superusers act across scopes,
    and with scopes off there is only one.
    """
    if not scopes_enabled() or current_user.is_superuser:
        return
    target = await user_service.get_user_by_id(user_id)
    if target is None or scope_of(target) != scope_of(current_user):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

def create_user_router(
    prefix: str = "/users",
    tags: List[str] = None,
    include_auth: bool = True,
    include_admin: bool = True,
    password_reset_url_template: str = None,
    verification_url_template: str = None
) -> APIRouter:
    """Create a FastAPI router with user management endpoints"""

    router = APIRouter(prefix=prefix, tags=tags or ["users"])

    if include_auth:
        @router.post("/register", response_model=UserResponse)
        async def register(
            user_data: UserRegister,
            request: Request,
            user_service: UserService = Depends(get_user_service)
        ):
            """Register a new user and send them a verification email"""
            scope = await resolve_scope(request, user_data.scope)
            return await user_service.create_user(user_data.to_user_create(scope=scope))

        @router.post("/login", response_model=Token)
        async def login(
            login_data: UserLogin,
            request: Request,
            user_service: UserService = Depends(get_user_service)
        ):
            """Login and get access token"""
            scope = await resolve_scope(request, login_data.scope)
            return await user_service.login(login_data.model_copy(update={"scope": scope}))

        @router.get("/me", response_model=UserResponse)
        async def get_current_user_info(
            current_user: UserResponse = Depends(get_current_active_user)
        ):
            """Get current user information"""
            return current_user

        @router.put("/me", response_model=UserResponse)
        async def update_current_user(
            user_data: UserSelfUpdate,
            current_user = Depends(get_current_active_user),
            user_service: UserService = Depends(get_user_service)
        ):
            """Update current user information

            Accepts UserSelfUpdate, not UserUpdate: a user must not be able to
            set their own status, roles or is_superuser here.

            Email is refused rather than ignored: changing it here would skip
            the password check and the confirmation by the new address (#42).
            POST /me/email is the guarded way (#41).
            """
            if "email" in user_data.model_fields_set:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Email can't be changed through this endpoint. Use POST /me/email"
                )
            return await user_service.update_user(
                current_user.id, UserUpdate(**user_data.model_dump(exclude_unset=True))
            )

        @router.post("/change-password")
        async def change_password(
            password_data: PasswordChange,
            current_user = Depends(get_current_active_user),
            user_service: UserService = Depends(get_user_service)
        ):
            """Change user password (requires current password).

            Signs the user out everywhere, this token included (#7). The
            response carries a new token, so this device can stay signed in.
            """
            success = await user_service.change_password(
                current_user.id, password_data.current_password, password_data.new_password
            )
            if not success:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Failed to change password"
                )
            token = await user_service.issue_token(current_user.id)
            return {"message": "Password changed successfully", **token.model_dump()}

        @router.post("/me/delete")
        async def request_account_deletion(
            request_data: AccountDeletionRequest,
            current_user = Depends(get_current_active_user),
            user_service: UserService = Depends(get_user_service)
        ):
            """Delete your own account (requires current password).

            The account is deactivated at once, so this token stops working, and
            is deleted for good on purge_at unless kept or restored through the
            emailed links. Refused with 403 unless VerificationConfig.allow_self_delete.
            """
            purge_at = await user_service.request_account_deletion(current_user.id, request_data)
            return {
                "message": "Your account has been deactivated. Check your email to confirm the deletion or keep your account.",
                "purge_at": purge_at,
            }

        @router.post("/delete/confirm")
        async def confirm_account_deletion(
            action_data: AccountDeletionTokenAction,
            user_service: UserService = Depends(get_user_service)
        ):
            """Confirm an account deletion with the emailed token. No login needed."""
            purge_at = await user_service.confirm_account_deletion(action_data)
            return {"message": "Your account will be deleted", "purge_at": purge_at}

        @router.post("/delete/keep")
        async def keep_account(
            action_data: AccountDeletionTokenAction,
            user_service: UserService = Depends(get_user_service)
        ):
            """Cancel an unconfirmed account deletion with the emailed token. No login needed.

            Takes the keep link's token or the confirm link's, so the page for
            the Delete link can also offer to keep the account (#112).
            """
            await user_service.keep_account(action_data)
            return {"message": "Your account is active again"}

        @router.post("/delete/restore")
        async def restore_account(
            action_data: AccountDeletionTokenAction,
            user_service: UserService = Depends(get_user_service)
        ):
            """Cancel a confirmed account deletion before the purge, with the emailed token. No login needed."""
            await user_service.restore_account(action_data)
            return {"message": "Your account is active again"}

        @router.post("/me/email")
        async def request_email_change(
            request_data: EmailChangeRequest,
            current_user = Depends(get_current_active_user),
            user_service: UserService = Depends(get_user_service)
        ):
            """Start an email change (requires current password).

            Sends a confirm link to the new address and a cancel link to the
            current one. The account keeps its address until the change is
            confirmed. Refused with 403 unless VerificationConfig.allow_email_change.
            """
            await user_service.request_email_change(current_user.id, request_data)
            return {"message": "A confirmation link has been sent to the new address"}

        @router.post("/me/email/confirm", response_model=UserResponse)
        async def confirm_email_change(
            action_data: EmailChangeTokenAction,
            user_service: UserService = Depends(get_user_service)
        ):
            """Apply an email change using the token sent to the new address.

            No login needed: the token is the proof, as with /verify-email.
            """
            return await user_service.confirm_email_change(action_data)

        @router.post("/email/cancel")
        async def cancel_email_change(
            action_data: EmailChangeTokenAction,
            user_service: UserService = Depends(get_user_service)
        ):
            """Stop a pending email change using the token sent to the current address.

            No login needed, since the owner may be locked out. Forces a password reset.
            """
            await user_service.cancel_email_change(
                action_data, reset_url_template=password_reset_url_template
            )
            return {"message": "The email change was cancelled. A password reset link has been sent"}

        @router.post("/email/revert")
        async def revert_email_change(
            action_data: EmailChangeTokenAction,
            user_service: UserService = Depends(get_user_service)
        ):
            """Put back the previous address using the token sent to it.

            No login needed, since the owner may be locked out. Forces a password reset.
            """
            await user_service.revert_email_change(
                action_data, reset_url_template=password_reset_url_template
            )
            return {"message": "Your previous email address was restored. A password reset link has been sent"}

        @router.post("/verify-email", response_model=UserResponse)
        async def verify_email(
            confirm_data: EmailVerificationConfirm,
            user_service: UserService = Depends(get_user_service)
        ):
            """Confirm an email address using the token from the verification email"""
            return await user_service.verify_email(confirm_data)

        @router.post("/verify-email/resend")
        async def resend_verification_email(
            request_data: EmailVerificationResend,
            request: Request,
            user_service: UserService = Depends(get_user_service)
        ):
            """Request a fresh verification email"""
            scope = await resolve_scope(request, request_data.scope)
            await user_service.resend_verification_email(
                request_data.model_copy(update={"scope": scope}),
                verification_url_template=verification_url_template,
                limited=True
            )
            # Always return success to prevent email enumeration
            return {"message": "If the email exists and is unverified, a verification link has been sent"}

        @router.post("/password-reset/request")
        async def request_password_reset(
            request_data: PasswordResetRequest,
            request: Request,
            user_service: UserService = Depends(get_user_service)
        ):
            """Request a password reset (sends email with reset token)"""
            scope = await resolve_scope(request, request_data.scope)
            await user_service.request_password_reset(
                request_data.model_copy(update={"scope": scope}),
                reset_url_template=password_reset_url_template,
                limited=True
            )
            # Always return success to prevent email enumeration
            return {"message": "If the email exists, a password reset link has been sent"}

        @router.post("/password-reset/confirm")
        async def confirm_password_reset(
            confirm_data: PasswordResetConfirm,
            user_service: UserService = Depends(get_user_service)
        ):
            """Confirm password reset with token and new password"""
            await user_service.confirm_password_reset(confirm_data)
            return {"message": "Password has been reset successfully"}

    if include_admin:
        @router.get("/", response_model=List[AdminUserResponse])
        async def list_users(
            skip: int = Query(0, ge=0),
            limit: int = Query(100, ge=1, le=1000),
            status_filter: Optional[str] = Query(None),
            role_filter: Optional[str] = Query(None),
            scope_filter: Optional[str] = Query(None, max_length=100),
            current_user = Depends(require_permission("users:read")),
            user_service: UserService = Depends(get_user_service)
        ):
            """List users (admin only)

            With scopes on, a superuser sees every scope, or one with
            scope_filter. Any other admin sees only their own scope (#70).
            """
            check_scope_allowed(scope_filter)
            filters = {}
            if status_filter:
                filters["status"] = status_filter
            if scopes_enabled():
                if not current_user.is_superuser:
                    if scope_filter is not None and scope_filter != scope_of(current_user):
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail="You can only list accounts in your own scope"
                        )
                    filters["scope"] = scope_of(current_user)
                elif scope_filter is not None:
                    filters["scope"] = scope_filter
            if role_filter:
                # This would need additional logic to filter by role
                pass

            return await user_service.admin_view(await user_service.list_users(skip, limit, filters))

        @router.get("/{user_id}", response_model=AdminUserResponse)
        async def get_user(
            user_id: int,
            current_user = Depends(require_permission("users:read")),
            user_service: UserService = Depends(get_user_service)
        ):
            """Get user by ID (admin only)"""
            await _require_in_scope(user_id, current_user, user_service)
            user = await user_service.get_user_by_id(user_id)
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="User not found"
                )
            return (await user_service.admin_view([user]))[0]

        @router.put("/{user_id}", response_model=AdminUserResponse)
        async def update_user(
            user_id: int,
            user_data: UserUpdate,
            current_user = Depends(require_permission("users:write")),
            user_service: UserService = Depends(get_user_service)
        ):
            """Update user (admin only)"""
            await _require_in_scope(user_id, current_user, user_service)
            # Same rule as POST /{user_id}/suspend: an admin can't lock
            # themselves out by changing their own status (#66)
            if (
                user_id == current_user.id
                and user_data.status is not None
                and user_data.status.value != current_user.status
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="You can't change your own account's status"
                )
            user = await user_service.update_user(user_id, user_data, actor=current_user)
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="User not found"
                )
            return (await user_service.admin_view([user]))[0]

        @router.delete("/{user_id}")
        async def delete_user(
            user_id: int,
            current_user = Depends(require_permission("users:delete")),
            user_service: UserService = Depends(get_user_service)
        ):
            """Delete user (admin only)"""
            await _require_in_scope(user_id, current_user, user_service)
            success = await user_service.delete_user(user_id)
            if not success:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="User not found"
                )
            return {"message": "User deleted successfully"}

        @router.post("/{user_id}/verify", response_model=AdminUserResponse)
        async def verify_user(
            user_id: int,
            current_user = Depends(require_permission("users:write")),
            user_service: UserService = Depends(get_user_service)
        ):
            """Verify user (admin only)"""
            await _require_in_scope(user_id, current_user, user_service)
            user = await user_service.verify_user(user_id)
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="User not found"
                )
            return (await user_service.admin_view([user]))[0]

        @router.post("/{user_id}/suspend", response_model=AdminUserResponse)
        async def suspend_user(
            user_id: int,
            suspend_data: UserSuspend = Body(default_factory=UserSuspend),
            current_user = Depends(require_permission("users:write")),
            user_service: UserService = Depends(get_user_service)
        ):
            """Suspend a user, with an optional reason, and email them (admin only)"""
            await _require_in_scope(user_id, current_user, user_service)
            if user_id == current_user.id:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="You can't suspend your own account"
                )
            user = await user_service.suspend_user(user_id, suspend_data.reason)
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="User not found"
                )
            return (await user_service.admin_view([user]))[0]

        @router.post("/{user_id}/reactivate", response_model=AdminUserResponse)
        async def reactivate_user(
            user_id: int,
            current_user = Depends(require_permission("users:write")),
            user_service: UserService = Depends(get_user_service)
        ):
            """Lift a suspension, putting the user back to the status they had (admin only)"""
            await _require_in_scope(user_id, current_user, user_service)
            user = await user_service.reactivate_user(user_id)
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="User not found"
                )
            return (await user_service.admin_view([user]))[0]

        @router.get("/{user_id}/permissions")
        async def get_user_permissions(
            user_id: int,
            current_user = Depends(require_permission("users:read")),
            user_service: UserService = Depends(get_user_service)
        ):
            """Get user permissions (admin only)"""
            await _require_in_scope(user_id, current_user, user_service)
            permissions = await user_service.get_user_permissions(user_id)
            return {"permissions": permissions}

    return router

def create_role_router(
    prefix: str = "/roles",
    tags: List[str] = None
) -> APIRouter:
    """Create a FastAPI router with role management endpoints"""

    router = APIRouter(prefix=prefix, tags=tags or ["roles"])

    @router.post("/", response_model=RoleResponse)
    async def create_role(
        role_data: RoleCreate,
        current_user = Depends(require_permission("roles:write")),
        role_service: RoleService = Depends(get_role_service)
    ):
        """Create a new role"""
        return await role_service.create_role(
            role_data.name, role_data.description, role_data.permissions
        )

    @router.get("/", response_model=List[RoleResponse])
    async def list_roles(
        current_user = Depends(require_permission("roles:read")),
        role_service: RoleService = Depends(get_role_service)
    ):
        """List all roles"""
        return await role_service.list_roles()

    @router.get("/{role_name}", response_model=RoleResponse)
    async def get_role(
        role_name: str,
        current_user = Depends(require_permission("roles:read")),
        role_service: RoleService = Depends(get_role_service)
    ):
        """Get role by name"""
        role = await role_service.get_role_by_name(role_name)
        if not role:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Role not found"
            )
        return role

    @router.delete("/{role_id}")
    async def delete_role(
        role_id: int,
        current_user = Depends(require_permission("roles:delete")),
        role_service: RoleService = Depends(get_role_service)
    ):
        """Delete role"""
        success = await role_service.delete_role(role_id)
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Role not found"
            )
        return {"message": "Role deleted successfully"}

    return router

def create_permission_router(
    prefix: str = "/permissions",
    tags: List[str] = None
) -> APIRouter:
    """Create a FastAPI router with permission management endpoints"""

    router = APIRouter(prefix=prefix, tags=tags or ["permissions"])

    @router.post("/", response_model=PermissionResponse)
    async def create_permission(
        permission_data: PermissionCreate,
        current_user = Depends(require_permission("permissions:write")),
        permission_service: PermissionService = Depends(get_permission_service)
    ):
        """Create a new permission"""
        return await permission_service.create_permission(
            permission_data.name,
            permission_data.resource,
            permission_data.action,
            permission_data.description
        )

    @router.get("/", response_model=List[PermissionResponse])
    async def list_permissions(
        current_user = Depends(require_permission("permissions:read")),
        permission_service: PermissionService = Depends(get_permission_service)
    ):
        """List all permissions"""
        return await permission_service.list_permissions()

    @router.delete("/{permission_id}")
    async def delete_permission(
        permission_id: int,
        current_user = Depends(require_permission("permissions:delete")),
        permission_service: PermissionService = Depends(get_permission_service)
    ):
        """Delete permission"""
        success = await permission_service.delete_permission(permission_id)
        if not success:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Permission not found"
            )
        return {"message": "Permission deleted successfully"}

    return router

# Dependency functions for services (will be implemented with proper DI)
def get_role_service():
    # This should be implemented with proper dependency injection
    # For now, returning None - will be configured by the user
    raise NotImplementedError("Role service dependency not configured")

def get_permission_service():
    # This should be implemented with proper dependency injection
    # For now, returning None - will be configured by the user
    raise NotImplementedError("Permission service dependency not configured")