# Users Package

A flexible and robust user management package for FastAPI backends, providing authentication, authorization, and role-based access control (RBAC) out of the box.

## Features

- 🔐 **JWT Authentication** - Secure token-based authentication
- 👥 **User Management** - Complete CRUD operations for users
- 🛡️ **Role-Based Access Control (RBAC)** - Flexible permission system
- 📧 **Email Integration** - AWS SES and SMTP support for password reset and verification
- ✉️ **Email Verification** - Signup verification flow with configurable activation policy
- 🔑 **Password Reset** - Secure token-based password reset flow
- 📮 **Email Change** - Opt-in self-service email change, confirmed by the new address and reversible from the old one
- 🔧 **Database Adapters** - Support for SQLAlchemy and MongoDB
- 🚀 **FastAPI Integration** - Ready-to-use dependencies and routers
- 🧪 **Comprehensive Testing** - Full test suite included
- 📖 **Type Safety** - Full type hints with Pydantic models
- ⚡ **Easy Setup** - Minimal configuration required

## Installation

```bash
pip install users
```

For MongoDB support:
```bash
pip install users[mongodb]
```

For development:
```bash
pip install users[dev]
```

## Quick Start

### Basic FastAPI Integration

```python
from fastapi import FastAPI, Depends
from users import (
    setup_users_package,
    create_user_router,
    get_current_active_user,
    UserResponse
)

app = FastAPI()

# Configure the users package
auth_manager, db_manager = setup_users_package(
    secret_key="your-secret-key-here",
    database_url="sqlite:///./users.db"
)

# Include user authentication routes
user_router = create_user_router()
app.include_router(user_router)

# Example protected route
@app.get("/protected")
async def protected_route(
    current_user: UserResponse = Depends(get_current_active_user)
):
    return {"message": f"Hello {current_user.email}!"}
```

### User Registration and Login

```python
# Register a new user
user_data = {
    "email": "user@example.com",
    "password": "secure_password_123",
    "username": "john_doe",
    "first_name": "John",
    "last_name": "Doe"
}
# POST /users/register

# Login
login_data = {
    "email": "user@example.com",
    "password": "secure_password_123"
}
# POST /users/login
# Returns: {"access_token": "...", "token_type": "bearer", "expires_in": 3600}
```

### Writing your own register route

> ⚠️ **A public endpoint must accept `UserRegister`, never `UserCreate`.**
> `UserCreate` carries `status`, `is_superuser` and `roles`, so a route that
> takes it from the request body lets a stranger create an active superuser.

`UserService.create_user()` is untrusted by default: it resets `status`,
`is_superuser` and `roles` to `pending`, `False` and `[]`, and logs a warning
if any were set. Pass `trusted=True` only when your own code set them. For
example, a register route that skips email verification:

```python
from users import UserRegister, UserStatus

@router.post("/register", response_model=UserResponse)
async def register(
    user_data: UserRegister,
    user_service: UserService = Depends(get_user_service)
):
    # Privileged fields come from to_user_create(), not the request.
    active = user_data.to_user_create().model_copy(update={"status": UserStatus.ACTIVE})
    return await user_service.create_user(active, trusted=True)
```

`SQLAlchemyUserRepository.create_user()` performs no such check. It stores what
it is given, so call it only with trusted data.

## Advanced Usage

### Role-Based Access Control

```python
from users import require_permission, require_role, RequirePermissions

# Require specific permission
@app.get("/admin/users")
async def list_users(
    current_user = Depends(require_permission("users:read"))
):
    # Only users with "users:read" permission can access
    return {"users": [...]}

# Require specific role
@app.get("/admin/dashboard")
async def admin_dashboard(
    current_user = Depends(require_role("admin"))
):
    # Only users with "admin" role can access
    return {"dashboard": "data"}

# Require multiple permissions
@app.get("/reports")
async def generate_reports(
    current_user = Depends(RequirePermissions(["users:read", "reports:generate"]))
):
    # Requires both permissions
    return {"report": "data"}
```

### Custom Database Configuration

```python
from users import (
    AuthConfig, DatabaseConfig,
    configure_auth, configure_sync_database,
    db_dependency
)

# Custom authentication configuration
auth_config = AuthConfig(
    secret_key="your-secret-key",
    algorithm="HS256",
    access_token_expire_minutes=60
)
auth_manager = configure_auth(auth_config)

# Custom database configuration
db_config = DatabaseConfig(
    database_url="postgresql://user:pass@localhost/dbname",
    echo=True,
    pool_size=20,
    max_overflow=30
)
db_manager = configure_sync_database(db_config)
db_dependency.set_session_factory(db_manager.get_session)

# Create tables
db_manager.create_tables()
```

### Creating Default Roles and Permissions

```python
from users import (
    create_default_permissions,
    create_default_roles,
    RoleService,
    PermissionService
)

# Initialize default permissions
permissions_data = create_default_permissions()
for perm_data in permissions_data:
    await permission_service.create_permission(**perm_data)

# Initialize default roles
roles_data = create_default_roles()
for role_name, role_data in roles_data.items():
    await role_service.create_role(**role_data)
```

### Manual Service Usage

```python
from users import UserService, UserCreate, UserStatus

# Create user service
user_service = UserService(user_repository)

# Create a user programmatically
user_data = UserCreate(
    email="admin@example.com",
    password="admin_password_123",
    status=UserStatus.ACTIVE,
    is_superuser=True,
    roles=["admin"]
)
# trusted=True because server code, not a request body, set those fields.
user = await user_service.create_user(user_data, trusted=True)

# Authenticate user
from users.models import UserLogin
login_data = UserLogin(email="admin@example.com", password="admin_password_123")
token = await user_service.login(login_data)
```

## Configuration

### Environment Variables

```bash
# Required
SECRET_KEY="your-jwt-secret-key"
DATABASE_URL="sqlite:///./users.db"

# Optional
JWT_ALGORITHM="HS256"
ACCESS_TOKEN_EXPIRE_MINUTES="30"
```

### Supported Databases

- **SQLite**: `sqlite:///./database.db`
- **PostgreSQL**: `postgresql://user:pass@localhost/dbname`
- **MySQL**: `mysql://user:pass@localhost/dbname`
- **MongoDB**: Use MongoDB-specific configuration (optional dependency)

## API Endpoints

### Authentication
- `POST /users/register` - Register new user (optional `scope` when scopes are on, see [Scopes](#scopes))
- `POST /users/login` - Login and get access token (optional `scope` when scopes are on)
- `GET /users/me` - Get current user info
- `PUT /users/me` - Update current user (username and name; a request that
  includes `email` is refused with a 400)
- `POST /users/change-password` - Change password (requires current password)
- `POST /users/me/email` - Start an email change (requires current password; off unless enabled, see [Changing an Email Address](#changing-an-email-address))
- `POST /users/me/email/confirm` - Apply an email change with the token sent to the new address
- `POST /users/email/cancel` - Stop a pending email change with the token sent to the current address
- `POST /users/email/revert` - Put back the previous address with the token sent to it
- `POST /users/me/delete` - Delete your own account (requires current password; off by default, see [Deleting Your Own Account](#deleting-your-own-account))
- `POST /users/delete/confirm`, `/users/delete/keep`, `/users/delete/restore` - Act on an account-deletion link (no login)
- `POST /users/verify-email` - Confirm an email address with the token from the verification email
- `POST /users/verify-email/resend` - Request a fresh verification email
- `POST /users/password-reset/request` - Request password reset (sends email)
- `POST /users/password-reset/confirm` - Confirm password reset with token

### User Management (Admin)
- `GET /users/` - List users (`status_filter`; `scope_filter` when scopes are on, see [Scopes](#admin-routes))
- `GET /users/{user_id}` - Get user by ID
- `PUT /users/{user_id}` - Update user. Changing `is_superuser` or `roles`
  needs a superuser (403 otherwise), and nobody can change their own (400).
  Sending the value the account already has isn't a change. The only active
  admin keeps `is_superuser` (409). `UserService.update_user()` called without
  `actor=` is server code and skips the superuser and own-account checks
- `DELETE /users/{user_id}` - Delete user (only a suspended or inactive one, by
  default; see [Suspending an Account](#suspending-an-account))
- `POST /users/{user_id}/suspend` - Suspend user, with an optional `reason`, and email them
- `POST /users/{user_id}/reactivate` - Make a suspended user active again, and email them
- `POST /users/{user_id}/verify` - Mark a user verified (and active, if pending)
- `GET /users/{user_id}/permissions` - Get user permissions

### Role Management
- `POST /roles/` - Create role
- `GET /roles/` - List roles
- `GET /roles/{role_name}` - Get role
- `DELETE /roles/{role_id}` - Delete role

### Permission Management
- `POST /permissions/` - Create permission
- `GET /permissions/` - List permissions
- `DELETE /permissions/{permission_id}` - Delete permission

## Email Integration & Password Reset

The users package now includes built-in support for email notifications using AWS SES, with a focus on password reset functionality.

### Setup Email Service

```python
from users import setup_users_package, EmailConfig

# Configure email service with AWS SES
email_config = EmailConfig(
    aws_region="us-east-1",
    sender_email="noreply@yourdomain.com",
    sender_name="Your App Name",
    enabled=True  # Set to False to disable email sending (for testing)
)

# Setup users package with email support
auth_manager, db_manager = setup_users_package(
    secret_key="your-secret-key",
    database_url="sqlite:///./users.db",
    email_config=email_config
)
```

### Configure Password Reset URL

When creating the user router, you can specify a URL template for password reset links:

```python
from users import create_user_router

# The {token} placeholder will be replaced with the actual reset token
user_router = create_user_router(
    password_reset_url_template="https://yourapp.com/reset-password?token={token}"
)

app.include_router(user_router, prefix="/api/users")
```

### Password Reset Flow

**1. User requests password reset:**

```bash
curl -X POST "http://localhost:8000/api/users/password-reset/request" \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com"}'
```

Response:
```json
{
  "message": "If the email exists, a password reset link has been sent"
}
```

The user will receive an email with a reset link (valid for 1 hour).

**2. User confirms password reset with token:**

```bash
curl -X POST "http://localhost:8000/api/users/password-reset/confirm" \
  -H "Content-Type: application/json" \
  -d '{
    "token": "abc123...",
    "new_password": "newSecurePassword123"
  }'
```

Response:
```json
{
  "message": "Password has been reset successfully"
}
```

### Email Configuration (AWS SES)

To use AWS SES for sending emails:

1. **Verify your sender email address** in AWS SES Console
2. **Configure AWS credentials** (one of the following):
   - Environment variables: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
   - AWS CLI configuration (`~/.aws/credentials`)
   - IAM role (for EC2/ECS deployments)

3. **Required IAM permissions:**
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ses:SendEmail",
        "ses:SendRawEmail"
      ],
      "Resource": "*"
    }
  ]
}
```

### Choosing a provider

| provider | transport | when to use |
|---|---|---|
| `resend` | HTTPS POST to the Resend API | **Default choice.** The only one that works where outbound SMTP is blocked — which is the case on most VPS hosts, DigitalOcean included. Needs `pip install 'users[resend]'`. |
| `ses` | HTTPS (boto3) | You already run on AWS. Also unaffected by SMTP blocks. |
| `smtp` | SMTP over implicit TLS (port 465) | Local development, or a host you know permits outbound SMTP. |

⚠️ **Check that outbound SMTP works before choosing `smtp`.** Many providers block ports
25/465/587 by default and do not announce it; sends then fail with a connection timeout at
request time, long after deployment. Test from the host itself:

```bash
nc -zv smtp.gmail.com 465     # times out if blocked
```

Whichever provider you pick, sending as your own domain requires **SPF and DKIM DNS
records** for it. Without them mail is delivered to spam, which looks like success from the
application's side.

### Environment Variables

```bash
# Email Configuration
EMAIL_ENABLED=True
EMAIL_PROVIDER=resend
EMAIL_SENDER_EMAIL=noreply@yourdomain.com
EMAIL_SENDER_NAME=Your App Name

# provider="resend"
RESEND_API_KEY=re_xxxxxxxxxxxx

# provider="ses"
AWS_REGION=us-east-1

# Password Reset
PASSWORD_RESET_URL_TEMPLATE=https://yourapp.com/reset-password?token={token}
```

### Security Features

Both the password reset and email verification flows share these properties:

- **Hashed at rest**: only a SHA-256 digest of each token is stored. The raw token
  exists in the email and nowhere else, so a database dump, leaked backup or SQL
  injection yields no usable link
- **Token expiration**: reset tokens expire after 1 hour, verification tokens after 24
- **One-time use**: tokens are burned on success and cannot be replayed
- **Email enumeration prevention**: the request endpoints always return success,
  whether or not the address belongs to an account
- **Secure token generation**: 256 bits of entropy from `secrets.token_urlsafe()`
- **Token invalidation**: issuing a new token deletes any outstanding ones

### Disable Email for Testing

During development or testing, you can disable email sending:

```python
email_config = EmailConfig(
    enabled=False  # Emails won't be sent, but tokens will be logged
)
```

When disabled, the reset token will be logged to the console instead of sent via email.

## Email Addresses Are Case-Insensitive

Addresses are trimmed and lowercased before they are stored or matched, so
`Manzoor@Example.com`, `manzoor@example.com` and `MANZOOR@EXAMPLE.COM` are one
account everywhere: registration, login, password reset and verification.

Domains are case-insensitive per RFC 5321, and while the local part is formally
case-sensitive, no mail provider treats it that way. PostgreSQL compares strings
case-sensitively, so without this the same person could hold two accounts and a
password reset could silently miss the one it did not match - silently, because
the endpoint is deliberately enumeration-safe and reports success either way.

Normalization happens in two places: a `BeforeValidator` on every schema that
carries an address, and again in `SQLAlchemyUserRepository`, so a caller that
builds a `UserCreate` by hand cannot bypass it. `normalize_email()` is exported
if you need the same canonical form in your own code.

```python
from users import normalize_email

normalize_email("  Manzoor@Example.COM ")  # "manzoor@example.com"
```

`username` is **not** normalized - it is a display name, and you may want to
preserve its casing. If you want usernames case-insensitive too, that is your
application's call.

### Migrating existing data

**Rows written before this change may hold mixed case, and those users will not
be found at login until they are backfilled.** Apply
`migrations/0002_normalize_email_case.py`.

If two accounts differ only by case, the migration aborts and names them rather
than half-applying:

```
RuntimeError: Cannot normalize email case: these addresses map to more than one account.

  dupe@example.com <- 2 accounts: 4:Dupe@Example.com, 5:dupe@example.com
```

Deciding which account survives is not something a migration should guess at.
Merge or delete the duplicates - checking which one owns the real data, including
rows in your own tables keyed on the user id - then run it again.

## Email Verification

New signups are emailed a verification link. Confirming it sets `is_verified`
and, by default, promotes the account from `pending` to `active`.

### Setup

```python
from users import setup_users_package, EmailConfig, VerificationConfig

setup_users_package(
    secret_key="your-secret-key",
    database_url="postgresql://user:pass@localhost/db",
    email_config=EmailConfig(
        provider="resend",
        api_key=os.getenv("RESEND_API_KEY"),
        sender_email="noreply@yourdomain.com",
        sender_name="Your App",
    ),
    verification_config=VerificationConfig(
        verification_url_template="https://yourapp.com/verify-email?token={token}",
        require_verified_email=True,
    ),
)
```

### Configuration

| Setting | Default | Effect |
|---|---|---|
| `send_verification_on_register` | `True` | Email a verification link from `create_user()` |
| `auto_activate_on_verify` | `True` | Move a `pending` user to `active` on verification. Set `False` to keep an admin approval step after verification |
| `require_verified_email` | `False` | Refuse login until the address is verified |
| `verification_token_ttl_hours` | `24` | Verification link lifetime |
| `password_reset_token_ttl_hours` | `1` | Reset link lifetime |
| `verification_url_template` | `None` | URL containing a `{token}` placeholder. Without one the email carries the bare token |

### Flow

```
POST /users/register        -> status=pending, is_verified=false, email sent
                               (status, is_superuser and roles in the request
                                body are ignored - see UserRegister)

# user clicks the link, your frontend reads ?token= and posts it back
POST /users/verify-email    {"token": "..."}
                            -> is_verified=true, status=active

POST /users/login           -> access token

# link expired or never arrived
POST /users/verify-email/resend  {"email": "user@example.com"}
```

`verify-email/resend` always returns success, whether or not the address exists,
so it cannot be used to enumerate accounts. Issuing a new token invalidates any
previous one.

### Keeping an admin approval step

With `auto_activate_on_verify=False`, verification proves the address but leaves
the account `pending`, and an admin still has to activate it:

```python
VerificationConfig(auto_activate_on_verify=False)
```

`POST /users/{user_id}/verify` remains available as an admin override that marks
a user verified without a token. A `pending` account is made active too. A
suspended or inactive account keeps its status and its suspension details:
lifting a suspension stays with `/reactivate` or `PUT`.

### Database migration

Email verification adds one table, `users.email_verification_tokens`. A ready
Alembic revision is in `migrations/0001_add_email_verification_tokens.py`:

```bash
cp migrations/0001_add_email_verification_tokens.py <your-project>/alembic/versions/
# set down_revision to your current head, then
alembic upgrade head
```

It creates the table and deletes the rows in `users.password_reset_tokens`.
Those rows hold plaintext tokens that digest lookup can no longer match, so they
are unusable but would still hand out a working reset link to anyone who reads
the table. Anyone mid-reset requests a new link.

For a brand new database, `setup_users_package(create_tables=True)` now creates
the `users` schema before the tables, so no manual `CREATE SCHEMA` is needed.

Users who registered before this change have `is_verified = false`. Leave
`require_verified_email` off until you have either backfilled them or asked them
to verify, or they will be locked out.

## Changing an Email Address

Users can change their own email address once an app turns it on. It's **off by
default**: until then `POST /users/me/email` returns 403, and `PUT /users/me`
refuses `email` either way. Admins can always change an address through
`PUT /users/{user_id}`.

### Setup

```python
VerificationConfig(
    allow_email_change=True,
    email_change_url_template="https://yourapp.com/account/email/{action}?token={token}",
)
```

`{action}` is `confirm`, `cancel` or `revert`. Your frontend reads the token and
posts it to the matching endpoint below. Without a template the emails carry the
bare token.

### Configuration

| Setting | Default | Effect |
|---|---|---|
| `allow_email_change` | `False` | Let users change their own email address |
| `email_change_revert_ttl_days` | `7` | How long the old address can undo an applied change |
| `email_change_url_template` | `None` | URL with `{action}` and `{token}` placeholders for the three links |

Confirm and cancel links last `verification_token_ttl_hours`.

### Flow

```
POST /users/me/email   {"current_password": "...", "new_email": "new@example.com"}
                       (logged in)
    -> new address:     confirm link
    -> current address: notice with a cancel link
       the account keeps its current address for now

POST /users/me/email/confirm   {"token": "..."}     (no login: the token is the proof)
    -> email = new address, is_verified = true
    -> outstanding reset and verification links stop working
    -> old address: notice with a revert link, valid for 7 days

POST /users/email/cancel   {"token": "..."}     (no login)
    -> pending change dropped, password reset forced

POST /users/email/revert   {"token": "..."}     (no login)
    -> old address restored and verified, every other link invalidated,
       password reset forced (the reset link goes to the restored address)
```

**Why cancel and revert reset the password:** a change request needs the current
password, so a change the owner didn't make means someone else knows it. The
password is replaced with a random one nobody knows, and a normal reset link is
sent to the account's address.

Other safeguards:
- A new request replaces a pending one but never removes a live revert link, so
  a second change can't take away the owner's way back.
- A link only works for its own action: a cancel link can't confirm.
- The new address is checked again when the change is confirmed, in case it was
  registered in the meantime.
- If another account has taken the old address by the time of a revert, the
  revert is refused with 409 and the owner is told to contact an administrator.
- A suspended account can't confirm, cancel or revert a change: only an admin
  acts on it. Each link is refused with 403 and nothing changes. The link isn't
  used up, so one that is still live works again after reactivation.

A cancel or revert also ends every session already open, as any password change
does. See [Revoking Access Tokens](#revoking-access-tokens).

### Database migration

Email change adds one table, `users.email_change_tokens`:

```bash
cp migrations/0003_add_email_change_tokens.py <your-project>/alembic/versions/
# set down_revision to your current head, then
alembic upgrade head
```

It only creates the table. For a new database, `setup_users_package(create_tables=True)`
creates it along with the others.

## Cleaning Up When a User Is Deleted

`delete_user()` (and so `DELETE /users/{user_id}`) removes the user and their
tokens. Your own tables are your app's to handle. If they reference `users.id`
with `ON DELETE CASCADE` there's nothing to do. Otherwise, or to keep some rows
and anonymize them, register a callback at startup:

```python
from users import configure_user_deletion

def on_user_delete(db, user):
    db.query(Review).filter(Review.user_id == user.id).update({"user_id": None})
    db.query(Favorite).filter(Favorite.user_id == user.id).delete()

configure_user_deletion(on_user_delete=on_user_delete)
```

- It runs inside `delete_user()`, in the same transaction, after the user's
  tokens are removed and before the user row is. The user row is still there,
  so the callback can read it.
- It gets the SQLAlchemy session and the `User`. It can be a plain function or
  an `async def`.
- **Don't commit in it.** If it raises, the whole delete is rolled back, its own
  writes included, and the exception reaches the caller.
- One callback per app. `configure_user_deletion(None)` removes it.

No callback means no change: the delete works as it always has.

## Suspending an Account

Suspension is a reversible admin action that the user is told about. It's also
the step before an admin delete.

```http
POST /users/{user_id}/suspend
{"reason": "Repeated spam in comments"}
```

- The reason is optional. It's stored with the time of the suspension and
  returned on the user (`suspension_reason`, `suspended_at`).
- The user is emailed that their account is suspended, with the reason if
  there is one and how to reach an admin. Email is best effort: a failed send
  doesn't undo the suspension.
- A suspended user can't log in (401), and tokens already issued stop working.
  They don't come back after a reactivation: the user logs in again.
- A suspended user can't reset their password by email. A reset request sends
  nothing and gets the same reply as an unknown address, and a reset link sent
  before the suspension is refused (403) but stays valid until it expires, so
  it works again if the account is reactivated in time.
- The same goes for email-change links: a suspended account can't confirm,
  cancel or revert a change (403), so anything the user wants to do there has
  to happen before the suspension.
- An admin can't suspend their own account, and can't change their own
  `status` through `PUT /users/{user_id}` either (400).
- The only active admin can't be suspended, deactivated or set back to
  `pending`, through either route (409, "Can't suspend or deactivate the only
  active admin"). Otherwise no admin could sign in.
- A `pending` account can't be suspended, through either route (409).
  Reactivating makes an account active, so it would skip approval and email
  verification. Deactivate or delete a pending account instead.
- `POST /users/{user_id}/reactivate` lifts the suspension and clears the reason
  and time. The account goes back to the status it had when it was suspended
  (returned on the user as `status_before_suspension`), so an inactive account
  stays inactive. A self-delete request it had was cancelled by the suspension,
  so it stays inactive with no request and isn't purged. Only a move
  back to `active` emails the user. Accounts suspended before migration 0006
  have nothing recorded and become active, as before.

Setting `status` through `PUT /users/{user_id}` does the same: moving to
`suspended` suspends with no reason, and moving from `suspended` clears the
reason. Only a move to `active` sends the reactivation email.

**Admin delete needs a suspended or inactive account.** `DELETE /users/{user_id}`
on any other account returns 409, "Suspend or deactivate the account before
deleting it". The delete runs the [delete hook](#cleaning-up-when-a-user-is-deleted).

### Configuration

| Setting | Default | Effect |
|---|---|---|
| `admin_delete_requires_suspension` | `True` | Refuse an admin delete unless the account is suspended or inactive. `False` restores the old behaviour |
| `suspension_contact` | `None` | How a suspended user can reach you, e.g. `"support@example.com"`. Without it the email says to contact an admin |

Both are `VerificationConfig` fields.

### Database migration

Suspension adds two nullable columns to `users.users`:

```bash
cp migrations/0004_add_suspension_fields.py <your-project>/alembic/versions/
# set down_revision to your current head, then
alembic upgrade head
```

Accounts already suspended keep their status, with no reason or time.

## Deleting Your Own Account

Users can delete their own account once an app turns it on. It's **off by
default**: until then the endpoints below return 403.

The account isn't deleted straight away. It's deactivated at once, and deleted
for good once a period ends, with an emailed link to undo it until then:

1. **Request:** `POST /users/me/delete` with `{"current_password": ...}`. The
   account becomes `inactive`, so the caller's token stops working and login is
   refused ("Your account is scheduled for deletion..."). An email goes out with
   a **confirm** link and a **keep** link. Until the request is confirmed, the
   refusal points to both links; after that, to the restore link.
2. **Keep** (`POST /users/delete/keep`): cancels the request. The account is
   active again. It takes the keep link's token **or the confirm link's**, so
   the page an app shows for the Delete link can also offer "Keep my account
   instead" by posting the same token here. A keep token can't confirm.
3. **Confirm** (`POST /users/delete/confirm`): the purge date moves to
   `account_deletion_grace_days` from now, and an email goes out with a
   **restore** link. Unconfirmed requests are purged too, after
   `account_deletion_unconfirmed_days`.
4. **Restore** (`POST /users/delete/restore`): cancels a confirmed request any
   time before the purge.
5. **Purge:** `purge_due_deletions()` deletes for good every account whose date
   has passed, runs the [delete hook](#cleaning-up-when-a-user-is-deleted), and
   emails the user that it's done. The address can then be registered again.

The token routes need no login: the emailed token is the proof. Each token works
once, and only for its own step, except that keep also takes the confirm token.

**Time zone of the emailed date.** The request and confirm emails give the
purge date. Send the client's IANA zone as an optional `time_zone` on
`POST /users/me/delete` and `POST /users/delete/confirm`, and the email gives
the date in that zone and names it ("15 December 2026 (America/Chicago time)").
Without one, or with a name the server doesn't know, it's in UTC as before;
an unknown name is ignored, never refused. Each call uses its own zone, since
the confirm link may be opened on another device. Nothing is stored, and
`purge_at` in the responses stays UTC. On iOS the zone is
`TimeZone.current.identifier`; in a browser,
`Intl.DateTimeFormat().resolvedOptions().timeZone`.

An admin can't remove the last active admin this way, or through
`DELETE /users/{user_id}`. If an admin changes the account's status while a
request is pending (reactivates it, or suspends it, through `PUT` or
`/suspend`), the admin's decision wins: the request and its links are cancelled
at once, and the user isn't emailed about it. The emailed links then answer
400 like any spent link. A request left from before 0.9.2 whose account an
admin had already moved out of `inactive` is cancelled when one of its links is
used, and the link answers 409, telling the user an admin changed their
account.

So that an admin can see a request before overriding it, the admin user routes
(`GET /users/`, `GET /users/{user_id}`, `PUT /users/{user_id}`, and the verify,
suspend and reactivate routes) return `pending_deletion` on each user:

```json
"pending_deletion": {
  "state": "requested",
  "requested_at": "2026-12-02T18:04:11",
  "confirmed_at": null,
  "purge_at": "2026-12-16T18:04:11"
}
```

`state` is `requested` or `confirmed`. It's `null` when there's no request, when
self-delete is off (the table isn't read), and whenever the account isn't
`inactive`, since the purge drops the request then. So the response to a
`PUT` that sets the account `active` already shows the request as gone. A user's
own routes (`/users/me`) don't include it.

### Setup

```python
VerificationConfig(
    allow_self_delete=True,
    account_deletion_url_template="https://yourapp.com/account/delete/{action}?token={token}",
)
```

`{action}` is `confirm`, `keep` or `restore`. Your frontend reads the token and
posts it to the matching endpoint. Without a template the emails carry the bare
token.

**Schedule the purge.** The package has no scheduler. Run it from yours, as
often as you like; it's safe to run repeatedly and from more than one place:

```python
from users import purge_due_deletions

async def purge_deleted_accounts():
    db = SessionLocal()
    try:
        await purge_due_deletions(db)
    finally:
        db.close()

scheduler.add_job(purge_deleted_accounts, "interval", hours=1)
```

A delete that fails, for example because the delete hook raises, is logged and
tried again on the next run.

### Configuration

| Setting | Default | Effect |
|---|---|---|
| `allow_self_delete` | `False` | Let users delete their own account |
| `account_deletion_unconfirmed_days` | `14` | Days from the request until an unconfirmed request is purged |
| `account_deletion_grace_days` | `14` | Days from confirming until the account is purged |
| `account_deletion_url_template` | `None` | URL with `{action}` and `{token}` placeholders for the three links |

Each request stores its own purge date, so changing these later doesn't move a
request already made.

### Database migration

**Only needed if you turn self-delete on.** It creates two tables and changes
nothing else. Nothing else in the package reads them, so you can upgrade first
and run this when you turn the feature on:

```bash
cp migrations/0005_add_account_deletions.py <your-project>/alembic/versions/
# set down_revision to your current head, then
alembic upgrade head
```

## Scopes

A scope is a separate set of accounts in the same database, such as one per
tenant. Every account belongs to exactly one scope. Email and username are
unique within a scope, so the same address can hold one account in each.

### Turning scopes on

Scopes are **off by default**, and stay off after upgrading until your app turns
them on:

```python
from users import configure_scope

configure_scope()  # or configure_scope(enabled=True, request_scope=...)
```

Off, the package behaves as it did before scopes. Every account is in the
default scope, `""`. A request body or a `UserCreate` naming any other scope is
refused with 400, "Scopes are not enabled", so nobody can create a second
account for an address. Naming `""` is allowed. Migration 0007 is still needed
to upgrade (see below), but it changes nothing for an app that leaves scopes
off.

### Naming the scope

The public flows take an optional `scope` in the request body: register,
login, password reset, and resending verification.

```http
POST /users/login
{"email": "sam@example.com", "password": "...", "scope": "acme"}
```

Login puts the account's scope in the token, next to its id. After that, every
authenticated request is for the token's scope, so the routes behind a login
take no scope. The links in emails carry tokens that name one account, so they
need none either. A token for an account in one scope can't be used as an
account in another.

In server code, `UserCreate` and `UserService.get_user_by_email(email, scope)`
take the scope too.

### Telling the package the request's scope

If your app knows which scope a request belongs to, for example from its
subdomain, register a function that returns it when you turn scopes on:

```python
from users import configure_scope

def request_scope(request):
    host = request.headers.get("host", "")
    return host.split(".")[0] if host.endswith(".example.com") else None

configure_scope(enabled=True, request_scope=request_scope)
```

When it returns a scope, a token issued in another scope is refused (401), and
a request body that names another scope is refused (400). When it returns
`None`, the body's scope and the token's scope stand. The function may be
async.

With scopes on and no such function, anyone can name any scope in the body. That's fine
for login and password reset, which still need the account's password or
inbox. **Open registration is different:** `POST /users/register` would create
an account in any scope the caller names. An app with scopes should register a
request-scope function, or leave `/register` out and create accounts from its
own route with `create_user(trusted=True)`.

### Email links per scope

If each scope has its own address, such as a subdomain per tenant, register a
function that returns the base URL for a scope, and write the URL templates as
paths starting with `/`:

```python
configure_scope(
    enabled=True,
    base_url=lambda scope: f"https://{scope}.example.com" if scope else "https://example.com",
)
configure_verification(VerificationConfig(
    verification_url_template="/verify-email?token={token}",
    email_change_url_template="/account/email/{action}?token={token}",
    account_deletion_url_template="/account/delete/{action}?token={token}",
))
app.include_router(create_user_router(password_reset_url_template="/reset?token={token}"))
```

A template starting with `/` gets the base URL of the account's scope in front:
password reset, verification, email change and account deletion. Absolute
templates are used as they are, so nothing changes until you write a path. The
function may be async. Because it maps a scope to an address, scope values can
be stable ids rather than tenant names.

A path template with no base URL for the scope is a misconfiguration: that
email isn't sent, and the error is logged, as with any failed send. The request
itself still succeeds.

### Admin routes

With scopes on, an admin who isn't a superuser only acts on accounts in their
own scope. This covers every admin route: list, get, `PUT`, verify, suspend,
reactivate, delete and permissions. An account in another scope gets the same
404 as one that doesn't exist, so its id gives nothing away.

- `GET /users/` lists only the caller's scope. `scope_filter` naming another
  scope gets 403.
- A superuser acts across scopes. `GET /users/` lists every scope, or one with
  `?scope_filter=<scope>` (`?scope_filter=` for the default scope).
- `is_superuser` is global, and only a superuser changes it or roles (#72).
- The boundary is on the routes. Server code calling `UserService` directly is
  trusted, as before, so an app building its own member endpoints applies its
  own checks.

With scopes off, admins act on every account as before, and `scope_filter`
naming any scope but `""` gets 400.

### Custom repositories

`get_user_by_email` and `get_user_by_username` on `UserRepositoryInterface`
take an optional `scope`. The service passes it only when it isn't the default,
so a custom repository written before scopes keeps working in an app that
doesn't use them. To use scopes with one, add the parameter and filter on it.

### Database migration

`migrations/0007_add_user_scope.py` adds the `scope` column (non-null, default
`""`) and moves uniqueness from `email` and `username` to `(scope, email)` and
`(scope, username)`:

```bash
cp migrations/0007_add_user_scope.py <your-project>/alembic/versions/
# set down_revision to your current head, then
alembic upgrade head
```

It finds the existing uniqueness on `email` and `username` by column, so it
works whether your schema came from the package's `create_all` or from your own
SQL (use the file from 0.8.1 or later). It's required even if you leave scopes off: the column is on the `User` model,
so every user query fails without it. Existing accounts land in the default
scope, and with scopes off every account stays there, so email and username
stay unique as before. A downgrade aborts,
naming the accounts, if an email or username is used in more than one scope.

## Revoking Access Tokens

An access token stops working (401) before it expires when:

- the account's password is reset or changed, by any route, or replaced by an
  email-change cancel or revert;
- the account comes back from `suspended` or `inactive`. Until then the token is
  refused because of the status.

Each account has a `token_version`, and login puts it in the token as `ver`. A
token is refused once the account's version has moved on. The version isn't in any
API response.

**After `POST /users/change-password`** the token it was called with stops working
too. The response carries a new one (`access_token`, `token_type`, `expires_in`,
next to `message`): store it to keep this device signed in. An app that ignores
it sends the user back to the login page.

**Setting a password in your own code** revokes tokens too if you assign
`user.hashed_password` on a `User`. A bulk `Query.update()` or raw SQL doesn't:
add 1 to `token_version` in the same statement. A custom repository has to do the
same in `set_password()`, and whenever an account returns to `active`.

### Apps that make or check tokens themselves

- **Checking:** if you call `verify_token()` instead of using the package's
  dependencies, add the check, or revoked tokens keep working there:

  ```python
  from users import token_is_current

  if not token_is_current(token_data, user):
      raise HTTPException(status_code=401, detail="Could not validate credentials")
  ```

- **Making:** put the version in the token, as `token_version=user.token_version`
  to `create_access_token()` or as the claim `ver` if you encode it yourself.
  **Without it, the package refuses every token you make for an account once its
  password has changed**, new ones included.

### Database migration

`migrations/0008_add_user_token_version.py` adds the `token_version` column
(non-null, default 0):

```bash
cp migrations/0008_add_user_token_version.py <your-project>/alembic/versions/
# set down_revision to your current head, then
alembic upgrade head
```

It's required: the column is on the `User` model, so every user query fails
without it. The upgrade signs nobody out. Tokens from before it count as version
0, so they work until they expire or are revoked.

## Rate Limits

On by default, per account:

- **Login:** after 10 wrong passwords within 15 minutes, login for that account
  is paused for 15 minutes. It answers 429 with a `Retry-After` header, even for
  the right password. A correct login before that clears the count, and a
  password reset by email lifts the pause at once. Devices already signed in
  keep working. Someone who knows the address can cause a pause on purpose.
- **Emails:** `POST /users/password-reset/request` and
  `POST /users/verify-email/resend` each send one account at most 1 email a
  minute and 5 an hour, counted from the first. Over that, the reply is the same
  and nothing is sent. The link sent last keeps working.

The 429 shows that the address has an account. Registration already does.

| `VerificationConfig` field | Default | Effect |
|---|---|---|
| `login_max_attempts` | `10` | Wrong passwords before the pause. `0` turns it off |
| `login_lockout_minutes` | `15` | How long they are counted for, and how long the pause lasts |
| `email_min_interval_seconds` | `60` | Shortest time between two emails of a kind. `0` turns it off |
| `email_max_per_hour` | `5` | Emails of a kind per hour. `0` turns it off |

**Not covered:** one address trying a few passwords on many accounts, and mass
registration. Limit those per address at your gateway.

**In your own code:**

- `login()` and `authenticate_user()` on `UserService` apply the login limit. An
  app that checks passwords itself isn't covered.
- `request_password_reset()` and `resend_verification_email()` send every time,
  so an admin's action is never dropped. If your own route lets anyone call one,
  pass `limited=True`.
- A custom repository has no limits until it implements `count_attempt()` and
  `clear_attempts()`.

### Database migration

`migrations/0009_add_rate_limits.py` adds one table, `users.rate_limits`:

```bash
cp migrations/0009_add_rate_limits.py <your-project>/alembic/versions/
# set down_revision to your current head, then
alembic upgrade head
```

It's required unless `login_max_attempts`, `email_min_interval_seconds` and
`email_max_per_hour` are all `0`: without the table, every login fails.

## Models

### User Model
```python
{
    "id": 1,
    "email": "user@example.com",
    "username": "john_doe",
    "first_name": "John",
    "last_name": "Doe",
    "status": "active",
    "is_superuser": false,
    "is_verified": true,
    "created_at": "2023-01-01T00:00:00Z",
    "updated_at": "2023-01-01T00:00:00Z",
    "last_login": "2023-01-01T00:00:00Z",
    "suspension_reason": null,
    "suspended_at": null,
    "status_before_suspension": null,
    "scope": "",
    "roles": ["user", "viewer"]
}
```

### Token Response
```python
{
    "access_token": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...",
    "token_type": "bearer",
    "expires_in": 3600
}
```

## Testing

Run tests with pytest:

```bash
# Install the package with its test dependencies, from a clone
pip install -e ".[dev,resend]"

# Run tests, on SQLite
pytest

# The same on several cores
pytest -n auto

# Run with coverage
pytest --cov=users

# Run specific test file
pytest tests/test_auth.py
```

To run the suite on PostgreSQL, set `USERS_TEST_DATABASE_URL` to a server whose
user can create databases. This also turns on `tests/test_migrations.py`, which
is skipped on SQLite. Tests run in throwaway databases that are dropped
afterwards; the database in the URL isn't changed.

```bash
docker run -d --name users-test-pg -e POSTGRES_PASSWORD=test -p 127.0.0.1:55432:5432 postgres:16-alpine
USERS_TEST_DATABASE_URL=postgresql+psycopg2://postgres:test@localhost:55432/postgres pytest -n auto
```

CI runs both on every pull request and on pushes to `dev` and `master`
(`.github/workflows/ci.yml`).

## Examples

Check the `examples/` directory for complete example applications:

- `basic_fastapi_app.py` - Simple FastAPI app with authentication
- `advanced_fastapi_app.py` - Advanced app with RBAC and permissions

Run examples:
```bash
cd examples
python basic_fastapi_app.py
# or
python advanced_fastapi_app.py
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Run tests and ensure they pass
6. Submit a pull request

## Security Considerations

- Always use a strong, random secret key in production
- Use HTTPS in production
- Regularly rotate JWT secret keys
- Implement proper CORS policies
- Use environment variables for sensitive configuration
- Enable database connection encryption in production
- The package limits failed logins and emails per account (see
  [Rate Limits](#rate-limits)). Limit requests per address at your gateway: the
  package doesn't
- A password reset or change revokes the access tokens already issued (see
  [Revoking Access Tokens](#revoking-access-tokens)). If you decode tokens
  yourself, check `ver` too
- Access tokens carry the user's email (`sub`) and id (`uid`). A token is only
  accepted for the account it was issued to, so if an account is deleted and
  its address registered again, the old account's tokens don't reach the new
  one. Tokens issued before v0.6.1 have no `uid` and are accepted until they
  expire. If you decode tokens yourself, check `uid` too

## License

MIT License - see LICENSE file for details.

## Support

- GitHub Issues: Report bugs and request features
- Documentation: See `/docs` endpoint when running the API
- Examples: Check the `examples/` directory

## Upgrading

Migrations are a chain: copy every one you don't have yet into your
`alembic/versions/`, point the first one's `down_revision` at your current
head, and run `alembic upgrade head` once.

| Version | Migration | Needed | Also check |
|---|---|---|---|
| v0.3.0 | `0001_add_email_verification_tokens` | Required | Clears old password-reset tokens; users mid-reset request a new link |
| v0.3.0 | `0002_normalize_email_case` | Required if any stored address has capitals | Aborts, naming them, if two accounts differ only by case |
| v0.5.0 | `0003_add_email_change_tokens` | Required | Custom repositories need four new methods |
| v0.6.0 | `0004_add_suspension_fields` | Required | `DELETE /users/{user_id}` now needs a suspended or inactive account; custom repositories need `set_status` |
| v0.6.1 | none | | |
| v0.7.0 | `0005_add_account_deletions` | Only if you turn self-delete on | Admin delete refuses the last active admin |
| v0.7.1 | none | | `get_current_active_user` and `get_current_verified_user` refuse with 403, not 400, and per-status messages |
| v0.7.2 | none | | `PUT /users/{user_id}`: only a superuser changes `is_superuser` or `roles`; nobody changes their own status, `is_superuser` or `roles` |
| v0.7.3 | `0006_add_status_before_suspension` | Required: the column is on `User`, so every user query fails without it | `/reactivate` returns an account to its earlier status, not always `active` |
| v0.8.0 | `0007_add_user_scope` (use the 0.8.1 file) | Required, even with scopes off: the column is on `User`, so every user query fails without it | Scopes stay off until `configure_scope()`. Custom repositories: `get_user_by_email` / `get_user_by_username` take an optional `scope` |
| v0.8.1 | none new; a fixed `0007_add_user_scope` | Replace a 0007 copied from 0.8.0 | 0007 works whatever the existing unique index or constraint on `email` / `username` is called |
| v0.8.2 | none | | A suspended account can't reset its password by email; `/password-reset/confirm` refuses it with 403 |
| v0.8.3 | none | | A suspended account can't confirm, cancel or revert an email change; each link is refused with 403 |
| v0.9.0 | none | | Admin user routes return `AdminUserResponse`, with `pending_deletion`. Custom repositories: new `get_account_deletions(user_ids)`, with a default built on `get_account_deletion` |
| v0.9.1 | none | | New dependency `tzdata`. Custom email services: the two self-delete emails may get a `time_zone` keyword |
| v0.9.2 | none | | An admin reactivating or suspending an account cancels its pending self-delete request and links; a request's links answer 409 if an admin has already moved the account out of `inactive` |
| v0.9.3 | none | | The verification and password-reset emails are plain text, with the app's `sender_name` in the subject. `POST /users/delete/keep` also takes the confirm token |
| v0.9.4 | none | | The account notices (suspension, reactivation, email change, deletion) have new subjects and first lines that name the app (`sender_name`) |
| v0.10.0 | `0008_add_user_token_version` | Required: the column is on `User`, so every user query fails without it | Needs Python 3.11. Store the token `POST /users/change-password` returns. An app that makes or checks tokens itself must handle `ver` ([details](#revoking-access-tokens)). Custom repositories: `set_password` must add 1 to `token_version` |
| v0.10.0 | `0009_add_rate_limits` | Required unless all the limits are set to 0: every login fails without it | Login can answer 429. Custom repositories: `count_attempt` and `clear_attempts`, or there are no limits |

Each version's details are in the changelog below.

## Changelog

### v0.10.0 (Latest)
- 🔒 A **password reset or change revokes the access tokens** already issued to
  the account. So does its return from `suspended` or `inactive`. Before, they
  worked until they expired. `POST /users/change-password` returns a new token
  for the device that made the change. New: `token_is_current()`, for apps that
  check tokens themselves. The upgrade signs nobody out. See
  [Revoking Access Tokens](#revoking-access-tokens) (#7)
- 🔒 **Limits on failed logins and account emails**, on by default. Login for an
  account pauses for 15 minutes after 10 wrong passwords (429), and the public
  routes send it at most 1 reset and 1 verification email a minute, 5 of each an
  hour. See [Rate Limits](#rate-limits) (#6)
- ⚠️ Needs **Python 3.11** or later; 3.8 to 3.10 are end of life (#12)
- 🐘 **Two migrations needed:** `0008_add_user_token_version` and
  `0009_add_rate_limits`

### v0.9.4
- 🐛 The eight **account notices** (suspended, reactivated, the three for an
  email change and the three for a deletion) now name the app (`sender_name`)
  in the subject and in the first line, and no longer start with a blank line.
  Their generic subjects, such as "Your Account Has Been Suspended", read like
  phishing, and the suspension notice went to Junk. Method signatures are
  unchanged (#116)
- No migration

### v0.9.3
- 🐛 The **verification** (signup) and **password reset** emails are now plain
  text, like every other email the package sends, and their subjects name the
  app (`sender_name`): "Verify your email address for <app>", "Reset your
  <app> password". Their old HTML, a styled button with the link repeated as
  bare text, went to Junk while the plain-text emails reached the Inbox.
  Method signatures are unchanged (#111)
- ✨ `POST /users/delete/keep` also takes the request's **confirm** token, so
  an app's page for the Delete link can offer to keep the account instead.
  The reverse isn't possible: a keep token still can't confirm (#112)
- No migration

### v0.9.2
- 🐛 An admin status change now **cancels a pending self-delete request at
  once**. Reactivating or suspending an account with a request (through
  `PUT /users/{user_id}` or `/suspend`) removes the request and its links in
  the same step. Before, they lasted until the purge date: the links still
  worked, and lifting a suspension, which puts the account back to
  `inactive` (#75), brought the request back with its old purge date. Now
  the account stays inactive with no request and isn't purged. The user isn't
  emailed about the cancellation (#94)
- 🐛 A confirm link for an account an admin had moved out of `inactive`
  worked: it emailed "your account will be deleted", though the purge then
  kept the account. Confirm, keep and restore now refuse such a request with
  409 and cancel it. With #94 this only happens to requests left from before
  the upgrade (#93)
- No migration

### v0.9.1
- Self-delete emails can give the purge date in the **user's time zone**.
  `AccountDeletionRequest` and `AccountDeletionTokenAction` take an optional
  `time_zone` (IANA name); the request and confirm emails then show the date
  in it, named, instead of in UTC, which put the date a day out for evening
  requests west of UTC. Unknown names are ignored. Nothing is stored (#96)
- Custom email services: `send_account_deletion_requested` and
  `send_account_deletion_confirmed` get a `time_zone` keyword, but only when
  the client sent a valid zone. One that doesn't accept it keeps working until
  a client sends one
- New dependency: `tzdata`, so zones resolve where the system has no zone files
- No migration

### v0.9.0
- Admin user routes now say when an account has a **pending self-delete
  request**: `pending_deletion` gives its state (`requested` or `confirmed`),
  dates and `purge_at`. Before, an admin couldn't tell a user's own request from
  an account an admin deactivated, and setting it back to active silently
  cancelled the user's request. Read only with `allow_self_delete` on, and only
  for inactive accounts. New schemas `AdminUserResponse` and `PendingDeletion`
  (#92)
- The login refusal for an account scheduled for deletion now names the links
  that apply: confirm or keep before the request is confirmed, restore after.
  It used to mention only keep or restore, though the confirm link still works
  (#92)
- No migration

### v0.8.3
- 🔒 A **suspended** account could still confirm, cancel or revert an email
  change, since those links need no login. `POST /users/me/email/confirm`,
  `POST /users/email/cancel` and `POST /users/email/revert` now refuse a link
  whose account is suspended with 403 and the suspension message, before
  anything changes: the address and password stay as they are and the link is
  left unused, so one still live after reactivation works again. Other
  statuses are unchanged (#87)
- No migration

### v0.8.2
- 🔒 A **suspended** account could still set a new password by email.
  `POST /users/password-reset/request` now sends nothing for a suspended
  account and replies exactly as for an unknown address, so the reply doesn't
  reveal the status. `POST /users/password-reset/confirm` refuses a link whose
  account is suspended with 403 and the suspension message, and leaves the
  link unused, which covers links sent before the suspension. Pending,
  inactive and scheduled-for-deletion accounts reset as before (#86)
- Cancelling or reverting an email change on a suspended account still makes
  the old password stop working, but no reset link goes out until the account
  is reactivated. From 0.8.3 they are refused outright (#87)
- No migration

### v0.8.1
- 🐛 `migrations/0007_add_user_scope.py` failed on a `users` schema not built
  by the package's `create_all`, e.g. one created from raw SQL with
  `email ... UNIQUE` (a constraint named `users_email_key`, and no
  `ix_users_users_email` index): "index ix_users_users_email does not exist".
  It now finds the existing uniqueness on `email` and `username` by column,
  whatever it's called, so it works on both. The revision id is unchanged: the
  old file can't have succeeded on such a database, and on a `create_all`
  schema the result is the same. **If you copied 0007 from 0.8.0, replace it
  with this one** before running it (#83)
- No code changes

### v0.8.0
- 🏢 **Scopes, off by default:** every account belongs to a scope, and email
  and username are unique within it, so the same address can hold one account
  per scope. An app turns them on with `configure_scope()`. Until it does,
  nothing changes: every account is in the default scope, `""`, and a body
  naming another scope is refused (400). With scopes on, register, login,
  password reset and resending verification take an optional `scope` in the
  body. See [Scopes](#scopes) (#70)
- Tokens carry the account's scope next to its id, and are matched to the
  account by id. A token for one scope can't be used in another. Tokens issued
  before the upgrade count as the default scope until they expire
- With scopes on, the admin routes only act on accounts in the caller's own
  scope unless the caller is a superuser. Another scope's account gets 404.
  `GET /users/` takes `scope_filter`; only a superuser can name another scope
  with it
- `configure_scope(base_url=...)` gives each scope its own base URL for email
  links. A URL template that starts with `/` gets the base URL of the
  account's scope in front; absolute templates work as before
- `configure_scope(enabled=True, request_scope=...)` also lets an app say
  which scope a request belongs to. A token or a body naming another scope is then refused
- `UserResponse` includes `scope`. `UserRepositoryInterface.get_user_by_email`
  and `get_user_by_username` take an optional `scope`; custom repositories
  without it keep working in apps that don't use scopes
- 🐘 **Migration needed, even with scopes off:** `migrations/0007_add_user_scope.py`
  adds the column and moves the unique indexes on email and username to
  `(scope, email)` and `(scope, username)`. Required, because the column is on
  `User`

### v0.7.3
- 🐛 `POST /users/{user_id}/reactivate` puts an account back to the status it
  had when it was suspended, instead of always making it active. Suspending an
  inactive account and reactivating it used to bring it back. The status is
  returned on the user as `status_before_suspension`, and only a move to
  `active` sends the reactivation email (#75)
- 🐘 **Migration needed, even though this is a patch release:**
  `migrations/0006_add_status_before_suspension.py` adds one nullable column
  to `users.users`. Run it before deploying 0.7.3: the column is on the `User`
  model, so every user query fails without it. Custom repositories need nothing new; one that doesn't
  record the status gets today's behaviour

### v0.7.2
- ⚠️ **Behaviour change:** changing `is_superuser` or `roles` through
  `PUT /users/{user_id}` now needs a superuser (403 otherwise), and nobody can
  change their own (400). Sending the value the account already has isn't a
  change, so admin pages that send the whole user back keep working. The only
  active admin keeps `is_superuser` (409). `UserService.update_user()` takes an
  optional `actor`; called without one, from server code, it behaves as before
  apart from the last-admin rule (#72)
- 🐛 `PUT /users/{user_id}` refuses a change to your own `status` (400), as
  `/suspend` already did, and neither route can suspend, deactivate or set
  back to `pending` the only active admin (409). Before, an admin could lock
  every admin out through `PUT` (#66)
- 🐛 `POST /users/{user_id}/verify` makes an account active only if it was
  `pending`. It used to lift a suspension with no email and leave
  `suspended_at` set, and to bring back inactive accounts (#67)
- 🐛 A `pending` account can't be suspended, through `/suspend` or `PUT`
  (409). Suspending it and reactivating it made it active without approval or
  a verified address. Deactivate or delete a pending account instead (#68)
- No schema change, so no migration

### v0.7.1
- ⚠️ **Behaviour change:** `get_current_active_user` and
  `get_current_verified_user` now refuse with a **403** instead of a 400. A
  valid token for an account that isn't allowed in is a refusal, not a bad
  request
- `get_current_active_user` now gives the same message login gives for the
  account's status ("Your account has been suspended. Please contact an
  admin.", "Your account is pending admin approval.", and so on) instead of
  "Inactive user" for every one. Apps that match on 400 or "Inactive user"
  need updating. `UserService.status_refusal(user)` returns that message, or
  `None` for an active account (#61)

### v0.7.0
- 🗑️ **Self-service account deletion**, off by default. Turn it on with
  `VerificationConfig(allow_self_delete=True)`. `POST /users/me/delete` (with
  the current password) deactivates the account at once and emails confirm and
  keep links; confirming starts a grace period with a restore link. Accounts
  are deleted for good by `purge_due_deletions()`, which your app schedules,
  and the address can then be registered again. See
  [Deleting Your Own Account](#deleting-your-own-account) (#29)
- New endpoints: `POST /users/me/delete`, `POST /users/delete/confirm`,
  `POST /users/delete/keep`, `POST /users/delete/restore`
- 🐘 **Migration only if you turn self-delete on:**
  `migrations/0005_add_account_deletions.py` creates two tables and changes
  nothing else. Apps that leave the feature off can upgrade without it
- ⚠️ **Behaviour change:** `DELETE /users/{user_id}` refuses to delete the only
  active superuser, with a 409
- `UserRepositoryInterface` has seven new methods for self-delete. They aren't
  abstract, so custom repositories keep working and need them only to turn
  self-delete on
- 📋 New [Upgrading](#upgrading) section: each version's migration, whether
  it's required, and what else to check

### v0.6.1
- 🛡️ Access tokens now carry the user id (`uid`) next to the email, and a
  token is accepted only for the account it was issued to. Before, a token
  issued to a deleted account worked for a new account registered with the
  same address until it expired. Tokens issued before this release have no
  `uid` and still work until they expire, so nobody is logged out. Apps that
  decode tokens themselves should check `uid` too (#55)

### v0.6.0
- ⏸️ **Suspension with a reason.** `POST /users/{user_id}/suspend` takes an
  optional `reason`, stores it with the time (`suspension_reason`,
  `suspended_at`, returned on the user) and emails the user.
  `POST /users/{user_id}/reactivate` makes the account active again, clears
  both and emails the user. A status change through `PUT /users/{user_id}`
  does the same. `suspension_contact` sets how the email says to reach you.
  See [Suspending an Account](#suspending-an-account) (#48)
- 🧹 **Delete hook:** `configure_user_deletion(on_user_delete=...)` runs your
  app's cleanup inside `delete_user()`, in the same transaction, before the
  user row is deleted. If it raises, nothing is deleted. See
  [Cleaning Up When a User Is Deleted](#cleaning-up-when-a-user-is-deleted) (#49)
- ⚠️ **Behaviour change:** `DELETE /users/{user_id}` now refuses an `active` or
  `pending` account with a 409, "Suspend or deactivate the account before
  deleting it". Suspend or deactivate first, or set
  `VerificationConfig(admin_delete_requires_suspension=False)` for the old
  behaviour (#48)
- 🐘 **Migration needed:** `migrations/0004_add_suspension_fields.py` adds two
  nullable columns to `users.users`. Run it when you upgrade, even if you never
  suspend anyone: the model reads both columns
- ⚠️ **Breaking for custom repositories:** `UserRepositoryInterface` has a new
  abstract method, `set_status`. `SQLAlchemyUserRepository` implements it

### v0.5.1
- 🐛 **Behaviour change:** login now refuses a `suspended` account with a 401,
  "Your account has been suspended. Please contact an admin.", as it already
  did for `inactive`. Before, a suspended user got a token and then a 400
  "Inactive user" from every route that needs an active account (#32)

### v0.5.0
- 📮 **Self-service email change**, off by default. Turn it on with
  `VerificationConfig(allow_email_change=True)`. The change needs the current
  password and is applied only once the new address confirms it. The old
  address gets a cancel link while the change is pending, and a revert link
  (`email_change_revert_ttl_days`, default 7) once it's applied. Cancel and
  revert both force a password reset. See
  [Changing an Email Address](#changing-an-email-address) (#41)
- New endpoints: `POST /users/me/email`, `POST /users/me/email/confirm`,
  `POST /users/email/cancel`, `POST /users/email/revert`
- 🐘 **Migration needed:** `migrations/0003_add_email_change_tokens.py` creates
  `users.email_change_tokens`. Run it when you upgrade, even if you leave email
  change off: `delete_user()` now clears that table and fails without it
- ⚠️ **Breaking for custom repositories:** `UserRepositoryInterface` has four
  new abstract methods: `create_email_change_token`, `get_email_change_token`,
  `mark_email_change_token_as_used` and `delete_user_email_change_tokens`.
  `SQLAlchemyUserRepository` implements them
- `PUT /users/me`'s refusal of `email` now points to `POST /users/me/email`

### v0.4.3
- 🛡️ **Behaviour change:** `PUT /users/me` now refuses a request that includes
  `email`, with a 400, and applies nothing from it. Changing the email there
  skipped the password check, sent no confirmation to the new address and left
  `is_verified` set. Admins can still change a user's email through
  `PUT /users/{user_id}`. Clients that send `email` to `PUT /users/me` should
  stop. A guarded self-service email change is planned (#41) (#42)

### v0.4.2
- 🐛 Fixed `last_login` never being saved: it stayed `NULL` for every user.
  `login()` now records it once the login succeeds and a token is issued, so a
  correct password on a `pending`, `inactive` or unverified account no longer
  counts. `authenticate_user()` no longer sets it. Custom
  `UserRepositoryInterface` implementations need the new `touch_last_login()`
  method. No schema change, so no migration is needed (#2)

### v0.4.1
- ✉️ **Behaviour change:** completing a password reset now marks the address
  verified, since the reset link proves control of the inbox just as a
  verification link does. Any outstanding verification links are invalidated.
  `status` is left alone, even with `auto_activate_on_verify`, so a `pending`
  account still needs approval. Before this, an unverified user who reset their
  password had to verify separately before `require_verified_email` let them
  log in (#24)
- 🐛 Fixed `delete_user()` failing with a foreign-key error for any user holding
  an email verification or password reset token, which in practice meant every
  self-registered user. It now deletes those tokens first, in the same
  transaction. No schema change, so no migration is needed (#21)
- 📌 Depend on `sqlalchemy[asyncio]` rather than `sqlalchemy`. SQLAlchemy 2.1
  no longer installs `greenlet`, so `import users` failed on any fresh install
  without it. Environments built earlier usually still have it, and break only
  on their next clean build (#26)

### v0.4.0
- 🛡️ **Breaking:** `UserService.create_user()` is now untrusted by default. It
  resets `status`, `is_superuser` and `roles` unless called with `trusted=True`,
  so a register route that passes a `UserCreate` body through can no longer
  create an active superuser. Seed scripts, admin tooling and register routes
  that activate users on purpose must pass `trusted=True`, or new users come out
  `pending` with no roles. See [Writing your own register route](#writing-your-own-register-route)

### v0.3.0
- 📧 Email addresses are now normalized to trimmed lowercase on both storage and
  lookup, so case can no longer split one mailbox across two accounts or make a
  password reset silently miss. Exported as `normalize_email()`.
  **Existing mixed-case rows need `migrations/0002_normalize_email_case.py`**
- ✉️ Added email verification for new signups: `POST /users/verify-email` and
  `POST /users/verify-email/resend`, the `EmailVerificationToken` model and
  `EmailVerificationConfirm` / `EmailVerificationResend` schemas
- ⚙️ Added `VerificationConfig` to control activation and login policy
- 🔒 Reset and verification tokens are now stored as SHA-256 digests rather than
  in plaintext. **Outstanding password reset links stop working on upgrade**
- 🛡️ `POST /users/register` now takes `UserRegister`, which ignores `status`,
  `is_superuser` and `roles`; `PUT /users/me` now takes `UserSelfUpdate`. Both
  previously accepted `UserCreate`/`UserUpdate` and allowed self-escalation
- 🐛 Fixed `change_password()` silently discarding the new password, and
  `verify_user()` silently discarding `is_verified` — both routed through
  `UserUpdate`, which has no such fields
- 🐛 Fixed `confirm_password_reset()` reaching into the repository's session
- 🐘 `create_tables()` now issues `CREATE SCHEMA IF NOT EXISTS` before creating
  tables. The models are schema-qualified (`schema='users'`), so bootstrapping a
  fresh PostgreSQL database previously failed with `InvalidSchemaName`
- 📌 Pinned `bcrypt<4.1` — passlib 1.7.4 raises `ValueError` on every hash with
  bcrypt 4.1+ — and declared the `pydantic[email]` extra that `EmailStr` needs

### v0.2.0
- 📧 Added email service integration with AWS SES
- 🔑 Added password reset functionality
- 🔒 Enhanced security with token expiration and one-time use
- 📚 Updated documentation with email integration examples
- ✨ Added `PasswordResetRequest`, `PasswordResetConfirm`, and `PasswordChange` schemas
- 🗃️ Added `PasswordResetToken` database model

### v0.1.0
- Initial release
- JWT authentication
- User management
- Role-based access control
- SQLAlchemy support
- FastAPI integration
- Comprehensive test suite