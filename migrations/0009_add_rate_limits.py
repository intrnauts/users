"""Add rate limits on failed logins and account emails (#6).

Copy this file into your project's alembic/versions/ directory, set
down_revision to your current head, then run `alembic upgrade head`.

Creates one table, users.rate_limits, with a row per account and action, and
changes nothing existing. It references users with ON DELETE CASCADE, so
deleting a user removes its rows.

Required, or every login fails, unless the app turns all the limits off
(login_max_attempts, email_min_interval_seconds and email_max_per_hour at 0).

Downgrading drops the table: any login pause in force ends.

Revision ID: 0009_rate_limits
"""

from alembic import op
import sqlalchemy as sa

revision = "0009_rate_limits"
down_revision = "0008_user_token_version"
branch_labels = None
depends_on = None

SCHEMA = "users"

def upgrade() -> None:
    op.create_table(
        "rate_limits",
        sa.Column("user_id", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("action", sa.String(length=50), nullable=False),
        sa.Column("window_started_at", sa.DateTime(), nullable=False),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.Column("last_at", sa.DateTime(), nullable=False),
        sa.Column("blocked_until", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], [f"{SCHEMA}.users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("user_id", "action"),
        schema=SCHEMA,
    )

def downgrade() -> None:
    op.drop_table("rate_limits", schema=SCHEMA)
