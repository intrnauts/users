"""Give every account a token version, so its access tokens can be revoked (#7).

Copy this file into your project's alembic/versions/ directory, set
down_revision to your current head, then run `alembic upgrade head`.

users.users gets a non-null integer column, token_version, defaulting to 0.
Tokens issued before the upgrade carry no version and count as 0, so nobody is
signed out by it.

Required: the column is on the User model, so every user query fails without it.

Downgrading drops the column. Tokens that were revoked and haven't expired work
again under the older package.

Revision ID: 0008_user_token_version
"""

from alembic import op
import sqlalchemy as sa

revision = "0008_user_token_version"
down_revision = "0007_user_scope"
branch_labels = None
depends_on = None

SCHEMA = "users"

def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("token_version", sa.Integer(), nullable=False, server_default="0"),
        schema=SCHEMA,
    )

def downgrade() -> None:
    op.drop_column("users", "token_version", schema=SCHEMA)
