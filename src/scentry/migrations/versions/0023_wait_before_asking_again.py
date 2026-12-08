"""When a model is asked again, after it turned a request down

Revision ID: 0023
Revises: 0022
Created: 2026-12-07 16:00:00

A model that is overloaded, or over its provider's quota, isn't asked every minute: each
try waits longer than the last, and a daily quota used up is waited out.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0023'
down_revision = '0022'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('ai_state', schema=None) as batch_op:
        batch_op.add_column(sa.Column('wait_until', sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('ai_state', schema=None) as batch_op:
        batch_op.drop_column('wait_until')
