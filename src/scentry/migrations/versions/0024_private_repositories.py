"""Which models a repository's findings may go to

Revision ID: 0024
Revises: 0023
Created: 2026-12-10 12:00:00

A private repository's findings go to models on this network only, unless its page says
otherwise: whether GitHub keeps it private is noted at each scan, and whether each model
is local when the ai service starts.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0024'
down_revision = '0023'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.add_column(sa.Column('ai_models', sa.String(length=10), nullable=True))
        batch_op.add_column(sa.Column('private', sa.Boolean(), nullable=True))
    with op.batch_alter_table('ai_state', schema=None) as batch_op:
        batch_op.add_column(sa.Column('local', sa.Boolean(), server_default=sa.false(),
                                      nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('ai_state', schema=None) as batch_op:
        batch_op.drop_column('local')
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.drop_column('private')
        batch_op.drop_column('ai_models')
