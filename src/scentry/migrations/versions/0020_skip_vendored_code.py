"""Skip vendored code

Revision ID: 0020
Revises: 0019
Created: 2026-12-05 14:00:00

A repository can have its findings in someone else's code kept in it (node_modules/,
vendor/, minified files) suppressed as third party code. Off until it's turned on.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0020'
down_revision = '0019'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('targets', schema=None) as batch_op:
        # sa.false(), not sa.text('0'): Postgres won't take 0 for a boolean.
        batch_op.add_column(sa.Column('skip_vendored', sa.Boolean(), server_default=sa.false(),
                                      nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.drop_column('skip_vendored')
