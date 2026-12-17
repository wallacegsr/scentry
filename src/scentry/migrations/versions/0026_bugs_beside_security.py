"""Bugs beside security

Revision ID: 0026
Revises: 0025
Created: 2026-12-17 12:00:00

What a finding is about: security, a bug, or code quality. A bug costs the grade a
quarter of its points and quality none, and a message is sent about either only when
asked for (notify_bugs). Existing findings count as security until their next scan.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0026'
down_revision = '0025'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('kind', sa.String(length=10), server_default='security',
                                      nullable=False))
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.add_column(sa.Column('notify_bugs', sa.Boolean(), nullable=True))


def downgrade() -> None:
    # Nothing older opens a finding suppressed because its scanner is gone.
    op.execute("UPDATE findings SET status = 'open', suppression_reason = NULL, "
               "suppression_note = NULL, suppressed_by = NULL "
               "WHERE status = 'suppressed' AND suppression_reason = 'scanner_removed'")
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.drop_column('notify_bugs')
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_column('kind')
