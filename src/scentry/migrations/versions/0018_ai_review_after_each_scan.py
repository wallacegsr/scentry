"""A review of each new scan, unasked

Revision ID: 0018
Revises: 0017
Created: 2026-12-02 12:00:00

A target can have its new scans reviewed by a model without anyone pressing Review
(SCENTRY_AI_AUTO_REVIEW, or the target's own setting). Each finished scan records
whether the ai service has looked at it for that; scans from before are left alone.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0018'
down_revision = '0017'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.add_column(sa.Column('ai_review', sa.String(length=10), nullable=True))
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.add_column(sa.Column('ai_auto', sa.String(length=10), nullable=True))
        batch_op.create_index(batch_op.f('ix_scans_ai_auto'), ['ai_auto'], unique=False)
    with op.batch_alter_table('ai_state', schema=None) as batch_op:
        batch_op.add_column(sa.Column('auto_review', sa.String(length=10),
                                      server_default='off', nullable=False))
    # Scans that finished before this aren't reviewed now.
    op.execute("UPDATE scans SET ai_auto = 'stale' WHERE status IN ('done', 'failed')")


def downgrade() -> None:
    with op.batch_alter_table('ai_state', schema=None) as batch_op:
        batch_op.drop_column('auto_review')
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_scans_ai_auto'))
        batch_op.drop_column('ai_auto')
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.drop_column('ai_review')
