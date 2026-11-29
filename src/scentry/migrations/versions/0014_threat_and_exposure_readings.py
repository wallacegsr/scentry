"""Barkley's Threat and Exposure readings on scans, and announcing an app by them

Revision ID: 0014
Revises: 0013
Created: 2026-11-28 10:00:00

A target's own score threshold for announcements becomes an Exposure level: a threshold
of 90 or more (announce sooner) is medium, 40 or less (only the worst) is threats only,
anything between is the default again.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0014'
down_revision = '0013'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.add_column(sa.Column('readings', sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column('logic', sa.String(length=100), nullable=True))
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.add_column(sa.Column('notify_exposure', sa.String(length=10), nullable=True))
    op.execute("UPDATE targets SET notify_exposure = CASE "
               "WHEN notify_score_below >= 90 THEN 'medium' "
               "WHEN notify_score_below <= 40 THEN 'none' END "
               "WHERE notify_score_below IS NOT NULL")
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.drop_column('notify_score_below')


def downgrade() -> None:
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.add_column(sa.Column('notify_score_below', sa.Integer(), nullable=True))
    op.execute("UPDATE targets SET notify_score_below = CASE notify_exposure "
               "WHEN 'medium' THEN 90 WHEN 'none' THEN 40 END "
               "WHERE notify_exposure IS NOT NULL")
    with op.batch_alter_table('targets', schema=None) as batch_op:
        batch_op.drop_column('notify_exposure')
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_column('logic')
        batch_op.drop_column('readings')
