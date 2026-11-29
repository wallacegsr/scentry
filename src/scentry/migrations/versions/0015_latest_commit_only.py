"""Why a scan fetched a repository's latest commit only

Revision ID: 0015
Revises: 0014
Created: 2026-11-29 10:00:00

A repository too big to clone whole is fetched as its latest commit: the scan says why.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0015'
down_revision = '0014'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.add_column(sa.Column('shallow', sa.String(length=300), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('scans', schema=None) as batch_op:
        batch_op.drop_column('shallow')
