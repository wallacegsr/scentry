"""How sure the scanner is of a finding

Revision ID: 0019
Revises: 0018
Created: 2026-12-05 12:00:00

Semgrep, Bandit and zizmor rate how sure they are that a rule found a real problem:
high, medium or low. A finding keeps that; existing ones get it on their next scan.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0019'
down_revision = '0018'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('confidence', sa.String(length=10), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_column('confidence')
