"""How many times an AI request was sent without an answer

Revision ID: 0017
Revises: 0016
Created: 2026-12-02 09:00:00

A model that is overloaded or unreachable is asked again a minute later: the request
counts its tries, says why the last didn't go through, and is given up after enough.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0017'
down_revision = '0016'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('ai_notes', schema=None) as batch_op:
        batch_op.add_column(sa.Column('tries', sa.Integer(), server_default='0', nullable=False))


def downgrade() -> None:
    with op.batch_alter_table('ai_notes', schema=None) as batch_op:
        batch_op.drop_column('tries')
