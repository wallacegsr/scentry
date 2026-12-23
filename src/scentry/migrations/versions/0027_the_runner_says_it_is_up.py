"""The runner says it is up

Revision ID: 0027
Revises: 0026
Created: 2026-12-23 12:00:00

One row the runner writes to every half minute, so that the portal can say when it isn't
running and scans wait for nothing.

And passwords written into the code are blanked in what was stored before Scentry did that
to each scan's results (masking.py): in the findings of repositories, their reports, and
what the AI's models answered about them. A fixed finding isn't scanned again, so its
excerpt would have kept one for good.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

from scentry import masking

revision = '0027'
down_revision = '0026'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'runner_state',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('seen_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    masking.clean_stored(op.get_bind())


def downgrade() -> None:
    op.drop_table('runner_state')
