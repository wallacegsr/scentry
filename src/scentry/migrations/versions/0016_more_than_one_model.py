"""More than one model: an answer from each

Revision ID: 0016
Revises: 0015
Created: 2026-12-01 09:00:00

Up to three models can be set up, and each answers on its own: a finding or a scan keeps
one note per model (slot) instead of one in all. Notes so far were the first model's.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0016'
down_revision = '0015'
branch_labels = None
depends_on = None

# 0007 left the old constraint unnamed: Postgres named it itself, SQLite didn't, and batch
# mode names what it reflects with this so it can be dropped.
NAMING = {"uq": "uq_%(table_name)s_%(column_0_name)s"}
OLD = "ai_notes_kind_subject_id_key"  # Postgres's name for it


def _old_name() -> str:
    for uc in sa.inspect(op.get_bind()).get_unique_constraints('ai_notes'):
        if sorted(uc['column_names']) == ['kind', 'subject_id']:
            return uc['name'] or 'uq_ai_notes_kind'
    return OLD


def upgrade() -> None:
    old = _old_name()
    with op.batch_alter_table('ai_notes', schema=None, naming_convention=NAMING) as batch_op:
        batch_op.add_column(sa.Column('slot', sa.Integer(), server_default='1', nullable=False))
        batch_op.drop_constraint(old, type_='unique')
        batch_op.create_unique_constraint('uq_ai_notes_subject_slot',
                                          ['kind', 'subject_id', 'slot'])


def downgrade() -> None:
    # One note per finding or scan again: the first model's stays.
    op.execute("DELETE FROM ai_notes WHERE slot <> 1")
    with op.batch_alter_table('ai_notes', schema=None) as batch_op:
        batch_op.drop_constraint('uq_ai_notes_subject_slot', type_='unique')
        batch_op.drop_column('slot')
        batch_op.create_unique_constraint(OLD, ['kind', 'subject_id'])
