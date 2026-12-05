"""Suggestions from the models' answers

Revision ID: 0022
Revises: 0021
Created: 2026-12-05 18:30:00

A model's answer keeps the one before it when it is asked again, so one model's two
answers can agree; and a suggestion a person turns down is remembered.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0022'
down_revision = '0021'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'ai_dismissals',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('target_id', sa.Integer(), nullable=False),
        sa.Column('finding_id', sa.Integer(), nullable=True),
        sa.Column('scanner', sa.String(length=50), nullable=True),
        sa.Column('rule_id', sa.String(length=300), nullable=True),
        sa.Column('dismissed_by', sa.String(length=200), nullable=False),
        sa.Column('dismissed_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['target_id'], ['targets.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    with op.batch_alter_table('ai_dismissals', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_ai_dismissals_target_id'), ['target_id'],
                              unique=False)
    with op.batch_alter_table('ai_notes', schema=None) as batch_op:
        batch_op.add_column(sa.Column('earlier', sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('ai_notes', schema=None) as batch_op:
        batch_op.drop_column('earlier')
    with op.batch_alter_table('ai_dismissals', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_ai_dismissals_target_id'))
    op.drop_table('ai_dismissals')
