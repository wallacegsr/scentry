"""Prompts and scanners in the portal

Revision ID: 0025
Revises: 0024
Created: 2026-12-16 12:00:00

What the AI's models are told can be changed in the portal, each version kept; prompts of
the admin's own are answered beside the explanation or review (an answer's prompt_id; 0
for those). And each scanner can be turned off there, with the version the runner has and
the newest released.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0025'
down_revision = '0024'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'prompts',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('kind', sa.String(length=10), nullable=False),
        sa.Column('key', sa.String(length=40), nullable=True),
        sa.Column('name', sa.String(length=100), nullable=False),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('scanner', sa.String(length=50), nullable=True),
        sa.Column('rule', sa.String(length=300), nullable=True),
        sa.Column('subject', sa.String(length=10), nullable=True),
        sa.Column('base', sa.String(length=64), nullable=True),
        sa.Column('changed_by', sa.String(length=200), nullable=False),
        sa.Column('changed_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('key'),
    )
    op.create_table(
        'prompt_versions',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('prompt_id', sa.Integer(), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('body', sa.Text(), nullable=False),
        sa.Column('changed_by', sa.String(length=200), nullable=False),
        sa.Column('changed_at', sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['prompt_id'], ['prompts.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('prompt_id', 'version'),
    )
    with op.batch_alter_table('prompt_versions', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_prompt_versions_prompt_id'), ['prompt_id'],
                              unique=False)
    op.create_table(
        'scanner_state',
        sa.Column('name', sa.String(length=50), nullable=False),
        sa.Column('off', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('changed_by', sa.String(length=200), nullable=True),
        sa.Column('changed_at', sa.DateTime(), nullable=True),
        sa.Column('env_off', sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column('installed', sa.String(length=60), nullable=True),
        sa.Column('problem', sa.Text(), nullable=True),
        sa.Column('probed_at', sa.DateTime(), nullable=True),
        sa.Column('latest', sa.String(length=60), nullable=True),
        sa.Column('latest_at', sa.DateTime(), nullable=True),
        sa.Column('latest_error', sa.Text(), nullable=True),
        sa.Column('checked_at', sa.DateTime(), nullable=True),
        sa.Column('requested_at', sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('name'),
    )
    with op.batch_alter_table('ai_notes', schema=None) as batch_op:
        batch_op.add_column(sa.Column('prompt_id', sa.Integer(), server_default='0',
                                      nullable=False))
        batch_op.add_column(sa.Column('prompt_version', sa.Integer(), nullable=True))
        batch_op.drop_constraint('uq_ai_notes_subject_slot', type_='unique')
        batch_op.create_unique_constraint('uq_ai_notes_subject_slot_prompt',
                                          ['kind', 'subject_id', 'slot', 'prompt_id'])


def downgrade() -> None:
    # One note per model again: the explanations and reviews stay, the admin's own
    # prompts' answers go with the prompts.
    op.execute("DELETE FROM ai_notes WHERE prompt_id <> 0")
    with op.batch_alter_table('ai_notes', schema=None) as batch_op:
        batch_op.drop_constraint('uq_ai_notes_subject_slot_prompt', type_='unique')
        batch_op.drop_column('prompt_version')
        batch_op.drop_column('prompt_id')
        batch_op.create_unique_constraint('uq_ai_notes_subject_slot',
                                          ['kind', 'subject_id', 'slot'])
    # A finding a turned-off scanner's setting suppressed has nothing left to open it.
    op.execute("UPDATE findings SET status = 'open', suppression_reason = NULL, "
               "suppression_note = NULL, suppressed_by = NULL "
               "WHERE status = 'suppressed' AND suppression_reason = 'scanner_turned_off'")
    op.drop_table('scanner_state')
    with op.batch_alter_table('prompt_versions', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_prompt_versions_prompt_id'))
    op.drop_table('prompt_versions')
    op.drop_table('prompts')
