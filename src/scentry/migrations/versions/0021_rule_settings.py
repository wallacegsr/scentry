"""A rule's setting for every repository

Revision ID: 0021
Revises: 0020
Created: 2026-12-05 16:00:00

A rule can be turned off, or its findings given another severity, everywhere. A finding
keeps the severity its scanner reported beside the one it has: so far, the same.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = '0021'
down_revision = '0020'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'rule_settings',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('scanner', sa.String(length=50), nullable=False),
        sa.Column('rule_id', sa.String(length=300), nullable=False),
        sa.Column('severity', sa.String(length=10), nullable=True),
        sa.Column('off', sa.Boolean(), nullable=False),
        sa.Column('note', sa.Text(), nullable=False),
        sa.Column('changed_by', sa.String(length=200), nullable=False),
        sa.Column('changed_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('scanner', 'rule_id'),
    )
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.add_column(sa.Column('reported_severity', sa.String(length=10), nullable=True))
    op.execute("UPDATE findings SET reported_severity = severity")


def downgrade() -> None:
    with op.batch_alter_table('findings', schema=None) as batch_op:
        batch_op.drop_column('reported_severity')
    op.drop_table('rule_settings')
