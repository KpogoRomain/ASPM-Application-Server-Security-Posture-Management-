"""settings, system flags, lockout summaries (WP3 step C)

identity_settings   runtime-editable security settings (openapi Settings) and audit_retention_days
system_flags        one-way switches guarded by the primary key (bootstrap_done: atomic first administrator)
login_attempts.summarized_at   blocked attempts are audited in ONE row per lockout window (CHANGELOG 1.2.2)

Revision ID: 0002
Revises: 0001
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table('identity_settings',
    sa.Column('key', sa.String(length=64), nullable=False),
    sa.Column('value', sa.JSON(), nullable=False),
    sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
    sa.Column('updated_by', sa.String(length=36), nullable=True),
    sa.PrimaryKeyConstraint('key')
    )
    op.create_table('system_flags',
    sa.Column('key', sa.String(length=64), nullable=False),
    sa.Column('value', sa.String(length=255), server_default='', nullable=False),
    sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    sa.PrimaryKeyConstraint('key')
    )
    op.add_column('login_attempts', sa.Column('summarized_at', sa.DateTime(timezone=True), nullable=True))
    from aspm_api.identity.grants import apply_app_role_grants
    apply_app_role_grants(op.get_bind())          # the new tables get the application role's privileges too


def downgrade() -> None:
    op.drop_column('login_attempts', 'summarized_at')
    op.drop_table('system_flags')
    op.drop_table('identity_settings')
