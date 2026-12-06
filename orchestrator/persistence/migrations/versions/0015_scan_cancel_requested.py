"""cancelamento de scan que persiste ao restart da stack

O cancelamento de um pentest não podia morar só no cliente nem só na fila do arq:
quando a stack do shield subia de novo, o worker re-executava o job do zero e a
execução que o operador tinha "parado" voltava a rodar, sem jeito de parar.

Esta coluna grava o pedido de cancelamento no Postgres. O `run_scan_job` a checa no
início e não retoma um scan cancelado; o abort do arq para o job que está rodando.
Nos dois casos o scan fecha como `canceled` em vez de reviver.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-06

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("scans") as batch:
        batch.add_column(
            sa.Column(
                "cancel_requested",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("scans") as batch:
        batch.drop_column("cancel_requested")
