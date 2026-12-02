"""Remove only the split-tunnel tag migration, with the panel stopped."""

import sys

import sqlalchemy as db

from .DatabaseConnection import ConnectionString


def migrate_down(engine):
    metadata = db.MetaData()
    with engine.begin() as connection:
        for name in ("SplitTunnelTagMembers", "SplitTunnelTags"):
            db.Table(name, metadata).drop(connection, checkfirst=True)


if __name__ == "__main__":
    if sys.argv[1:] != ["--down"]:
        raise SystemExit("Usage: python -m modules.SplitTunnelTagMigration --down")
    migrate_down(db.create_engine(ConnectionString("wgdashboard")))
