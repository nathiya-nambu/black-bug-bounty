import sys
import redis
from sqlalchemy import text

from app.core.config import settings
from app.db.session import sync_engine


def main() -> int:
    # 1. Verify PostgreSQL
    with sync_engine.connect() as conn:
        pg_version = conn.execute(text("SELECT version()")).scalar_one()
        table_count = conn.execute(
            text("SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public'")
        ).scalar_one()

    # 2. Verify Redis with authentication
    r = redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        password=settings.redis_password,
        socket_connect_timeout=5,
    )
    pong = r.ping()

    print(f"PostgreSQL OK | tables_in_public={table_count} | {pg_version.splitlines()[0]}")
    print(f"Redis OK      | ping={pong}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
