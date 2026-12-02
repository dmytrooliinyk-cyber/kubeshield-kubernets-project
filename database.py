import os
import psycopg

def get_connection():
    return psycopg.connect(
        host=os.getenv("DB_HOST","localhost"),
        port=5432,
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=5
    )

def initialize_database():
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id SERIAL PRIMARY KEY,
                    title VARCHAR(200) NOT NULL,
                    description TEXT NOT NULL,

                    severity VARCHAR(20) NOT NULL
                        CHECK (severity IN (
                            'low',
                            'medium',
                            'high',
                            'critical'
                        )),

                    source VARCHAR(100) NOT NULL,

                    status VARCHAR(20) NOT NULL
                        DEFAULT 'open'
                        CHECK (status IN (
                            'open',
                            'investigating',
                            'resolved'
                        )),

                    created_at TIMESTAMPTZ
                        DEFAULT CURRENT_TIMESTAMP
                )
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_incidents_severity
                ON incidents(severity)
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_incidents_status
                ON incidents(status)
            """)
    print("Database initialized siccessfully")

if __name__ == "__main__":
    initialize_database()