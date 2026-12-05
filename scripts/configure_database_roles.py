import os

import psycopg

from psycopg import sql


def configure_roles():

    username = os.environ["APP_DB_USER"]
    password = os.environ["APP_DB_PASSWORD"]

    with psycopg.connect(
        host=os.environ["DB_HOST"],
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=5
    ) as conn:

        with conn.cursor() as cursor:

            cursor.execute(
                "SELECT 1 FROM pg_roles WHERE rolname = %s",
                (username,)
            )

            exists = cursor.fetchone()

            if not exists:

                cursor.execute(
                    sql.SQL(
                        """
                        CREATE ROLE {}
                        LOGIN
                        NOSUPERUSER
                        NOCREATEDB
                        NOCREATEROLE
                        NOREPLICATION
                        NOBYPASSRLS
                        PASSWORD {}
                        """
                    ).format(
                        sql.Identifier(username),
                        sql.Literal(password)
                    )
                )

                print("Application database role created")

            else:

                cursor.execute(
                    sql.SQL(
                        """
                        ALTER ROLE {}
                        LOGIN
                        NOSUPERUSER
                        NOCREATEDB
                        NOCREATEROLE
                        NOREPLICATION
                        NOBYPASSRLS
                        PASSWORD {}
                        """
                    ).format(
                        sql.Identifier(username),
                        sql.Literal(password)
                    )
                )

                print("Application database role updated")

            cursor.execute(
                sql.SQL(
                    """
                    GRANT CONNECT ON DATABASE {}
                    TO {}
                    """
                ).format(
                    sql.Identifier(
                        os.environ["POSTGRES_DB"]
                    ),
                    sql.Identifier(username)
                )
            )

            cursor.execute(
                sql.SQL(
                    "GRANT USAGE ON SCHEMA public TO {}"
                ).format(
                    sql.Identifier(username)
                )
            )

            cursor.execute(
                sql.SQL(
                    """
                    GRANT SELECT, INSERT, UPDATE, DELETE
                    ON TABLE public.incidents
                    TO {}
                    """
                ).format(
                    sql.Identifier(username)
                )
            )

            cursor.execute(
                sql.SQL(
                    """
                    GRANT USAGE, SELECT
                    ON SEQUENCE public.incidents_id_seq
                    TO {}
                    """
                ).format(
                    sql.Identifier(username)
                )
            )

    print("Database least-privilege configuration completed")


if __name__ == "__main__":
    configure_roles()