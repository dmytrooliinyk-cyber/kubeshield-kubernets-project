import logging
import psycopg

from fastapi import APIRouter, HTTPException, Query
from psycopg.rows import dict_row

from database import get_connection
from models import IncidentCreate, IncidentUpdate
from models import Severity, IncidentStatus


router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"]
)

logger = logging.getLogger(__name__)


@router.post("", status_code=201)
def create_incident(incident: IncidentCreate):

    try:
        with get_connection() as conn:
            with conn.cursor(row_factory=dict_row) as cursor:

                cursor.execute("""
                    INSERT INTO incidents (
                        title,
                        description,
                        severity,
                        source
                    )
                    VALUES (%s, %s, %s, %s)
                    RETURNING *
                """, (
                    incident.title,
                    incident.description,
                    incident.severity,
                    incident.source
                ))

                return cursor.fetchone()

    except psycopg.Error:
        logger.exception("Failed to create incident")

        raise HTTPException(
            status_code=503,
            detail="Database operation failed"
        )


@router.get("")
def get_incidents(
    severity: Severity | None = None,
    status: IncidentStatus | None = None,
    limit: int = Query(default=100, ge=1, le=500)
):

    try:
        with get_connection() as conn:
            with conn.cursor(row_factory=dict_row) as cursor:

                query = "SELECT * FROM incidents WHERE TRUE"
                parameters = []

                if severity is not None:
                    query += " AND severity = %s"
                    parameters.append(severity)

                if status is not None:
                    query += " AND status = %s"
                    parameters.append(status)

                query += " ORDER BY id DESC LIMIT %s"
                parameters.append(limit)

                cursor.execute(query, parameters)

                return cursor.fetchall()

    except psycopg.Error:
        logger.exception("Failed to retrieve incidents")

        raise HTTPException(
            status_code=503,
            detail="Database operation failed"
        )


@router.get("/stats")
def get_statistics():

    try:
        with get_connection() as conn:
            with conn.cursor(row_factory=dict_row) as cursor:

                cursor.execute("""
                    SELECT
                        severity,
                        COUNT(*) AS count
                    FROM incidents
                    GROUP BY severity
                """)

                severity_stats = cursor.fetchall()

                cursor.execute("""
                    SELECT
                        status,
                        COUNT(*) AS count
                    FROM incidents
                    GROUP BY status
                """)

                status_stats = cursor.fetchall()

                cursor.execute("""
                    SELECT COUNT(*) AS total
                    FROM incidents
                """)

                total = cursor.fetchone()["total"]

                return {
                    "total": total,
                    "by_severity": severity_stats,
                    "by_status": status_stats
                }

    except psycopg.Error:
        logger.exception("Failed to retrieve statistics")

        raise HTTPException(
            status_code=503,
            detail="Database operation failed"
        )


@router.get("/{incident_id}")
def get_incident(incident_id: int):

    try:
        with get_connection() as conn:
            with conn.cursor(row_factory=dict_row) as cursor:

                cursor.execute("""
                    SELECT *
                    FROM incidents
                    WHERE id = %s
                """, (incident_id,))

                incident = cursor.fetchone()

                if incident is None:
                    raise HTTPException(
                        status_code=404,
                        detail="Incident not found"
                    )

                return incident

    except psycopg.Error:
        logger.exception("Failed to retrieve incident")

        raise HTTPException(
            status_code=503,
            detail="Database operation failed"
        )


@router.patch("/{incident_id}")
def update_incident(
    incident_id: int,
    incident: IncidentUpdate
):

    try:
        with get_connection() as conn:
            with conn.cursor(row_factory=dict_row) as cursor:

                cursor.execute("""
                    UPDATE incidents
                    SET status = %s
                    WHERE id = %s
                    RETURNING *
                """, (
                    incident.status,
                    incident_id
                ))

                result = cursor.fetchone()

                if result is None:
                    raise HTTPException(
                        status_code=404,
                        detail="Incident not found"
                    )

                return result

    except psycopg.Error:
        logger.exception("Failed to update incident")

        raise HTTPException(
            status_code=503,
            detail="Database operation failed"
        )


@router.delete("/{incident_id}")
def delete_incident(incident_id: int):

    try:
        with get_connection() as conn:
            with conn.cursor(row_factory=dict_row) as cursor:

                cursor.execute("""
                    DELETE FROM incidents
                    WHERE id = %s
                    RETURNING id
                """, (incident_id,))

                result = cursor.fetchone()

                if result is None:
                    raise HTTPException(
                        status_code=404,
                        detail="Incident not found"
                    )

                return {
                    "status": "deleted",
                    "incident_id": incident_id
                }

    except psycopg.Error:
        logger.exception("Failed to delete incident")

        raise HTTPException(
            status_code=503,
            detail="Database operation failed"
        )