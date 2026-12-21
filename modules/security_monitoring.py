from database import get_db_connection


# ==========================================
# SECURITY EVENT LOGGING
# ==========================================

def log_security_event(
    event_type,
    description,
    source_ip=None,
    severity="Low",
    status="Open",
    user_id=None
):
    conn = get_db_connection()

    try:
        # RECORD THE SECURITY EVENT
        conn.execute("""
            INSERT INTO security_events
            (
                event_type,
                description,
                source_ip,
                severity,
                status,
                user_id
            )
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            event_type,
            description,
            source_ip,
            severity,
            status,
            user_id
        ))

        conn.commit()

        # ==========================================
        # REPEATED FAILED LOGIN DETECTION
        # ==========================================

        if event_type == "Failed Login" and source_ip:

            failed_attempts = conn.execute("""
                SELECT COUNT(*)
                FROM security_events
                WHERE event_type = 'Failed Login'
                AND source_ip = ?
                AND created_at >= datetime('now', '-10 minutes')
            """, (source_ip,)).fetchone()[0]

            # DETECT THREE OR MORE FAILED ATTEMPTS

            if failed_attempts >= 3:

                # CHECK WHETHER ALERT ALREADY EXISTS

                existing_alert = conn.execute("""
                    SELECT id
                    FROM security_events
                    WHERE event_type = 'Suspicious Login Activity'
                    AND source_ip = ?
                    AND created_at >= datetime('now', '-10 minutes')
                    LIMIT 1
                """, (source_ip,)).fetchone()

                # CREATE HIGH SEVERITY ALERT ONLY ONCE

                if not existing_alert:

                    conn.execute("""
                        INSERT INTO security_events
                        (
                            event_type,
                            description,
                            source_ip,
                            severity,
                            status,
                            user_id
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (
                        "Suspicious Login Activity",
                        (
                            f"{failed_attempts} failed login attempts "
                            f"detected from IP address {source_ip} "
                            f"within 10 minutes."
                        ),
                        source_ip,
                        "High",
                        "Open",
                        user_id
                    ))

                    conn.commit()

                    print(
                        f"SECURITY ALERT: Suspicious activity "
                        f"detected from {source_ip}"
                    )

        return True

    except Exception as error:

        conn.rollback()

        print("Security Event Logging Error:", error)

        return False

    finally:

        conn.close()