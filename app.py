import os
import uuid
import csv
from datetime import datetime
from io import BytesIO, StringIO
from pathlib import Path
from functools import wraps

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    session,
    flash,
    send_file,
    abort,
)

from werkzeug.security import (
    check_password_hash,
    generate_password_hash,
)

from werkzeug.utils import secure_filename

from cryptography.hazmat.primitives.serialization import load_pem_public_key

from config import Config
from database import get_db_connection, init_db

from modules.digital_signature import (
    generate_keys,
    generate_hash,
    sign_file,
    verify_signature,
)

from modules.file_integrity import (
    generate_file_hash,
    verify_file_integrity,
)

from modules.password_analysis import analyze_password

from modules.hash_analysis import (
    generate_text_hash,
    verify_text_integrity,
)

from modules.security_monitoring import log_security_event


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

app = Flask(__name__)
app.config.from_object(Config)

PRIVATE_KEY_DIR = Path(app.root_path) / "instance" / "private_keys"
PRIVATE_KEY_DIR.mkdir(parents=True, exist_ok=True)

init_db()


# ==========================================
# AUTHENTICATION DECORATORS
# ==========================================

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def admin_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please login first.", "warning")
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("dashboard"))

        return function(*args, **kwargs)

    return wrapper


# ==========================================
# HOME
# ==========================================

@app.route("/")
def home():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return redirect(url_for("login"))


# ==========================================
# LOGIN WITH SECURITY MONITORING
# ==========================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        source_ip = request.remote_addr

        conn = get_db_connection()

        try:
            user = conn.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

        finally:
            conn.close()

        if user and check_password_hash(user["password"], password):

            log_security_event(
                event_type="Successful Login",
                description=f"User '{username}' logged in successfully.",
                source_ip=source_ip,
                severity="Low",
                status="Open",
                user_id=user["id"]
            )

            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            flash("Login successful.", "success")

            return redirect(url_for("dashboard"))

        else:

            log_security_event(
                event_type="Failed Login",
                description=f"Failed login attempt for username '{username}'.",
                source_ip=source_ip,
                severity="Medium",
                status="Open",
                user_id=user["id"] if user else None
            )

            flash("Invalid username or password.", "danger")

    return render_template("login.html")


# ==========================================
# REGISTER
# ==========================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("All fields are required.", "danger")
            return redirect(url_for("register"))

        hashed_password = generate_password_hash(password)

        conn = get_db_connection()

        try:

            existing_user = conn.execute("""
                SELECT id
                FROM users
                WHERE username = ? OR email = ?
            """, (username, email)).fetchone()

            if existing_user:
                flash("Username or email already exists.", "warning")
                return redirect(url_for("register"))

            conn.execute("""
                INSERT INTO users
                (username, email, password, role)
                VALUES (?, ?, ?, ?)
            """, (
                username,
                email,
                hashed_password,
                "user"
            ))

            conn.commit()

            flash("Registration successful. Please login.", "success")

            return redirect(url_for("login"))

        except Exception as error:

            conn.rollback()
            print("Registration Error:", error)

            flash("Registration failed.", "danger")

        finally:
            conn.close()

    return render_template("register.html")


# ==========================================
# DASHBOARD
# ==========================================

@app.route("/dashboard")
@login_required
def dashboard():

    conn = get_db_connection()

    try:

        total_events = conn.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()[0]

        total_users = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        total_files = conn.execute(
            "SELECT COUNT(*) FROM files"
        ).fetchone()[0]

    finally:
        conn.close()

    return render_template(
        "dashboard.html",
        total_events=total_events,
        total_users=total_users,
        total_files=total_files
    )


# ==========================================
# SECURITY MONITORING
# ==========================================

@app.route("/security-monitoring")
@admin_required
def security_monitoring():

    search = request.args.get("search", "").strip()
    severity = request.args.get("severity", "").strip()
    status = request.args.get("status", "").strip()
    event_type = request.args.get("event_type", "").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    conn = get_db_connection()

    try:

        query = """
            SELECT
                security_events.id,
                security_events.event_type,
                security_events.description,
                security_events.source_ip,
                security_events.severity,
                security_events.status,
                security_events.created_at,
                users.username
            FROM security_events
            LEFT JOIN users
                ON security_events.user_id = users.id
            WHERE 1=1
        """

        params = []

        if search:

            query += """
                AND (
                    security_events.event_type LIKE ?
                    OR security_events.description LIKE ?
                    OR security_events.source_ip LIKE ?
                    OR users.username LIKE ?
                )
            """

            term = f"%{search}%"
            params.extend([term, term, term, term])

        if severity in ["High", "Medium", "Low"]:
            query += " AND security_events.severity = ?"
            params.append(severity)

        if status in ["Open", "Investigating", "Resolved"]:
            query += " AND security_events.status = ?"
            params.append(status)

        if event_type:
            query += " AND security_events.event_type = ?"
            params.append(event_type)

        if date_from:
            query += " AND date(security_events.created_at) >= date(?)"
            params.append(date_from)

        if date_to:
            query += " AND date(security_events.created_at) <= date(?)"
            params.append(date_to)

        query += " ORDER BY security_events.id DESC"

        events = conn.execute(query, params).fetchall()

        total_events = conn.execute(
            "SELECT COUNT(*) FROM security_events"
        ).fetchone()[0]

        high_events = conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE severity = 'High'"
        ).fetchone()[0]

        medium_events = conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE severity = 'Medium'"
        ).fetchone()[0]

        low_events = conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE severity = 'Low'"
        ).fetchone()[0]

        open_events = conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE status = 'Open'"
        ).fetchone()[0]

        suspicious_ips = conn.execute("""
            SELECT COUNT(DISTINCT source_ip)
            FROM security_events
            WHERE event_type = 'Suspicious Login Activity'
            AND source_ip IS NOT NULL
            AND source_ip != ''
        """).fetchone()[0]

        event_types = conn.execute("""
            SELECT DISTINCT event_type
            FROM security_events
            WHERE event_type IS NOT NULL
            AND event_type != ''
            ORDER BY event_type
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "security_monitoring.html",
        events=events,
        total_events=total_events,
        high_events=high_events,
        medium_events=medium_events,
        low_events=low_events,
        open_events=open_events,
        suspicious_ips=suspicious_ips,
        event_types=event_types,
        search=search,
        selected_severity=severity,
        selected_status=status,
        selected_event_type=event_type,
        date_from=date_from,
        date_to=date_to
    )


# ==========================================
# UPDATE SECURITY EVENT STATUS
# ==========================================

@app.route("/update-security-event/<int:event_id>", methods=["POST"])
@admin_required
def update_security_event(event_id):

    new_status = request.form.get("status", "").strip()

    allowed_statuses = ["Open", "Investigating", "Resolved"]

    if new_status not in allowed_statuses:
        flash("Invalid event status.", "danger")
        return redirect(url_for("security_monitoring"))

    conn = get_db_connection()

    try:

        cursor = conn.execute("""
            UPDATE security_events
            SET status = ?
            WHERE id = ?
        """, (new_status, event_id))

        conn.commit()

        if cursor.rowcount == 0:
            flash("Security event not found.", "warning")
        else:
            flash(f"Event status updated to {new_status}.", "success")

    except Exception as error:

        conn.rollback()
        print("Event Status Update Error:", error)

        flash("Could not update event status.", "danger")

    finally:
        conn.close()

    return redirect(url_for("security_monitoring"))


# ==========================================
# INCIDENT MANAGEMENT
# ==========================================

@app.route("/incident-management")
@admin_required
def incident_management():

    conn = get_db_connection()

    try:

        incidents = conn.execute("""
            SELECT
                id,
                event_type,
                description,
                source_ip,
                severity,
                status,
                created_at
            FROM security_events
            WHERE event_type LIKE 'Incident - %'
            ORDER BY id DESC
        """).fetchall()

        total_incidents = conn.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE event_type LIKE 'Incident - %'
        """).fetchone()[0]

        open_incidents = conn.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE event_type LIKE 'Incident - %'
            AND status = 'Open'
        """).fetchone()[0]

        investigating_incidents = conn.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE event_type LIKE 'Incident - %'
            AND status = 'Investigating'
        """).fetchone()[0]

        resolved_incidents = conn.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE event_type LIKE 'Incident - %'
            AND status = 'Resolved'
        """).fetchone()[0]

    finally:
        conn.close()

    return render_template(
        "incident_management.html",
        incidents=incidents,
        total_incidents=total_incidents,
        open_incidents=open_incidents,
        investigating_incidents=investigating_incidents,
        resolved_incidents=resolved_incidents
    )


# ==========================================
# CREATE INCIDENT
# ==========================================

@app.route("/create-incident", methods=["GET", "POST"])
@admin_required
def create_incident():

    if request.method == "POST":

        incident_type = request.form.get(
            "incident_type", ""
        ).strip()

        description = request.form.get(
            "description", ""
        ).strip()

        source_ip = request.form.get(
            "source_ip", ""
        ).strip()

        severity = request.form.get(
            "severity", ""
        ).strip()

        allowed_severities = ["High", "Medium", "Low"]

        if not incident_type or not description:
            flash("Incident type and description are required.", "danger")
            return redirect(url_for("create_incident"))

        if severity not in allowed_severities:
            flash("Invalid incident severity.", "danger")
            return redirect(url_for("create_incident"))

        conn = get_db_connection()

        try:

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
                f"Incident - {incident_type}",
                description,
                source_ip or None,
                severity,
                "Open",
                session["user_id"]
            ))

            conn.commit()

            flash("Incident created successfully.", "success")

            return redirect(url_for("incident_management"))

        except Exception as error:

            conn.rollback()
            print("Incident Creation Error:", error)

            flash("Could not create incident.", "danger")

        finally:
            conn.close()

    return render_template("create_incident.html")


# ==========================================
# INCIDENT DETAILS
# ==========================================

@app.route("/incident/<int:incident_id>")
@admin_required
def incident_details(incident_id):

    conn = get_db_connection()

    try:

        incident = conn.execute("""
            SELECT *
            FROM security_events
            WHERE id = ?
            AND event_type LIKE 'Incident - %'
        """, (incident_id,)).fetchone()

        if not incident:
            abort(404)

        mitigation_actions = conn.execute("""
            SELECT *
            FROM mitigation
            WHERE event_id = ?
            ORDER BY id DESC
        """, (incident_id,)).fetchall()

        recovery_actions = conn.execute("""
            SELECT *
            FROM recovery
            WHERE event_id = ?
            ORDER BY id DESC
        """, (incident_id,)).fetchall()

    finally:
        conn.close()

    return render_template(
        "incident_details.html",
        incident=incident,
        mitigation_actions=mitigation_actions,
        recovery_actions=recovery_actions
    )


# ==========================================
# UPDATE INCIDENT STATUS
# ==========================================

@app.route("/update-incident/<int:incident_id>", methods=["POST"])
@admin_required
def update_incident(incident_id):

    new_status = request.form.get("status", "").strip()

    allowed_statuses = ["Open", "Investigating", "Resolved"]

    if new_status not in allowed_statuses:
        flash("Invalid incident status.", "danger")
        return redirect(
            url_for("incident_details", incident_id=incident_id)
        )

    conn = get_db_connection()

    try:

        cursor = conn.execute("""
            UPDATE security_events
            SET status = ?
            WHERE id = ?
            AND event_type LIKE 'Incident - %'
        """, (new_status, incident_id))

        conn.commit()

        if cursor.rowcount == 0:
            flash("Incident not found.", "warning")
            return redirect(url_for("incident_management"))

        flash("Incident status updated successfully.", "success")

    except Exception as error:

        conn.rollback()
        print("Incident Status Error:", error)

        flash("Could not update incident status.", "danger")

    finally:
        conn.close()

    return redirect(
        url_for("incident_details", incident_id=incident_id)
    )


# ==========================================
# ADD MITIGATION ACTION
# ==========================================

@app.route("/add-mitigation/<int:incident_id>", methods=["POST"])
@admin_required
def add_mitigation(incident_id):

    action = request.form.get("action", "").strip()
    remarks = request.form.get("remarks", "").strip()

    if not action:
        flash("Mitigation action is required.", "danger")
        return redirect(
            url_for("incident_details", incident_id=incident_id)
        )

    conn = get_db_connection()

    try:

        incident = conn.execute("""
            SELECT id
            FROM security_events
            WHERE id = ?
            AND event_type LIKE 'Incident - %'
        """, (incident_id,)).fetchone()

        if not incident:
            abort(404)

        conn.execute("""
            INSERT INTO mitigation
            (event_id, action, remarks)
            VALUES (?, ?, ?)
        """, (incident_id, action, remarks))

        conn.commit()

        flash("Mitigation action added successfully.", "success")

    except Exception as error:

        conn.rollback()
        print("Mitigation Error:", error)

        flash("Could not add mitigation action.", "danger")

    finally:
        conn.close()

    return redirect(
        url_for("incident_details", incident_id=incident_id)
    )


# ==========================================
# ADD RECOVERY ACTION
# ==========================================

@app.route("/add-recovery/<int:incident_id>", methods=["POST"])
@admin_required
def add_recovery(incident_id):

    action = request.form.get("action", "").strip()
    remarks = request.form.get("remarks", "").strip()

    if not action:
        flash("Recovery action is required.", "danger")
        return redirect(
            url_for("incident_details", incident_id=incident_id)
        )

    conn = get_db_connection()

    try:

        incident = conn.execute("""
            SELECT id
            FROM security_events
            WHERE id = ?
            AND event_type LIKE 'Incident - %'
        """, (incident_id,)).fetchone()

        if not incident:
            abort(404)

        conn.execute("""
            INSERT INTO recovery
            (event_id, action, status, remarks)
            VALUES (?, ?, ?, ?)
        """, (
            incident_id,
            action,
            "Pending",
            remarks
        ))

        conn.commit()

        flash("Recovery action added successfully.", "success")

    except Exception as error:

        conn.rollback()
        print("Recovery Error:", error)

        flash("Could not add recovery action.", "danger")

    finally:
        conn.close()

    return redirect(
        url_for("incident_details", incident_id=incident_id)
    )


# ==========================================
# UPDATE RECOVERY STATUS
# ==========================================

@app.route(
    "/update-recovery/<int:recovery_id>/<int:incident_id>",
    methods=["POST"]
)
@admin_required
def update_recovery(recovery_id, incident_id):

    new_status = request.form.get("status", "").strip()

    allowed_statuses = [
        "Pending",
        "In Progress",
        "Completed"
    ]

    if new_status not in allowed_statuses:
        flash("Invalid recovery status.", "danger")
        return redirect(
            url_for("incident_details", incident_id=incident_id)
        )

    conn = get_db_connection()

    try:

        cursor = conn.execute("""
            UPDATE recovery
            SET status = ?
            WHERE id = ?
            AND event_id = ?
        """, (new_status, recovery_id, incident_id))

        conn.commit()

        if cursor.rowcount == 0:
            flash("Recovery record not found.", "warning")
        else:
            flash("Recovery status updated successfully.", "success")

    except Exception as error:

        conn.rollback()
        print("Recovery Update Error:", error)

        flash("Could not update recovery status.", "danger")

    finally:
        conn.close()

    return redirect(
        url_for("incident_details", incident_id=incident_id)
    )


# ==========================================
# ADMIN PANEL
# ==========================================

@app.route("/admin")
@admin_required
def admin_panel():

    conn = get_db_connection()

    try:
        users = conn.execute("""
            SELECT id, username, email, role, created_at
            FROM users
            ORDER BY id DESC
        """).fetchall()

        total_users = conn.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        total_admins = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin'"
        ).fetchone()[0]

        total_normal_users = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'user'"
        ).fetchone()[0]

        recent_events = conn.execute("""
            SELECT
                security_events.id,
                security_events.event_type,
                security_events.source_ip,
                security_events.severity,
                security_events.status,
                security_events.created_at,
                users.username
            FROM security_events
            LEFT JOIN users ON security_events.user_id = users.id
            ORDER BY security_events.id DESC
            LIMIT 10
        """).fetchall()

    finally:
        conn.close()

    return render_template(
        "admin.html",
        users=users,
        total_users=total_users,
        total_admins=total_admins,
        total_normal_users=total_normal_users,
        recent_events=recent_events
    )


# ==========================================
# UPDATE USER ROLE
# ==========================================

@app.route("/admin/update-role/<int:user_id>", methods=["POST"])
@admin_required
def update_user_role(user_id):

    new_role = request.form.get("role", "").strip()

    if new_role not in ["admin", "user"]:
        flash("Invalid user role.", "danger")
        return redirect(url_for("admin_panel"))

    if user_id == session["user_id"]:
        flash("You cannot change your own role.", "warning")
        return redirect(url_for("admin_panel"))

    conn = get_db_connection()

    try:
        target_user = conn.execute("""
            SELECT id, role FROM users WHERE id = ?
        """, (user_id,)).fetchone()

        if not target_user:
            flash("User not found.", "warning")
            return redirect(url_for("admin_panel"))

        if target_user["role"] == "admin" and new_role == "user":
            admin_count = conn.execute("""
                SELECT COUNT(*) FROM users WHERE role = 'admin'
            """).fetchone()[0]

            if admin_count <= 1:
                flash("Cannot remove the last administrator.", "danger")
                return redirect(url_for("admin_panel"))

        conn.execute(
            "UPDATE users SET role = ? WHERE id = ?",
            (new_role, user_id)
        )
        conn.commit()
        flash("User role updated successfully.", "success")

    except Exception as error:
        conn.rollback()
        print("Role Update Error:", error)
        flash("Could not update user role.", "danger")

    finally:
        conn.close()

    return redirect(url_for("admin_panel"))


# ==========================================
# DELETE USER
# ==========================================

@app.route("/admin/delete-user/<int:user_id>", methods=["POST"])
@admin_required
def delete_user(user_id):

    if user_id == session["user_id"]:
        flash("You cannot delete your own account.", "warning")
        return redirect(url_for("admin_panel"))

    conn = get_db_connection()

    try:
        target_user = conn.execute("""
            SELECT id, role FROM users WHERE id = ?
        """, (user_id,)).fetchone()

        if not target_user:
            flash("User not found.", "warning")
            return redirect(url_for("admin_panel"))

        if target_user["role"] == "admin":
            admin_count = conn.execute("""
                SELECT COUNT(*) FROM users WHERE role = 'admin'
            """).fetchone()[0]

            if admin_count <= 1:
                flash("Cannot delete the last administrator.", "danger")
                return redirect(url_for("admin_panel"))

        # Remove child records before deleting the user's files.
        conn.execute("""
            DELETE FROM mitigation
            WHERE event_id IN (
                SELECT id FROM security_events WHERE user_id = ?
            )
        """, (user_id,))

        conn.execute("""
            DELETE FROM recovery
            WHERE event_id IN (
                SELECT id FROM security_events WHERE user_id = ?
            )
        """, (user_id,))

        conn.execute("""
            DELETE FROM digital_signatures
            WHERE user_id = ?
               OR file_id IN (SELECT id FROM files WHERE user_id = ?)
        """, (user_id, user_id))

        conn.execute("""
            DELETE FROM verifications
            WHERE user_id = ?
               OR file_id IN (SELECT id FROM files WHERE user_id = ?)
        """, (user_id, user_id))

        conn.execute(
            "DELETE FROM password_analysis WHERE user_id = ?",
            (user_id,)
        )
        conn.execute(
            "DELETE FROM files WHERE user_id = ?",
            (user_id,)
        )
        conn.execute(
            "DELETE FROM security_events WHERE user_id = ?",
            (user_id,)
        )
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))

        conn.commit()
        flash("User and associated records deleted successfully.", "success")

    except Exception as error:
        conn.rollback()
        print("User Deletion Error:", error)
        flash("Could not delete user.", "danger")

    finally:
        conn.close()

    return redirect(url_for("admin_panel"))
    # ==========================================
# LOGOUT
# ==========================================

@app.route("/logout")
@login_required
def logout():

    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# ==========================================
# DIGITAL SIGNATURE
# ==========================================

@app.route("/digital-signature", methods=["GET", "POST"])
@login_required
def digital_signature():

    generated = False
    filename = None
    file_hash = None
    signature = None
    file_id = None

    if request.method == "POST":
        uploaded_file = request.files.get("file")

        if not uploaded_file or uploaded_file.filename == "":
            flash("Please select a file.", "warning")
        else:
            filename = secure_filename(uploaded_file.filename)
            file_data = uploaded_file.read()

            if not file_data:
                flash("The uploaded file is empty.", "warning")
            else:
                try:
                    private_key, public_key, private_pem, public_pem = generate_keys()
                    signature = sign_file(file_data, private_key)
                    file_hash = generate_hash(file_data)

                    unique_id = str(uuid.uuid4())
                    private_key_path = PRIVATE_KEY_DIR / f"{unique_id}_private.pem"
                    with open(private_key_path, "wb") as key_file:
                        key_file.write(private_pem)

                    conn = get_db_connection()
                    try:
                        cursor = conn.execute("""
                            INSERT INTO files (user_id, filename, file_hash)
                            VALUES (?, ?, ?)
                        """, (session["user_id"], filename, file_hash))
                        file_id = cursor.lastrowid

                        conn.execute("""
                            INSERT INTO digital_signatures
                            (user_id, file_id, signature, public_key, algorithm)
                            VALUES (?, ?, ?, ?, ?)
                        """, (
                            session["user_id"],
                            file_id,
                            signature,
                            public_pem.decode("utf-8"),
                            "RSA-PSS with SHA-256"
                        ))
                        conn.commit()
                    finally:
                        conn.close()

                    generated = True
                    flash("Digital signature generated successfully.", "success")

                except Exception as error:
                    print("Digital Signature Error:", error)
                    flash("Could not generate digital signature.", "danger")

    # Load the signed files belonging to the currently logged-in user.
    conn = get_db_connection()
    try:
        records = conn.execute("""
            SELECT
                files.id AS file_id,
                files.filename,
                files.file_hash,
                files.created_at,
                digital_signatures.id AS signature_id,
                digital_signatures.algorithm
            FROM files
            INNER JOIN digital_signatures
                ON files.id = digital_signatures.file_id
            WHERE files.user_id = ?
            ORDER BY digital_signatures.id DESC
        """, (session["user_id"],)).fetchall()
    finally:
        conn.close()

    return render_template(
        "digital_signature.html",
        records=records,
        generated=generated,
        filename=filename,
        file_hash=file_hash,
        signature=signature,
        file_id=file_id
    )


# ==========================================
# DOWNLOAD PRIVATE KEY
# ==========================================

@app.route("/download-private-key/<filename>")
@login_required
def download_private_key(filename):

    safe_filename = secure_filename(filename)
    file_path = PRIVATE_KEY_DIR / safe_filename

    if not file_path.exists():
        abort(404)

    return send_file(
        file_path,
        as_attachment=True,
        download_name=safe_filename
    )


# ==========================================
# DOWNLOAD PUBLIC KEY
# ==========================================

@app.route("/download-public-key/<int:file_id>")
@login_required
def download_public_key(file_id):

    conn = get_db_connection()

    try:

        signature_record = conn.execute("""
            SELECT public_key
            FROM digital_signatures
            WHERE file_id = ? AND user_id = ?
        """, (
            file_id,
            session["user_id"]
        )).fetchone()

    finally:
        conn.close()

    if not signature_record:
        abort(404)

    public_key_data = signature_record["public_key"]

    return send_file(
        BytesIO(public_key_data.encode("utf-8")),
        as_attachment=True,
        download_name=f"public_key_{file_id}.pem",
        mimetype="application/x-pem-file"
    )


# ==========================================
# VERIFY DIGITAL SIGNATURE
# ==========================================

@app.route("/verify-signature/<int:file_id>", methods=["GET", "POST"])
@login_required
def verify_signature_route(file_id):

    conn = get_db_connection()

    try:

        record = conn.execute("""
            SELECT
                files.filename,
                digital_signatures.signature,
                digital_signatures.public_key,
                digital_signatures.algorithm
            FROM files
            JOIN digital_signatures
                ON files.id = digital_signatures.file_id
            WHERE files.id = ?
            AND files.user_id = ?
        """, (
            file_id,
            session["user_id"]
        )).fetchone()

    finally:
        conn.close()

    if not record:
        abort(404)

    verification_result = None

    if request.method == "POST":

        uploaded_file = request.files.get("file")

        if not uploaded_file or uploaded_file.filename == "":
            flash("Please upload the file for verification.", "warning")

        else:

            try:

                file_data = uploaded_file.read()

                public_key = load_pem_public_key(
                    record["public_key"].encode("utf-8")
                )

                verification_result = verify_signature(
                    file_data,
                    record["signature"],
                    public_key
                )

                conn = get_db_connection()

                try:

                    conn.execute("""
                        INSERT INTO verifications
                        (user_id, file_id, result)
                        VALUES (?, ?, ?)
                    """, (
                        session["user_id"],
                        file_id,
                        "Verified" if verification_result else "Failed"
                    ))

                    conn.commit()

                finally:
                    conn.close()

            except Exception as error:

                print("Verification Error:", error)
                verification_result = False

    return render_template(
        "verify_signature.html",
        record=record,
        verification_result=verification_result,
        file_id=file_id
    )


# ==========================================
# FILE INTEGRITY
# ==========================================

@app.route("/file-integrity", methods=["GET", "POST"])
@login_required
def file_integrity():

    result = None

    if request.method == "POST":

        uploaded_file = request.files.get("file")

        if not uploaded_file or uploaded_file.filename == "":
            flash("Please select a file.", "warning")

        else:

            filename = secure_filename(uploaded_file.filename)
            file_data = uploaded_file.read()

            file_hash = generate_file_hash(file_data)

            conn = get_db_connection()

            try:

                if request.form.get("action") == "verify":

                    file_id = request.form.get("file_id")

                    saved_file = conn.execute("""
                        SELECT *
                        FROM files
                        WHERE id = ? AND user_id = ?
                    """, (
                        file_id,
                        session["user_id"]
                    )).fetchone()

                    if saved_file:

                        result = verify_file_integrity(
                            saved_file["file_hash"],
                            file_data
                        )

                    else:
                        flash("Original file record not found.", "danger")

                else:

                    conn.execute("""
                        INSERT INTO files
                        (user_id, filename, file_hash)
                        VALUES (?, ?, ?)
                    """, (
                        session["user_id"],
                        filename,
                        file_hash
                    ))

                    conn.commit()

                    result = {
                        "status": "Saved",
                        "message": "File hash generated and saved successfully.",
                        "original_hash": file_hash,
                        "new_hash": file_hash
                    }

            finally:
                conn.close()

    conn = get_db_connection()

    try:

        saved_files = conn.execute("""
            SELECT id, filename, file_hash, created_at
            FROM files
            WHERE user_id = ?
            ORDER BY id DESC
        """, (
            session["user_id"],
        )).fetchall()

    finally:
        conn.close()

    return render_template(
        "file_integrity.html",
        result=result,
        records=saved_files
    )


# ==========================================
# PASSWORD ANALYSIS
# ==========================================

@app.route("/password-analysis", methods=["GET", "POST"])
@login_required
def password_analysis():

    result = None

    if request.method == "POST":

        password = request.form.get("password", "")

        if not password:
            flash("Please enter a password.", "warning")

        else:

            result = analyze_password(password)

            conn = get_db_connection()

            try:

                conn.execute("""
                    INSERT INTO password_analysis
                    (user_id, strength, score)
                    VALUES (?, ?, ?)
                """, (
                    session["user_id"],
                    result["strength"],
                    result["score"]
                ))

                conn.commit()

            finally:
                conn.close()

    return render_template(
        "password_analysis.html",
        result=result
    )


# ==========================================
# HASH ANALYSIS
# ==========================================

@app.route("/hash-analysis", methods=["GET", "POST"])
@login_required
def hash_analysis():

    generated_hash = None
    verification_result = None

    if request.method == "POST":

        action = request.form.get("action")

        if action == "generate":

            text = request.form.get("text", "")

            if not text:
                flash("Please enter text to generate hash.", "warning")

            else:
                generated_hash = generate_text_hash(text)

        elif action == "verify":

            original_text = request.form.get("original_text", "")
            modified_text = request.form.get("modified_text", "")

            if not original_text or not modified_text:

                flash(
                    "Please enter both original and modified text.",
                    "warning"
                )

            else:

                verification_result = verify_text_integrity(
                    original_text,
                    modified_text
                )

    return render_template(
        "hash_analysis.html",
        generated_hash=generated_hash,
        verification_result=verification_result
    )


# ==========================================
# REPORTS & ANALYTICS
# ==========================================

def get_date_filter(table_name, date_from, date_to, alias=None):

    conn = get_db_connection()

    try:
        columns = [
            row["name"]
            for row in conn.execute(
                f"PRAGMA table_info({table_name})"
            ).fetchall()
        ]

    finally:
        conn.close()

    date_column = None

    for candidate in [
        "created_at",
        "analyzed_at",
        "verified_at",
        "timestamp",
        "date"
    ]:
        if candidate in columns:
            date_column = candidate
            break

    if not date_column:
        return "", []

    prefix = f"{alias}." if alias else ""
    condition = ""
    params = []

    if date_from:
        condition += f" AND date({prefix}{date_column}) >= date(?)"
        params.append(date_from)

    if date_to:
        condition += f" AND date({prefix}{date_column}) <= date(?)"
        params.append(date_to)

    return condition, params


@app.route("/reports")
@login_required
def reports():

    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    is_admin = session.get("role") == "admin"
    user_id = session["user_id"]

    # Validate date filters
    try:

        if date_from:
            datetime.strptime(date_from, "%Y-%m-%d")

        if date_to:
            datetime.strptime(date_to, "%Y-%m-%d")

        if date_from and date_to and date_from > date_to:
            flash("From date cannot be later than To date.", "warning")
            return redirect(url_for("reports"))

    except ValueError:
        flash("Invalid date format.", "danger")
        return redirect(url_for("reports"))

    conn = get_db_connection()

    try:

        # ----------------------------------
        # USER FILTER
        # ----------------------------------

        user_condition = ""
        user_params = []

        if not is_admin:
            user_condition = " AND user_id = ?"
            user_params.append(user_id)

        # ----------------------------------
        # SECURITY EVENTS
        # ----------------------------------

        event_condition, event_params = get_date_filter(
            "security_events", date_from, date_to
        )

        event_stats = conn.execute(f"""
            SELECT
                COUNT(*) AS total,

                SUM(CASE WHEN severity = 'High'
                    THEN 1 ELSE 0 END) AS high,

                SUM(CASE WHEN severity = 'Medium'
                    THEN 1 ELSE 0 END) AS medium,

                SUM(CASE WHEN severity = 'Low'
                    THEN 1 ELSE 0 END) AS low,

                SUM(CASE WHEN status = 'Open'
                    THEN 1 ELSE 0 END) AS open_count,

                SUM(CASE WHEN status = 'Investigating'
                    THEN 1 ELSE 0 END) AS investigating,

                SUM(CASE WHEN status = 'Resolved'
                    THEN 1 ELSE 0 END) AS resolved

            FROM security_events
            WHERE 1=1
            {user_condition}
            {event_condition}
        """, user_params + event_params).fetchone()

        # ----------------------------------
        # INCIDENT STATISTICS
        # ----------------------------------

        if is_admin:

            incident_stats = conn.execute(f"""
                SELECT
                    COUNT(*) AS total,

                    SUM(CASE WHEN status = 'Open'
                        THEN 1 ELSE 0 END) AS open_count,

                    SUM(CASE WHEN status = 'Investigating'
                        THEN 1 ELSE 0 END) AS investigating,

                    SUM(CASE WHEN status = 'Resolved'
                        THEN 1 ELSE 0 END) AS resolved

                FROM security_events
                WHERE event_type LIKE 'Incident - %'
                {event_condition}

            """, event_params).fetchone()

        else:

            incident_stats = {
                "total": 0,
                "open_count": 0,
                "investigating": 0,
                "resolved": 0
            }

        # ----------------------------------
        # DIGITAL SIGNATURE VERIFICATION
        # ----------------------------------

        verification_condition, verification_params = get_date_filter(
            "verifications", date_from, date_to
        )

        verification_stats = conn.execute(f"""
            SELECT
                COUNT(*) AS total,

                SUM(CASE WHEN result = 'Verified'
                    THEN 1 ELSE 0 END) AS verified,

                SUM(CASE WHEN result = 'Failed'
                    THEN 1 ELSE 0 END) AS failed

            FROM verifications

            WHERE 1=1
            {user_condition}
            {verification_condition}

        """, user_params + verification_params).fetchone()

        # ----------------------------------
        # FILE RECORDS
        # ----------------------------------

        file_condition, file_params = get_date_filter(
            "files", date_from, date_to
        )

        file_count = conn.execute(f"""
            SELECT COUNT(*)
            FROM files
            WHERE 1=1
            {user_condition}
            {file_condition}

        """, user_params + file_params).fetchone()[0]

        # ----------------------------------
        # PASSWORD ANALYSIS
        # ----------------------------------

        password_condition, password_params = get_date_filter(
            "password_analysis", date_from, date_to
        )

        password_stats = conn.execute(f"""
            SELECT
                strength,
                COUNT(*) AS total

            FROM password_analysis

            WHERE 1=1
            {user_condition}
            {password_condition}

            GROUP BY strength
            ORDER BY total DESC

        """, user_params + password_params).fetchall()

        # ----------------------------------
        # MITIGATION ACTIONS
        # ADMIN ONLY
        # ----------------------------------

        if is_admin:

            mitigation_condition, mitigation_params = get_date_filter(
                "mitigation", date_from, date_to
            )

            mitigation_count = conn.execute(f"""
                SELECT COUNT(*)
                FROM mitigation
                WHERE 1=1
                {mitigation_condition}

            """, mitigation_params).fetchone()[0]

        else:
            mitigation_count = 0

        # ----------------------------------
        # RECOVERY STATISTICS
        # ADMIN ONLY
        # ----------------------------------

        if is_admin:

            recovery_condition, recovery_params = get_date_filter(
                "recovery", date_from, date_to
            )

            recovery_stats = conn.execute(f"""
                SELECT
                    COUNT(*) AS total,

                    SUM(CASE WHEN status = 'Pending'
                        THEN 1 ELSE 0 END) AS pending,

                    SUM(CASE WHEN status = 'In Progress'
                        THEN 1 ELSE 0 END) AS in_progress,

                    SUM(CASE WHEN status = 'Completed'
                        THEN 1 ELSE 0 END) AS completed

                FROM recovery

                WHERE 1=1
                {recovery_condition}

            """, recovery_params).fetchone()

        else:

            recovery_stats = {
                "total": 0,
                "pending": 0,
                "in_progress": 0,
                "completed": 0
            }

        # ----------------------------------
        # RECENT SECURITY EVENTS
        # ----------------------------------

        recent_events = conn.execute(f"""
            SELECT
                id,
                event_type,
                source_ip,
                severity,
                status,
                created_at

            FROM security_events

            WHERE 1=1
            {user_condition}
            {event_condition}

            ORDER BY id DESC
            LIMIT 10

        """, user_params + event_params).fetchall()

    except Exception as error:

        print("Reports Error:", error)

        flash(
            "Could not generate reports. Check the server terminal.",
            "danger"
        )

        return redirect(url_for("dashboard"))

    finally:
        conn.close()

    # ----------------------------------
    # CHART DATA
    # ----------------------------------

    chart_data = {
        "severity": [
            event_stats["high"] or 0,
            event_stats["medium"] or 0,
            event_stats["low"] or 0
        ],

        "incidents": [
            incident_stats["open_count"] or 0,
            incident_stats["investigating"] or 0,
            incident_stats["resolved"] or 0
        ],

        "passwords": [
            0, 0, 0
        ],

        "verification": [
            verification_stats["verified"] or 0,
            verification_stats["failed"] or 0
        ]
    }

    for item in password_stats:

        strength = item["strength"].strip().lower()

        if strength == "weak":
            chart_data["passwords"][0] = item["total"]

        elif strength == "medium":
            chart_data["passwords"][1] = item["total"]

        elif strength == "strong":
            chart_data["passwords"][2] = item["total"]

    return render_template(
        "reports.html",

        date_from=date_from,
        date_to=date_to,

        event_stats=event_stats,
        incident_stats=incident_stats,

        verification_stats=verification_stats,

        file_count=file_count,
        password_stats=password_stats,

        mitigation_count=mitigation_count,
        recovery_stats=recovery_stats,

        recent_events=recent_events,
        chart_data=chart_data,

        is_admin=is_admin
    )


# ==========================================
# EXPORT REPORTS AS CSV
# ==========================================

@app.route("/reports/export")
@login_required
def export_reports():

    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()

    is_admin = session.get("role") == "admin"
    user_id = session["user_id"]

    try:

        if date_from:
            datetime.strptime(date_from, "%Y-%m-%d")

        if date_to:
            datetime.strptime(date_to, "%Y-%m-%d")

        if date_from and date_to and date_from > date_to:
            flash("Invalid date range.", "warning")
            return redirect(url_for("reports"))

    except ValueError:

        flash("Invalid date format.", "danger")
        return redirect(url_for("reports"))

    conn = get_db_connection()

    try:

        query = """
            SELECT
                id,
                event_type,
                description,
                source_ip,
                severity,
                status,
                created_at

            FROM security_events

            WHERE 1=1
        """

        params = []

        # Normal users can export only their own events.
        if not is_admin:
            query += " AND user_id = ?"
            params.append(user_id)

        if date_from:
            query += " AND date(created_at) >= date(?)"
            params.append(date_from)

        if date_to:
            query += " AND date(created_at) <= date(?)"
            params.append(date_to)

        query += " ORDER BY id DESC"

        events = conn.execute(query, params).fetchall()

    finally:
        conn.close()

    # CREATE CSV
    output = StringIO()

    writer = csv.writer(output)

    writer.writerow([
        "Event ID",
        "Event Type",
        "Description",
        "Source IP",
        "Severity",
        "Status",
        "Created At"
    ])

    def safe_csv_value(value):

        value = "" if value is None else str(value)

        if value.startswith(("=", "+", "-", "@", "\t", "\r")):
            value = "'" + value

        return value

    for event in events:

        writer.writerow([
            safe_csv_value(event["id"]),
            safe_csv_value(event["event_type"]),
            safe_csv_value(event["description"]),
            safe_csv_value(event["source_ip"]),
            safe_csv_value(event["severity"]),
            safe_csv_value(event["status"]),
            safe_csv_value(event["created_at"])
        ])

    csv_data = BytesIO(
        output.getvalue().encode("utf-8-sig")
    )

    output.close()
    csv_data.seek(0)

    download_name = (
        "digital_shield_security_report.csv"
        if is_admin
        else "my_digital_shield_security_report.csv"
    )

    return send_file(
        csv_data,
        mimetype="text/csv",
        as_attachment=True,
        download_name=download_name
    )


# ==========================================
# RUN APPLICATION
# ==========================================

if __name__ == "__main__":

    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )#
