
import os
import sqlite3
from functools import wraps

from flask import (
    Flask, render_template, request,
    redirect, url_for, flash, session, abort
)
from werkzeug.security import generate_password_hash, check_password_hash


app = Flask(__name__)

app.config["SECRET_KEY"] = "change-this-secret-before-deployment"

DATABASE = os.path.join(os.path.dirname(__file__), "labguard.db")


# ---------------- DATABASE CONNECTION ----------------

def get_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db


# ---------------- DATABASE INITIALIZATION ----------------

def init_db():

    with get_db() as db:

        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS equipment (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            asset_code TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            lab TEXT NOT NULL,
            location TEXT,
            status TEXT NOT NULL,
            next_service TEXT,
            notes TEXT
        );

        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            equipment_id INTEGER,
            reporter TEXT NOT NULL,
            issue TEXT NOT NULL,
            description TEXT,
            priority TEXT NOT NULL,
            status TEXT DEFAULT 'Pending',
            FOREIGN KEY(equipment_id)
                REFERENCES equipment(id) ON DELETE SET NULL
        );

        CREATE TABLE IF NOT EXISTS maintenance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            equipment_id INTEGER NOT NULL,
            description TEXT NOT NULL,
            technician TEXT NOT NULL,
            service_date TEXT NOT NULL,
            cost REAL DEFAULT 0,
            next_due TEXT,
            FOREIGN KEY(equipment_id)
                REFERENCES equipment(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS inspections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            area TEXT NOT NULL,
            checklist_item TEXT NOT NULL,
            result TEXT NOT NULL,
            inspector TEXT NOT NULL,
            inspection_date TEXT NOT NULL,
            remarks TEXT
        );

        CREATE TABLE IF NOT EXISTS inventory (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            part_name TEXT NOT NULL,
            part_code TEXT UNIQUE NOT NULL,
            quantity INTEGER NOT NULL,
            minimum_quantity INTEGER NOT NULL
        );
        """)

        # Add role column to existing databases
        columns = [
            row["name"]
            for row in db.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        ]

        if "role" not in columns:
            db.execute("""
                ALTER TABLE users
                ADD COLUMN role TEXT DEFAULT 'assistant'
            """)

        # Create default Lab In-charge account if missing
        admin = db.execute(
            "SELECT id FROM users WHERE username='admin'"
        ).fetchone()

        if not admin:
            db.execute("""
                INSERT INTO users(username, password_hash, role)
                VALUES (?, ?, ?)
            """, (
                "admin",
                generate_password_hash("LabGuard@123"),
                "incharge"
            ))

        # Ensure existing admin has Lab In-charge permissions
        db.execute("""
            UPDATE users
            SET role='incharge'
            WHERE username='admin'
        """)

        # Create default Lab Assistant account if missing
        assistant = db.execute(
            "SELECT id FROM users WHERE username='assistant'"
        ).fetchone()

        if not assistant:
            db.execute("""
                INSERT INTO users(username, password_hash, role)
                VALUES (?, ?, ?)
            """, (
                "assistant",
                generate_password_hash("Assistant@123"),
                "assistant"
            ))

        # Insert sample equipment
        if db.execute(
            "SELECT COUNT(*) FROM equipment"
        ).fetchone()[0] == 0:

            db.executemany("""
                INSERT INTO equipment
                (asset_code, name, category, lab, location,
                 status, next_service, notes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, [
                (
                    "EQ-001", "Desktop Computer", "Computer",
                    "Computer Lab 1", "Desk A1", "Working",
                    "2027-01-10", ""
                ),
                (
                    "EQ-002", "Oscilloscope", "Electronics",
                    "Electronics Lab", "Workbench 2", "Working",
                    "2027-03-15", ""
                ),
                (
                    "EQ-003", "Power Supply", "Electronics",
                    "Electronics Lab", "Workbench 4", "Damaged",
                    "2026-12-15", "Output voltage unstable"
                ),
                (
                    "EQ-004", "Projector", "Computer",
                    "Computer Lab 2", "Ceiling", "Working",
                    "2027-02-01", ""
                ),
                (
                    "EQ-005", "Multimeter", "Electrical",
                    "Electrical Lab", "Cabinet B", "Maintenance",
                    "2026-12-20", "Display malfunction"
                )
            ])

        # Insert sample inventory
        if db.execute(
            "SELECT COUNT(*) FROM inventory"
        ).fetchone()[0] == 0:

            db.executemany("""
                INSERT INTO inventory
                (part_name, part_code, quantity, minimum_quantity)
                VALUES (?, ?, ?, ?)
            """, [
                ("Fuse 5A", "SP-001", 12, 5),
                ("HDMI Cable", "SP-002", 3, 4),
                ("Power Adapter", "SP-003", 8, 2)
            ])


# ---------------- LOGIN AND ROLE PROTECTION ----------------

def login_required(function):

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def role_required(required_role):

    def decorator(function):

        @wraps(function)
        def wrapper(*args, **kwargs):

            if "user_id" not in session:
                return redirect(url_for("login"))

            if session.get("role") != required_role:
                abort(403)

            return function(*args, **kwargs)

        return wrapper

    return decorator


def admin_write_only(function):
    """
    Lab Assistants may view the page using GET.
    Only Lab In-charge may submit changes using POST.
    """

    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            return redirect(url_for("login"))

        if (
            request.method == "POST"
            and session.get("role") != "incharge"
        ):
            abort(403)

        return function(*args, **kwargs)

    return wrapper


@app.context_processor
def user_context():

    return {
        "current_user": session.get("username"),
        "current_role": session.get("role")
    }


# ---------------- LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with get_db() as db:

            user = db.execute(
                "SELECT * FROM users WHERE username=?",
                (username,)
            ).fetchone()

        if user and check_password_hash(
            user["password_hash"], password
        ):

            session.clear()

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            return redirect(url_for("dashboard"))

        flash("Invalid username or password.", "error")

    return render_template("login.html")


@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))


# ---------------- DASHBOARD ----------------

@app.route("/")
@login_required
def dashboard():

    with get_db() as db:

        stats = {

            "total": db.execute(
                "SELECT COUNT(*) FROM equipment"
            ).fetchone()[0],

            "working": db.execute(
                "SELECT COUNT(*) FROM equipment WHERE status='Working'"
            ).fetchone()[0],

            "damaged": db.execute(
                "SELECT COUNT(*) FROM equipment WHERE status='Damaged'"
            ).fetchone()[0],

            "maintenance": db.execute(
                "SELECT COUNT(*) FROM equipment WHERE status='Maintenance'"
            ).fetchone()[0],

            "pending": db.execute(
                "SELECT COUNT(*) FROM reports WHERE status!='Resolved'"
            ).fetchone()[0],

            "low_stock": db.execute(
                """
                SELECT COUNT(*) FROM inventory
                WHERE quantity<=minimum_quantity
                """
            ).fetchone()[0]
        }

        reports = db.execute("""
            SELECT r.*, e.name AS equipment_name
            FROM reports r
            LEFT JOIN equipment e ON e.id=r.equipment_id
            ORDER BY r.id DESC
            LIMIT 6
        """).fetchall()

    return render_template(
        "dashboard.html",
        stats=stats,
        reports=reports
    )


# ---------------- EQUIPMENT ----------------

@app.route("/equipment")
@login_required
def equipment_page():

    search = request.args.get("q", "").strip()

    query = "SELECT * FROM equipment"
    params = []

    if search:

        query += """
            WHERE name LIKE ?
            OR asset_code LIKE ?
            OR lab LIKE ?
        """

        params = [
            f"%{search}%",
            f"%{search}%",
            f"%{search}%"
        ]

    with get_db() as db:

        items = db.execute(query, params).fetchall()

    return render_template(
        "equipment.html",
        items=items,
        q=search
    )


@app.route("/equipment/add", methods=["GET", "POST"])
@login_required
@role_required("incharge")
def equipment_add():

    if request.method == "POST":

        values = [
            request.form.get("asset_code", "").strip(),
            request.form.get("name", "").strip(),
            request.form.get("category", "").strip(),
            request.form.get("lab", "").strip(),
            request.form.get("location", "").strip(),
            request.form.get("status", "Working"),
            request.form.get("next_service", "").strip(),
            request.form.get("notes", "").strip()
        ]

        if not all(values[:4]):

            flash("Fill all required fields.", "error")

        else:

            try:

                with get_db() as db:

                    db.execute("""
                        INSERT INTO equipment
                        (asset_code, name, category, lab, location,
                         status, next_service, notes)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """, values)

                flash("Equipment added successfully.", "success")

                return redirect(url_for("equipment_page"))

            except sqlite3.IntegrityError:

                flash("Asset code already exists.", "error")

    return render_template(
        "equipment_form.html",
        item=None,
        page_title="Add Equipment"
    )


@app.route("/equipment/edit/<int:item_id>", methods=["GET", "POST"])
@login_required
@role_required("incharge")
def equipment_edit(item_id):

    with get_db() as db:

        item = db.execute(
            "SELECT * FROM equipment WHERE id=?",
            (item_id,)
        ).fetchone()

        if not item:
            abort(404)

        if request.method == "POST":

            values = [
                request.form.get("asset_code", "").strip(),
                request.form.get("name", "").strip(),
                request.form.get("category", "").strip(),
                request.form.get("lab", "").strip(),
                request.form.get("location", "").strip(),
                request.form.get("status", "Working"),
                request.form.get("next_service", "").strip(),
                request.form.get("notes", "").strip()
            ]

            if not all(values[:4]):

                flash("Fill all required fields.", "error")

            else:

                try:

                    db.execute("""
                        UPDATE equipment SET
                        asset_code=?, name=?, category=?, lab=?,
                        location=?, status=?, next_service=?, notes=?
                        WHERE id=?
                    """, values + [item_id])

                    flash("Equipment updated.", "success")

                    return redirect(url_for("equipment_page"))

                except sqlite3.IntegrityError:

                    flash("Asset code already exists.", "error")

    return render_template(
        "equipment_form.html",
        item=item,
        page_title="Edit Equipment"
    )


@app.route("/equipment/delete/<int:item_id>", methods=["POST"])
@login_required
@role_required("incharge")
def equipment_delete(item_id):

    with get_db() as db:

        db.execute(
            "DELETE FROM equipment WHERE id=?",
            (item_id,)
        )

    flash("Equipment deleted.", "success")

    return redirect(url_for("equipment_page"))


# ---------------- FAULT REPORTS ----------------

@app.route("/reports", methods=["GET", "POST"])
@login_required
def reports_page():

    # Both roles can submit fault reports
    if request.method == "POST":

        equipment_id = request.form.get("equipment_id") or None

        reporter = request.form.get(
            "reporter", ""
        ).strip()

        issue = request.form.get(
            "issue", ""
        ).strip()

        description = request.form.get(
            "description", ""
        ).strip()

        priority = request.form.get("priority", "Medium")

        if not reporter or not issue:

            flash(
                "Reporter and issue are required.",
                "error"
            )

        else:

            with get_db() as db:

                db.execute("""
                    INSERT INTO reports
                    (equipment_id, reporter, issue, description, priority)
                    VALUES (?, ?, ?, ?, ?)
                """, (
                    equipment_id,
                    reporter,
                    issue,
                    description,
                    priority
                ))

                if equipment_id:

                    db.execute("""
                        UPDATE equipment
                        SET status='Damaged'
                        WHERE id=?
                    """, (equipment_id,))

            flash("Fault report submitted.", "success")

            return redirect(url_for("reports_page"))

    with get_db() as db:

        items = db.execute(
            "SELECT id, name, asset_code FROM equipment"
        ).fetchall()

        reports = db.execute("""
            SELECT r.*, e.name AS equipment_name
            FROM reports r
            LEFT JOIN equipment e ON e.id=r.equipment_id
            ORDER BY r.id DESC
        """).fetchall()

    return render_template(
        "reports.html",
        items=items,
        reports=reports
    )


@app.route("/reports/status/<int:report_id>", methods=["POST"])
@login_required
@role_required("incharge")
def report_status(report_id):

    status = request.form.get("status")

    if status not in ["Pending", "In Progress", "Resolved"]:
        abort(400)

    with get_db() as db:

        report = db.execute(
            "SELECT equipment_id FROM reports WHERE id=?",
            (report_id,)
        ).fetchone()

        if report:

            db.execute(
                "UPDATE reports SET status=? WHERE id=?",
                (status, report_id)
            )

            if status == "Resolved" and report["equipment_id"]:

                db.execute("""
                    UPDATE equipment
                    SET status='Working'
                    WHERE id=? AND status='Damaged'
                """, (report["equipment_id"],))

    flash("Report status updated.", "success")

    return redirect(url_for("reports_page"))


# ---------------- MAINTENANCE ----------------

@app.route("/maintenance", methods=["GET", "POST"])
@login_required
@admin_write_only
def maintenance_page():

    # Only Lab In-charge can submit maintenance records
    if request.method == "POST":

        equipment_id = request.form.get("equipment_id")

        description = request.form.get(
            "description", ""
        ).strip()

        technician = request.form.get(
            "technician", ""
        ).strip()

        service_date = request.form.get(
            "service_date", ""
        ).strip()

        next_due = request.form.get(
            "next_due", ""
        ).strip()

        try:

            cost = float(request.form.get("cost", "0"))

        except ValueError:

            cost = -1

        if (
            not equipment_id
            or not description
            or not technician
            or not service_date
            or cost < 0
        ):

            flash(
                "Enter valid maintenance details.",
                "error"
            )

        else:

            with get_db() as db:

                db.execute("""
                    INSERT INTO maintenance
                    (equipment_id, description, technician,
                     service_date, cost, next_due)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    equipment_id,
                    description,
                    technician,
                    service_date,
                    cost,
                    next_due
                ))

                db.execute("""
                    UPDATE equipment
                    SET status='Working', next_service=?
                    WHERE id=?
                """, (next_due, equipment_id))

            flash("Maintenance record saved.", "success")

            return redirect(url_for("maintenance_page"))

    with get_db() as db:

        items = db.execute(
            "SELECT id, name, asset_code FROM equipment"
        ).fetchall()

        records = db.execute("""
            SELECT m.*, e.name AS equipment_name
            FROM maintenance m
            JOIN equipment e ON e.id=m.equipment_id
            ORDER BY m.id DESC
        """).fetchall()

    return render_template(
        "maintenance.html",
        items=items,
        records=records
    )


# ---------------- SAFETY INSPECTIONS ----------------

@app.route("/safety", methods=["GET", "POST"])
@login_required
def safety_page():

    # Both roles can submit safety inspections
    if request.method == "POST":

        values = [
            request.form.get("area", "").strip(),
            request.form.get("checklist_item", "").strip(),
            request.form.get("result", "").strip(),
            request.form.get("inspector", "").strip(),
            request.form.get("inspection_date", "").strip(),
            request.form.get("remarks", "").strip()
        ]

        if not all(values[:5]):

            flash(
                "Complete all required fields.",
                "error"
            )

        else:

            with get_db() as db:

                db.execute("""
                    INSERT INTO inspections
                    (area, checklist_item, result, inspector,
                     inspection_date, remarks)
                    VALUES (?, ?, ?, ?, ?, ?)
                """, values)

            flash("Safety inspection saved.", "success")

            return redirect(url_for("safety_page"))

    with get_db() as db:

        records = db.execute(
            "SELECT * FROM inspections ORDER BY id DESC"
        ).fetchall()

    return render_template(
        "safety.html",
        records=records
    )


# ---------------- INVENTORY ----------------

@app.route("/inventory", methods=["GET", "POST"])
@login_required
@admin_write_only
def inventory_page():

    # Only Lab In-charge can add inventory
    if request.method == "POST":

        name = request.form.get(
            "part_name", ""
        ).strip()

        code = request.form.get(
            "part_code", ""
        ).strip()

        try:

            quantity = int(
                request.form.get("quantity", "0")
            )

            minimum = int(
                request.form.get("minimum_quantity", "1")
            )

        except ValueError:

            quantity, minimum = -1, -1

        if (
            not name
            or not code
            or quantity < 0
            or minimum < 0
        ):

            flash(
                "Enter valid spare-part details.",
                "error"
            )

        else:

            try:

                with get_db() as db:

                    db.execute("""
                        INSERT INTO inventory
                        (part_name, part_code, quantity, minimum_quantity)
                        VALUES (?, ?, ?, ?)
                    """, (
                        name,
                        code,
                        quantity,
                        minimum
                    ))

                flash("Spare part added.", "success")

                return redirect(url_for("inventory_page"))

            except sqlite3.IntegrityError:

                flash("Part code already exists.", "error")

    with get_db() as db:

        items = db.execute(
            "SELECT * FROM inventory ORDER BY part_name"
        ).fetchall()

    return render_template(
        "inventory.html",
        items=items
    )


@app.route("/inventory/update/<int:item_id>", methods=["POST"])
@login_required
@role_required("incharge")
def inventory_update(item_id):

    try:

        quantity = int(
            request.form.get("quantity", "0")
        )

        minimum = int(
            request.form.get("minimum_quantity", "1")
        )

    except ValueError:

        abort(400)

    if quantity < 0 or minimum < 0:
        abort(400)

    with get_db() as db:

        db.execute("""
            UPDATE inventory
            SET quantity=?, minimum_quantity=?
            WHERE id=?
        """, (quantity, minimum, item_id))

    flash("Stock updated.", "success")

    return redirect(url_for("inventory_page"))


@app.route("/inventory/delete/<int:item_id>", methods=["POST"])
@login_required
@role_required("incharge")
def inventory_delete(item_id):

    with get_db() as db:

        db.execute(
            "DELETE FROM inventory WHERE id=?",
            (item_id,)
        )

    flash("Spare part deleted.", "success")

    return redirect(url_for("inventory_page"))


# ---------------- ERROR HANDLING ----------------

@app.errorhandler(403)
def forbidden(error):

    return """
    <h1>403 - Access Denied</h1>
    <p>You do not have permission to perform this action.</p>
    <a href="/">Return to Dashboard</a>
    """, 403


# ---------------- START APPLICATION ----------------

if __name__ == "__main__":

    init_db()

    app.run(debug=True)
