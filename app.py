import os

import re

import secrets

import sqlite3

from datetime import datetime

from functools import wraps

from urllib.parse import urlparse



from dotenv import load_dotenv

from flask import (

    Flask,

    abort,

    flash,

    g,

    redirect,

    render_template,

    request,

    send_from_directory,

    session,

    url_for,

)

from werkzeug.security import check_password_hash, generate_password_hash

from werkzeug.utils import secure_filename



load_dotenv()



BASE_DIR = os.path.abspath(os.path.dirname(__file__))





def _resolve_secret_key():

    """Return SECRET_KEY from environment, or a generated local key file (never hardcoded)."""

    env_key = os.environ.get("SECRET_KEY", "").strip()

    if env_key:

        return env_key



    key_file = os.path.join(BASE_DIR, ".local_secret_key")

    if os.path.isfile(key_file):

        with open(key_file, "r", encoding="utf-8") as fh:

            stored = fh.read().strip()

            if stored:

                return stored



    generated = secrets.token_hex(32)

    with open(key_file, "w", encoding="utf-8") as fh:

        fh.write(generated)

    try:

        os.chmod(key_file, 0o600)

    except OSError:

        pass

    return generated





app = Flask(__name__)

app.secret_key = _resolve_secret_key()



DATABASE = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "assignments.db"))

UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", os.path.join(BASE_DIR, "uploads"))

ALLOWED_EXTENSIONS = {"pdf"}

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "10"))



os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024

app.config["SESSION_COOKIE_HTTPONLY"] = True

app.config["SESSION_COOKIE_SAMESITE"] = "Lax"



EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")





# ---------------------------------------------------------------------------

# Database & Migration Helpers

# ---------------------------------------------------------------------------





def get_db():

    """Return a per-request SQLite connection with row access and FK support."""

    if "db" not in g:

        db_path = app.config.get("DATABASE", DATABASE)

        conn = sqlite3.connect(db_path)

        conn.row_factory = sqlite3.Row

        conn.execute("PRAGMA foreign_keys = ON")

        g.db = conn

    return g.db





@app.teardown_appcontext

def close_db(exception=None):

    conn = g.pop("db", None)

    if conn is not None:

        conn.close()





def _column_names(conn, table_name):

    rows = conn.execute(f"PRAGMA table_info({table_name})").fetchall()

    return {row["name"] for row in rows}





def _strip_random_prefix(filename):

    """Extract readable filename from '<16-hex>_original.pdf' if present."""

    if re.match(r"^[0-9a-f]{16}_.+", filename):

        return filename[17:]

    return filename





def init_db(db_path=None):

    """Initialize tables and run safe non-destructive migrations."""

    target_db = db_path or app.config.get("DATABASE", DATABASE)

    db_dir = os.path.dirname(os.path.abspath(target_db))

    if db_dir:

        os.makedirs(db_dir, exist_ok=True)



    conn = sqlite3.connect(target_db)

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")



    try:

        conn.execute(

            """

            CREATE TABLE IF NOT EXISTS users (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                name TEXT NOT NULL,

                email TEXT NOT NULL UNIQUE COLLATE NOCASE,

                password_hash TEXT NOT NULL,

                role TEXT NOT NULL CHECK (role IN ('student', 'faculty')),

                roll_number TEXT DEFAULT '',

                department TEXT DEFAULT '',

                must_change_password INTEGER NOT NULL DEFAULT 0,

                created_at TEXT NOT NULL DEFAULT ''

            )

            """

        )



        conn.execute("""CREATE TABLE IF NOT EXISTS admins (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            name TEXT NOT NULL,

            email TEXT NOT NULL UNIQUE COLLATE NOCASE,

            password_hash TEXT NOT NULL,

            created_at TEXT NOT NULL DEFAULT ''

        )""")



        user_cols = _column_names(conn, "users")

        if "must_change_password" not in user_cols:

            conn.execute(

                "ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0"

            )

        if "approval_status" not in user_cols:

            # Existing accounts remain approved; only new faculty registrations are pending.

            conn.execute(

                "ALTER TABLE users ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'approved'"

            )



        conn.execute(

            """

            CREATE TABLE IF NOT EXISTS assignments (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                title TEXT NOT NULL,

                description TEXT NOT NULL,

                deadline TEXT NOT NULL,

                max_marks INTEGER NOT NULL DEFAULT 100,

                allow_late INTEGER NOT NULL DEFAULT 1,

                created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,

                created_at TEXT NOT NULL DEFAULT '',

                updated_at TEXT NOT NULL DEFAULT ''

            )

            """

        )



        # Safe migrations for existing assignments table

        assignment_cols = _column_names(conn, "assignments")

        if "max_marks" not in assignment_cols:

            conn.execute(

                "ALTER TABLE assignments ADD COLUMN max_marks INTEGER NOT NULL DEFAULT 100"

            )

        if "allow_late" not in assignment_cols:

            conn.execute(

                "ALTER TABLE assignments ADD COLUMN allow_late INTEGER NOT NULL DEFAULT 1"

            )

        if "created_by" not in assignment_cols:

            conn.execute(

                "ALTER TABLE assignments ADD COLUMN created_by INTEGER REFERENCES users(id) ON DELETE SET NULL"

            )

        if "created_at" not in assignment_cols:

            conn.execute(

                "ALTER TABLE assignments ADD COLUMN created_at TEXT NOT NULL DEFAULT ''"

            )

        if "updated_at" not in assignment_cols:

            conn.execute(

                "ALTER TABLE assignments ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''"

            )



        conn.execute(

            """

            CREATE TABLE IF NOT EXISTS submissions (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                assignment_name TEXT NOT NULL,

                filename TEXT NOT NULL,

                marks INTEGER DEFAULT NULL,

                feedback TEXT DEFAULT '',

                assignment_id INTEGER REFERENCES assignments(id) ON DELETE CASCADE,

                student_id INTEGER REFERENCES users(id) ON DELETE CASCADE,

                original_filename TEXT NOT NULL DEFAULT '',

                submitted_at TEXT NOT NULL DEFAULT '',

                is_late INTEGER NOT NULL DEFAULT 0,

                status TEXT NOT NULL DEFAULT 'submitted',

                evaluated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,

                evaluated_at TEXT DEFAULT NULL

            )

            """

        )



        # Safe migrations for existing submissions table

        sub_cols = _column_names(conn, "submissions")

        if "assignment_id" not in sub_cols:

            conn.execute(

                "ALTER TABLE submissions ADD COLUMN assignment_id INTEGER REFERENCES assignments(id) ON DELETE CASCADE"

            )

        if "student_id" not in sub_cols:

            conn.execute(

                "ALTER TABLE submissions ADD COLUMN student_id INTEGER REFERENCES users(id) ON DELETE CASCADE"

            )

        if "original_filename" not in sub_cols:

            conn.execute(

                "ALTER TABLE submissions ADD COLUMN original_filename TEXT NOT NULL DEFAULT ''"

            )

        if "submitted_at" not in sub_cols:

            conn.execute(

                "ALTER TABLE submissions ADD COLUMN submitted_at TEXT NOT NULL DEFAULT ''"

            )

        if "is_late" not in sub_cols:

            conn.execute(

                "ALTER TABLE submissions ADD COLUMN is_late INTEGER NOT NULL DEFAULT 0"

            )

        if "status" not in sub_cols:

            conn.execute(

                "ALTER TABLE submissions ADD COLUMN status TEXT NOT NULL DEFAULT 'submitted'"

            )

        if "evaluated_by" not in sub_cols:

            conn.execute(

                "ALTER TABLE submissions ADD COLUMN evaluated_by INTEGER REFERENCES users(id) ON DELETE SET NULL"

            )

        if "evaluated_at" not in sub_cols:

            conn.execute(

                "ALTER TABLE submissions ADD COLUMN evaluated_at TEXT DEFAULT NULL"

            )



        # Unique constraint preventing duplicate submissions per student & assignment

        conn.execute(

            """

            CREATE UNIQUE INDEX IF NOT EXISTS idx_unique_student_assignment

            ON submissions(assignment_id, student_id)

            WHERE student_id IS NOT NULL AND assignment_id IS NOT NULL

            """

        )



        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")



        # Notice board and faculty-to-admin help desk (safe additive tables).
        conn.execute("""CREATE TABLE IF NOT EXISTS notices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            audience TEXT NOT NULL DEFAULT 'all' CHECK (audience IN ('all','student','faculty')),
            created_by INTEGER,
            created_at TEXT NOT NULL DEFAULT ''
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS faculty_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            faculty_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            subject TEXT NOT NULL,
            message TEXT NOT NULL,
            admin_reply TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','in_progress','resolved')),
            created_at TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL DEFAULT ''
        )""")

        # Backfill timestamps on legacy assignments

        conn.execute(

            "UPDATE assignments SET created_at = ? WHERE created_at = '' OR created_at IS NULL",

            (now_iso,),

        )

        conn.execute(

            "UPDATE assignments SET updated_at = created_at WHERE updated_at = '' OR updated_at IS NULL"

        )



        # Backfill legacy submissions to link assignment_id and metadata

        legacy_subs = conn.execute(

            "SELECT id, assignment_name, filename, marks, original_filename, submitted_at, status FROM submissions"

        ).fetchall()

        for sub in legacy_subs:

            matched = conn.execute(

                "SELECT id FROM assignments WHERE title = ? ORDER BY id ASC LIMIT 1",

                (sub["assignment_name"],),

            ).fetchone()

            updates = {}

            if matched:

                updates["assignment_id"] = matched["id"]

            if not sub["original_filename"]:

                updates["original_filename"] = _strip_random_prefix(sub["filename"])

            if not sub["submitted_at"]:

                updates["submitted_at"] = now_iso

            if sub["marks"] is not None and sub["status"] != "evaluated":

                updates["status"] = "evaluated"



            if updates:

                set_clause = ", ".join(f"{col} = ?" for col in updates)

                params = list(updates.values()) + [sub["id"]]

                conn.execute(

                    f"UPDATE submissions SET {set_clause} WHERE id = ?", params

                )



        conn.commit()

    finally:

        conn.close()





# ---------------------------------------------------------------------------

# Validation, Formatting & Auth Helpers

# ---------------------------------------------------------------------------





def parse_deadline(deadline_str):

    """Parse 'YYYY-MM-DD' or 'YYYY-MM-DDTHH:MM' into a datetime object.



    Date-only deadlines are treated as 23:59:59 on that date.

    """

    value = (deadline_str or "").strip()

    if not value:

        return None

    for fmt in ("%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):

        try:

            return datetime.strptime(value, fmt)

        except ValueError:

            continue

    try:

        dt = datetime.strptime(value, "%Y-%m-%d")

        return dt.replace(hour=23, minute=59, second=59)

    except ValueError:

        return None





def format_deadline_display(deadline_str):

    dt = parse_deadline(deadline_str)

    if not dt:

        return deadline_str

    if len((deadline_str or "").strip()) == 10:

        return dt.strftime("%b %d, %Y (11:59 PM)")

    return dt.strftime("%b %d, %Y at %I:%M %p")





def to_datetime_local_value(deadline_str):

    dt = parse_deadline(deadline_str)

    if not dt:

        return ""

    return dt.strftime("%Y-%m-%dT%H:%M")





def allowed_file(filename):

    return (

        "." in filename

        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

    )





def validate_pdf_stream(file_storage):

    """Ensure uploaded file is non-empty and starts with the %PDF- magic header."""

    stream = file_storage.stream

    pos = stream.tell()

    header = stream.read(5)

    stream.seek(0, os.SEEK_END)

    size = stream.tell()

    stream.seek(pos)

    return size > 0 and header == b"%PDF-"





def save_uploaded_pdf(file_storage):

    """Validate and save uploaded PDF, returning (stored_filename, original_filename)."""

    original_filename = secure_filename(file_storage.filename)

    if not original_filename:

        raise ValueError("Invalid filename.")

    if not allowed_file(file_storage.filename):

        raise ValueError("Only PDF files are allowed.")

    if not validate_pdf_stream(file_storage):

        raise ValueError("Uploaded file must be a valid, non-empty PDF document.")



    stored_filename = f"{os.urandom(8).hex()}_{original_filename}"

    upload_dir = app.config["UPLOAD_FOLDER"]

    os.makedirs(upload_dir, exist_ok=True)

    file_storage.save(os.path.join(upload_dir, stored_filename))

    return stored_filename, original_filename





def remove_uploaded_file(filename):

    """Safely delete an uploaded file inside UPLOAD_FOLDER if it exists."""

    if not filename:

        return

    upload_dir = os.path.abspath(app.config["UPLOAD_FOLDER"])

    safe_name = os.path.basename(filename)

    target = os.path.abspath(os.path.join(upload_dir, safe_name))

    if target.startswith(upload_dir + os.sep) and os.path.isfile(target):

        try:

            os.remove(target)

        except OSError:

            pass





def get_csrf_token():

    if "_csrf_token" not in session:

        session["_csrf_token"] = secrets.token_hex(32)

    return session["_csrf_token"]





@app.before_request

def load_current_user():

    user_id = session.get("user_id")

    g.user = None

    if user_id is not None:

        conn = get_db()

        if session.get("role") == "admin":

            user = conn.execute("SELECT id, name, email, 'admin' AS role, '' AS roll_number, '' AS department, 0 AS must_change_password, created_at FROM admins WHERE id = ?", (user_id,)).fetchone()

        else:

            user = conn.execute("SELECT id, name, email, role, roll_number, department, must_change_password, created_at FROM users WHERE id = ?", (user_id,)).fetchone()

        if user is None:

            session.clear()

        else:

            g.user = user





@app.before_request

def protect_from_csrf():

    if request.method in ("POST", "PUT", "PATCH", "DELETE"):

        if app.config.get("WTF_CSRF_ENABLED", True):

            token = session.get("_csrf_token")

            submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")

            if not token or not submitted or not secrets.compare_digest(token, submitted):

                flash("Your session expired or the security token was invalid. Please try again.", "error")

                referrer = request.referrer

                if referrer and urlparse(referrer).netloc == request.host:

                    return redirect(referrer)

                return redirect(url_for("home"))





@app.context_processor

def inject_template_globals():

    return {

        "current_user": getattr(g, "user", None),

        "csrf_token": get_csrf_token,

        "format_deadline": format_deadline_display,

        "max_upload_mb": MAX_UPLOAD_MB,

    }





def login_required(role=None, allow_password_change_pending=False):

    def decorator(view_func):

        @wraps(view_func)

        def wrapped(*args, **kwargs):

            if g.user is None:

                flash("Please log in to continue.", "warning")

                portal = role if role in ("student", "faculty", "admin") else "student"

                return redirect(url_for("login", portal=portal))

            if not allow_password_change_pending and g.user["must_change_password"]:

                flash("Please change your temporary password before continuing.", "warning")

                return redirect(url_for("change_password"))

            role_allowed = (not role) or (g.user["role"] == role) or (role == "faculty" and g.user["role"] == "admin")

            if not role_allowed:

                flash("You do not have permission to access that portal.", "error")

                target = {"faculty": "teacher", "student": "student", "admin": "admin_dashboard"}.get(g.user["role"], "home")

                return redirect(url_for(target))

            return view_func(*args, **kwargs)



        return wrapped



    return decorator





@app.errorhandler(413)

def handle_file_too_large(error):

    flash(f"Uploaded file exceeds the {MAX_UPLOAD_MB} MB size limit.", "error")

    user = getattr(g, "user", None)

    role = user["role"] if user else session.get("role")

    if role == "faculty":

        return redirect(url_for("teacher"))

    if role == "student":

        return redirect(url_for("student"))

    return redirect(url_for("home"))





@app.errorhandler(404)

def handle_not_found(error):

    return render_template("error.html", code=404, title="Page Not Found", message="The requested page could not be found."), 404





@app.errorhandler(403)

def handle_forbidden(error):

    return render_template("error.html", code=403, title="Access Denied", message="You are not authorized to perform this action."), 403





# ---------------------------------------------------------------------------

# Public & Authentication Routes

# ---------------------------------------------------------------------------





@app.route("/")

def home():

    return render_template("index.html")





@app.route("/register", methods=["GET", "POST"])

def register():

    if g.user is not None:

        return redirect(url_for({"faculty": "teacher", "student": "student", "admin": "admin_dashboard"}[g.user["role"]]))



    if request.method == "POST":

        name = request.form.get("name", "").strip()

        email = request.form.get("email", "").strip().lower()

        roll_number = request.form.get("roll_number", "").strip()

        department = request.form.get("department", "").strip()

        password = request.form.get("password", "")

        confirm_password = request.form.get("confirm_password", "")



        errors = []

        if len(name) < 2:

            errors.append("Full name must be at least 2 characters.")

        if not EMAIL_RE.match(email):

            errors.append("Please enter a valid email address.")

        if not roll_number:

            errors.append("Roll number / Student ID is required.")

        if len(password) < 6:

            errors.append("Password must be at least 6 characters long.")

        if password != confirm_password:

            errors.append("Passwords do not match.")



        if errors:

            for err in errors:

                flash(err, "error")

            return render_template(

                "register.html",

                form_data={

                    "name": name,

                    "email": email,

                    "roll_number": roll_number,

                    "department": department,

                },

            )



        conn = get_db()

        existing = conn.execute(

            "SELECT id FROM users WHERE email = ?", (email,)

        ).fetchone()

        if existing:

            flash("An account with this email already exists. Please log in.", "error")

            return render_template(

                "register.html",

                form_data={

                    "name": name,

                    "email": email,

                    "roll_number": roll_number,

                    "department": department,

                },

            )



        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        conn.execute(

            """

            INSERT INTO users (name, email, password_hash, role, roll_number, department, created_at)

            VALUES (?, ?, ?, 'student', ?, ?, ?)

            """,

            (

                name,

                email,

                generate_password_hash(password),

                roll_number,

                department,

                now_iso,

            ),

        )

        conn.commit()

        flash("Registration successful! You can now log in to the Student Portal.", "success")

        return redirect(url_for("login", portal="student"))



    return render_template("register.html", form_data={})





@app.route("/faculty/register", methods=["GET", "POST"])
def faculty_register():
    if g.user is not None:
        return redirect(url_for({"faculty": "teacher", "student": "student", "admin": "admin_dashboard"}[g.user["role"]]))

    form_data = {}
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        department = request.form.get("department", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        form_data = {"name": name, "email": email, "department": department}
        errors = []
        if len(name) < 2:
            errors.append("Full name must be at least 2 characters.")
        if not EMAIL_RE.match(email):
            errors.append("Please enter a valid email address.")
        if len(password) < 6:
            errors.append("Password must be at least 6 characters long.")
        if password != confirm_password:
            errors.append("Passwords do not match.")
        if errors:
            for err in errors:
                flash(err, "error")
            return render_template("faculty_register.html", form_data=form_data)

        conn = get_db()
        existing_user = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        existing_admin = conn.execute("SELECT id FROM admins WHERE email = ?", (email,)).fetchone()
        if existing_user or existing_admin:
            flash("An account with this email already exists.", "error")
            return render_template("faculty_register.html", form_data=form_data)

        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """INSERT INTO users
               (name, email, password_hash, role, department, approval_status, created_at)
               VALUES (?, ?, ?, 'faculty', ?, 'pending', ?)""",
            (name, email, generate_password_hash(password), department, now_iso),
        )
        conn.commit()
        flash("Faculty registration submitted. Please wait for Admin approval before logging in.", "success")
        return redirect(url_for("login", portal="faculty"))

    return render_template("faculty_register.html", form_data=form_data)


@app.route("/login", methods=["GET", "POST"])

def login(portal_override=None):

    if g.user is not None:

        return redirect(url_for({"student": "student", "faculty": "teacher", "admin": "admin_dashboard"}.get(g.user["role"], "home")))

    portal = portal_override or request.args.get("portal") or request.form.get("portal") or "student"

    if portal not in ("student", "faculty", "admin"):

        portal = "student"

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()

        password = request.form.get("password", "")

        portal = request.form.get("portal", portal)

        if portal not in ("student", "faculty", "admin"):

            portal = "student"

        if not email or not password:

            flash("Please enter both email and password.", "error")

            return render_template("login.html", portal=portal, email=email)

        conn = get_db()

        if portal == "admin":

            user = conn.execute("SELECT id, name, email, password_hash FROM admins WHERE email = ?", (email,)).fetchone()

        else:

            user = conn.execute("SELECT * FROM users WHERE email = ? AND role = ?", (email, portal)).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):

            flash("Invalid email or password for this portal.", "error")

            return render_template("login.html", portal=portal, email=email)

        if portal == "faculty" and user["approval_status"] != "approved":

            if user["approval_status"] == "pending":

                flash("Your faculty account is awaiting Admin approval.", "warning")

            else:

                flash("Your faculty registration was not approved. Please contact the administrator.", "error")

            return render_template("login.html", portal=portal, email=email)

        session.clear(); session["user_id"] = user["id"]; session["role"] = portal; session["_csrf_token"] = secrets.token_hex(32)

        if portal == "admin":

            flash(f"Welcome, {user['name']}!", "success")

            return redirect(url_for("admin_dashboard"))

        if user["must_change_password"]:

            flash("Welcome! Please update your temporary password before continuing.", "warning")

            return redirect(url_for("change_password"))

        flash(f"Welcome back, {user['name']}!", "success")

        return redirect(url_for("teacher" if portal == "faculty" else "student"))

    return render_template("login.html", portal=portal, email="")





@app.route("/student/login", methods=["GET", "POST"])

def student_login():

    return login(portal_override="student")





@app.route("/faculty/login", methods=["GET", "POST"])

def faculty_login():

    return login(portal_override="faculty")





@app.route("/admin/login", methods=["GET", "POST"])

def admin_login():

    return login(portal_override="admin")





@app.route("/change-password", methods=["GET", "POST"])

@login_required(allow_password_change_pending=True)

def change_password():

    if request.method == "POST":

        current_password = request.form.get("current_password", "")

        new_password = request.form.get("new_password", "")

        confirm_password = request.form.get("confirm_password", "")



        conn = get_db()

        user = conn.execute(

            "SELECT id, password_hash FROM users WHERE id = ?", (g.user["id"],)

        ).fetchone()



        if user is None or not check_password_hash(user["password_hash"], current_password):

            flash("Current password is incorrect.", "error")

            return render_template("change_password.html")



        if len(new_password) < 6:

            flash("New password must be at least 6 characters long.", "error")

            return render_template("change_password.html")



        if new_password != confirm_password:

            flash("New passwords do not match.", "error")

            return render_template("change_password.html")



        if current_password == new_password:

            flash("New password must be different from your current password.", "error")

            return render_template("change_password.html")



        conn.execute(

            "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",

            (generate_password_hash(new_password), g.user["id"]),

        )

        conn.commit()

        flash("Password updated successfully!", "success")

        return redirect(url_for("teacher" if g.user["role"] == "faculty" else "student"))



    return render_template("change_password.html")





@app.route("/logout", methods=["POST"])

def logout():

    session.clear()

    flash("You have been logged out securely.", "info")

    return redirect(url_for("home"))





# ---------------------------------------------------------------------------

# Student Dashboard & Submission Routes

# ---------------------------------------------------------------------------





@app.route("/student")

@login_required("student")

def student():

    conn = get_db()

    assignments_raw = conn.execute(

        """

        SELECT a.*, u.name AS faculty_name

        FROM assignments a

        LEFT JOIN users u ON a.created_by = u.id

        ORDER BY a.id DESC

        """

    ).fetchall()



    submissions_raw = conn.execute(

        """

        SELECT s.*, a.max_marks, a.deadline, a.allow_late

        FROM submissions s

        LEFT JOIN assignments a ON s.assignment_id = a.id

        WHERE s.student_id = ?

        ORDER BY s.id DESC

        """,

        (g.user["id"],),

    ).fetchall()



    now = datetime.now()

    submissions = []

    sub_by_assignment = {}

    for row in submissions_raw:

        sub = dict(row)

        sub_deadline = parse_deadline(sub["deadline"]) if sub["deadline"] else None

        sub_past = bool(sub_deadline and now > sub_deadline)

        sub["can_resubmit"] = (

            sub["marks"] is None

            and (not sub_past or bool(sub["allow_late"]))

        )

        submissions.append(sub)

        if sub["assignment_id"] is not None:

            sub_by_assignment[sub["assignment_id"]] = sub



    assignments = []

    available_to_submit = []

    for row in assignments_raw:

        item = dict(row)

        deadline_dt = parse_deadline(row["deadline"])

        is_past_deadline = bool(deadline_dt and now > deadline_dt)

        existing_sub = sub_by_assignment.get(row["id"])



        item["is_past_deadline"] = is_past_deadline

        item["submission"] = existing_sub

        item["can_submit"] = existing_sub is None and (

            not is_past_deadline or bool(row["allow_late"])

        )



        if existing_sub:

            if existing_sub["marks"] is not None:

                item["status_label"] = "Evaluated"

                item["status_class"] = "badge-success"

            elif existing_sub["is_late"]:

                item["status_label"] = "Submitted (Late)"

                item["status_class"] = "badge-warning"

            else:

                item["status_label"] = "Submitted"

                item["status_class"] = "badge-info"

        elif is_past_deadline:

            if row["allow_late"]:

                item["status_label"] = "Overdue (Late Allowed)"

                item["status_class"] = "badge-warning"

            else:

                item["status_label"] = "Closed"

                item["status_class"] = "badge-danger"

        else:

            item["status_label"] = "Open"

            item["status_class"] = "badge-open"



        assignments.append(item)

        if item["can_submit"]:

            available_to_submit.append(item)



    evaluated_scores = [

        (sub["marks"], sub["max_marks"] or 100)

        for sub in submissions

        if sub["marks"] is not None

    ]

    avg_percentage = (

        round(

            sum((m / mx) * 100 for m, mx in evaluated_scores) / len(evaluated_scores),

            1,

        )

        if evaluated_scores

        else None

    )



    stats = {

        "total_assignments": len(assignments),

        "submitted_count": len(submissions),

        "evaluated_count": len(evaluated_scores),

        "pending_assignments": sum(1 for a in assignments if a["can_submit"]),

        "avg_percentage": avg_percentage,

    }



    return render_template(

        "student.html",

        assignments=assignments,

        available_to_submit=available_to_submit,

        submissions=submissions,

        stats=stats,

        notices=get_db().execute("SELECT * FROM notices WHERE audience IN ('all','student') ORDER BY id DESC LIMIT 20").fetchall(),

    )





@app.route("/submit", methods=["POST"])

@login_required("student")

def submit_assignment():

    assignment_id = request.form.get("assignment_id", "").strip()

    assignment_name = request.form.get("assignment_name", "").strip()

    file = request.files.get("file")



    if (not assignment_id and not assignment_name) or not file or file.filename == "":

        flash("Please select an assignment and choose a PDF file to upload.", "error")

        return redirect(url_for("student"))



    conn = get_db()

    if assignment_id:

        try:

            aid = int(assignment_id)

        except ValueError:

            flash("Invalid assignment selection.", "error")

            return redirect(url_for("student"))

        assignment = conn.execute(

            "SELECT * FROM assignments WHERE id = ?", (aid,)

        ).fetchone()

    else:

        assignment = conn.execute(

            "SELECT * FROM assignments WHERE title = ? ORDER BY id DESC LIMIT 1",

            (assignment_name,),

        ).fetchone()



    if assignment is None:

        flash("Selected assignment was not found.", "error")

        return redirect(url_for("student"))



    existing_sub = conn.execute(

        "SELECT id FROM submissions WHERE assignment_id = ? AND student_id = ?",

        (assignment["id"], g.user["id"]),

    ).fetchone()

    if existing_sub is not None:

        flash(

            "You have already submitted this assignment. Use 'Replace PDF' if it has not been evaluated yet.",

            "warning",

        )

        return redirect(url_for("student"))



    deadline_dt = parse_deadline(assignment["deadline"])

    now = datetime.now()

    is_late = 1 if (deadline_dt and now > deadline_dt) else 0



    if is_late and not assignment["allow_late"]:

        flash(

            "The deadline for this assignment has passed and late submissions are closed.",

            "error",

        )

        return redirect(url_for("student"))



    try:

        stored_filename, original_filename = save_uploaded_pdf(file)

    except ValueError as exc:

        flash(str(exc), "error")

        return redirect(url_for("student"))



    submitted_at = now.strftime("%Y-%m-%d %H:%M:%S")

    status = "late" if is_late else "submitted"



    try:

        conn.execute(

            """

            INSERT INTO submissions (

                assignment_id, assignment_name, student_id, filename,

                original_filename, submitted_at, is_late, status

            )

            VALUES (?, ?, ?, ?, ?, ?, ?, ?)

            """,

            (

                assignment["id"],

                assignment["title"],

                g.user["id"],

                stored_filename,

                original_filename,

                submitted_at,

                is_late,

                status,

            ),

        )

        conn.commit()

    except sqlite3.IntegrityError:

        remove_uploaded_file(stored_filename)

        flash("Duplicate submission detected for this assignment.", "error")

        return redirect(url_for("student"))



    if is_late:

        flash("Assignment submitted successfully (marked as Late Submission).", "warning")

    else:

        flash("Assignment submitted successfully!", "success")

    return redirect(url_for("student"))





@app.route("/resubmit/<int:submission_id>", methods=["POST"])

@login_required("student")

def resubmit_assignment(submission_id):

    file = request.files.get("file")

    if not file or file.filename == "":

        flash("Please choose a PDF file to replace your submission.", "error")

        return redirect(url_for("student"))



    conn = get_db()

    submission = conn.execute(

        """

        SELECT s.*, a.deadline, a.allow_late

        FROM submissions s

        LEFT JOIN assignments a ON s.assignment_id = a.id

        WHERE s.id = ? AND s.student_id = ?

        """,

        (submission_id, g.user["id"]),

    ).fetchone()



    if submission is None:

        flash("Submission not found.", "error")

        return redirect(url_for("student"))



    if submission["marks"] is not None:

        flash("Evaluated submissions cannot be replaced.", "error")

        return redirect(url_for("student"))



    deadline_dt = parse_deadline(submission["deadline"]) if submission["deadline"] else None

    now = datetime.now()

    is_late = 1 if (deadline_dt and now > deadline_dt) else 0

    if is_late and not submission["allow_late"]:

        flash("Deadline has passed and late submissions are closed.", "error")

        return redirect(url_for("student"))



    try:

        stored_filename, original_filename = save_uploaded_pdf(file)

    except ValueError as exc:

        flash(str(exc), "error")

        return redirect(url_for("student"))



    old_filename = submission["filename"]

    submitted_at = now.strftime("%Y-%m-%d %H:%M:%S")

    status = "late" if is_late else "submitted"



    conn.execute(

        """

        UPDATE submissions

        SET filename = ?, original_filename = ?, submitted_at = ?, is_late = ?, status = ?

        WHERE id = ? AND student_id = ?

        """,

        (

            stored_filename,

            original_filename,

            submitted_at,

            is_late,

            status,

            submission_id,

            g.user["id"],

        ),

    )

    conn.commit()

    remove_uploaded_file(old_filename)



    flash("Submission file updated successfully!", "success")

    return redirect(url_for("student"))





# ---------------------------------------------------------------------------

# Faculty / Teacher Dashboard & Management Routes

# ---------------------------------------------------------------------------





@app.route("/faculty")

@login_required("faculty")

def faculty_redirect():

    return redirect(url_for("teacher"))





@app.route("/teacher")

@login_required("faculty")

def teacher():

    conn = get_db()

    filter_assignment = request.args.get("assignment_id", "").strip()

    filter_status = request.args.get("status", "all").strip().lower()



    assignments_raw = conn.execute(

        """

        SELECT a.*,

               COUNT(s.id) AS submission_count,

               SUM(CASE WHEN s.marks IS NOT NULL THEN 1 ELSE 0 END) AS evaluated_count

        FROM assignments a

        LEFT JOIN submissions s ON s.assignment_id = a.id

        GROUP BY a.id

        ORDER BY a.id DESC

        """

    ).fetchall()



    now = datetime.now()

    assignments = []

    for row in assignments_raw:

        item = dict(row)

        deadline_dt = parse_deadline(row["deadline"])

        item["is_past_deadline"] = bool(deadline_dt and now > deadline_dt)

        assignments.append(item)



    query = """

        SELECT s.*,

               a.max_marks,

               a.deadline,

               u.name AS student_name,

               u.email AS student_email,

               u.roll_number AS student_roll_number

        FROM submissions s

        LEFT JOIN assignments a ON s.assignment_id = a.id

        LEFT JOIN users u ON s.student_id = u.id

        WHERE 1=1

    """

    params = []



    if filter_assignment:

        try:

            query += " AND s.assignment_id = ?"

            params.append(int(filter_assignment))

        except ValueError:

            filter_assignment = ""



    if filter_status == "pending":

        query += " AND s.marks IS NULL"

    elif filter_status == "evaluated":

        query += " AND s.marks IS NOT NULL"

    elif filter_status == "late":

        query += " AND s.is_late = 1"

    else:

        filter_status = "all"



    query += " ORDER BY s.id DESC"

    submissions = conn.execute(query, params).fetchall()



    totals = conn.execute(

        """

        SELECT COUNT(*) AS total,

               SUM(CASE WHEN marks IS NULL THEN 1 ELSE 0 END) AS pending,

               SUM(CASE WHEN marks IS NOT NULL THEN 1 ELSE 0 END) AS evaluated,

               SUM(CASE WHEN is_late = 1 THEN 1 ELSE 0 END) AS late

        FROM submissions

        """

    ).fetchone()



    stats = {

        "assignments_count": len(assignments),

        "submissions_count": totals["total"] or 0,

        "pending_count": totals["pending"] or 0,

        "evaluated_count": totals["evaluated"] or 0,

        "late_count": totals["late"] or 0,

    }



    default_deadline = datetime.now()

    return render_template(

        "teacher.html",

        assignments=assignments,

        submissions=submissions,

        stats=stats,

        filter_assignment=filter_assignment,

        filter_status=filter_status,

        min_deadline=default_deadline.strftime("%Y-%m-%dT%H:%M"),
        notices=conn.execute("SELECT * FROM notices WHERE audience IN ('all','faculty') ORDER BY id DESC LIMIT 20").fetchall(),
        faculty_requests=conn.execute("SELECT * FROM faculty_requests WHERE faculty_id=? ORDER BY id DESC LIMIT 20", (g.user["id"],)).fetchall(),

    )





@app.route("/create-assignment", methods=["POST"])

@login_required("faculty")

def create_assignment():

    title = request.form.get("title", "").strip()

    description = request.form.get("description", "").strip()

    deadline = request.form.get("deadline", "").strip()

    max_marks_raw = request.form.get("max_marks", "100").strip()

    allow_late = 1 if request.form.get("allow_late") == "on" else 0



    if not title or not description or not deadline:

        flash("Please fill in title, description, and deadline.", "error")

        return redirect(url_for("teacher"))



    deadline_dt = parse_deadline(deadline)

    if deadline_dt is None:

        flash("Invalid deadline format.", "error")

        return redirect(url_for("teacher"))



    if deadline_dt < datetime.now():

        flash("Assignment deadline cannot be in the past.", "error")

        return redirect(url_for("teacher"))



    try:

        max_marks = int(max_marks_raw)

        if not 1 <= max_marks <= 1000:

            raise ValueError

    except ValueError:

        flash("Maximum marks must be an integer between 1 and 1000.", "error")

        return redirect(url_for("teacher"))



    conn = get_db()

    duplicate = conn.execute(

        "SELECT id FROM assignments WHERE LOWER(title) = LOWER(?)", (title,)

    ).fetchone()

    if duplicate is not None:

        flash("An assignment with this title already exists. Please use a distinct title.", "error")

        return redirect(url_for("teacher"))



    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn.execute(

        """

        INSERT INTO assignments (

            title, description, deadline, max_marks, allow_late, created_by, created_at, updated_at

        )

        VALUES (?, ?, ?, ?, ?, ?, ?, ?)

        """,

        (title, description, deadline, max_marks, allow_late, g.user["id"], now_iso, now_iso),

    )

    conn.commit()



    flash("Assignment published successfully!", "success")

    return redirect(url_for("teacher"))





@app.route("/edit-assignment/<int:assignment_id>", methods=["GET", "POST"])

@login_required("faculty")

def edit_assignment(assignment_id):

    conn = get_db()

    assignment = conn.execute(

        "SELECT * FROM assignments WHERE id = ?", (assignment_id,)

    ).fetchone()

    if assignment is None:

        flash("Assignment not found.", "error")

        return redirect(url_for("teacher"))



    if request.method == "POST":

        title = request.form.get("title", "").strip()

        description = request.form.get("description", "").strip()

        deadline = request.form.get("deadline", "").strip()

        max_marks_raw = request.form.get("max_marks", "100").strip()

        allow_late = 1 if request.form.get("allow_late") == "on" else 0



        if not title or not description or not deadline:

            flash("All assignment fields are required.", "error")

            return render_template(

                "edit_assignment.html",

                assignment=assignment,

                deadline_value=to_datetime_local_value(deadline or assignment["deadline"]),

            )



        deadline_dt = parse_deadline(deadline)

        if deadline_dt is None:

            flash("Invalid deadline date/time.", "error")

            return render_template(

                "edit_assignment.html",

                assignment=assignment,

                deadline_value=to_datetime_local_value(assignment["deadline"]),

            )



        try:

            max_marks = int(max_marks_raw)

            if not 1 <= max_marks <= 1000:

                raise ValueError

        except ValueError:

            flash("Maximum marks must be between 1 and 1000.", "error")

            return render_template(

                "edit_assignment.html",

                assignment=assignment,

                deadline_value=to_datetime_local_value(deadline),

            )



        duplicate = conn.execute(

            "SELECT id FROM assignments WHERE LOWER(title) = LOWER(?) AND id != ?",

            (title, assignment_id),

        ).fetchone()

        if duplicate is not None:

            flash("Another assignment already uses that title.", "error")

            return render_template(

                "edit_assignment.html",

                assignment=assignment,

                deadline_value=to_datetime_local_value(deadline),

            )



        now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        conn.execute(

            """

            UPDATE assignments

            SET title = ?, description = ?, deadline = ?, max_marks = ?, allow_late = ?, updated_at = ?

            WHERE id = ?

            """,

            (title, description, deadline, max_marks, allow_late, now_iso, assignment_id),

        )

        # Keep denormalized assignment_name consistent on linked submissions

        conn.execute(

            "UPDATE submissions SET assignment_name = ? WHERE assignment_id = ?",

            (title, assignment_id),

        )

        conn.commit()

        flash("Assignment updated successfully!", "success")

        return redirect(url_for("teacher"))



    return render_template(

        "edit_assignment.html",

        assignment=assignment,

        deadline_value=to_datetime_local_value(assignment["deadline"]),

    )





@app.route("/delete-assignment/<int:assignment_id>", methods=["POST"])

@login_required("faculty")

def delete_assignment(assignment_id):

    conn = get_db()

    assignment = conn.execute(

        "SELECT id, title FROM assignments WHERE id = ?", (assignment_id,)

    ).fetchone()

    if assignment is None:

        flash("Assignment not found.", "error")

        return redirect(url_for("teacher"))



    linked_files = conn.execute(

        "SELECT filename FROM submissions WHERE assignment_id = ?",

        (assignment_id,),

    ).fetchall()



    conn.execute("DELETE FROM submissions WHERE assignment_id = ?", (assignment_id,))

    conn.execute("DELETE FROM assignments WHERE id = ?", (assignment_id,))

    conn.commit()



    for row in linked_files:

        remove_uploaded_file(row["filename"])



    flash(f"Assignment '{assignment['title']}' and its submissions were deleted.", "info")

    return redirect(url_for("teacher"))





@app.route("/evaluate/<int:submission_id>", methods=["POST"])

@login_required("faculty")

def evaluate(submission_id):

    marks_raw = request.form.get("marks", "").strip()

    feedback = request.form.get("feedback", "").strip()



    conn = get_db()

    submission = conn.execute(

        """

        SELECT s.id, COALESCE(a.max_marks, 100) AS max_marks

        FROM submissions s

        LEFT JOIN assignments a ON s.assignment_id = a.id

        WHERE s.id = ?

        """,

        (submission_id,),

    ).fetchone()

    if submission is None:

        flash("Submission not found.", "error")

        return redirect(url_for("teacher"))



    max_marks = submission["max_marks"]

    try:

        marks = int(marks_raw)

        if not 0 <= marks <= max_marks:

            raise ValueError

    except ValueError:

        flash(f"Marks must be an integer between 0 and {max_marks}.", "error")

        return redirect(url_for("teacher"))



    evaluated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn.execute(

        """

        UPDATE submissions

        SET marks = ?, feedback = ?, status = 'evaluated', evaluated_by = ?, evaluated_at = ?

        WHERE id = ?

        """,

        (marks, feedback, g.user["id"], evaluated_at, submission_id),

    )

    conn.commit()



    flash("Evaluation saved successfully!", "success")

    return redirect(url_for("teacher"))





# ---------------------------------------------------------------------------

# Protected File Download Route

# ---------------------------------------------------------------------------





@app.route("/download/<int:submission_id>")

@login_required()

def download_submission(submission_id):

    conn = get_db()

    submission = conn.execute(

        "SELECT * FROM submissions WHERE id = ?", (submission_id,)

    ).fetchone()

    if submission is None:

        abort(404)



    if g.user["role"] != "faculty" and submission["student_id"] != g.user["id"]:

        abort(403)



    upload_dir = os.path.abspath(app.config["UPLOAD_FOLDER"])

    safe_filename = os.path.basename(submission["filename"])

    file_path = os.path.abspath(os.path.join(upload_dir, safe_filename))



    if not file_path.startswith(upload_dir + os.sep) or not os.path.isfile(file_path):

        flash("Submitted file could not be found on the server.", "error")

        return redirect(url_for("teacher" if g.user["role"] == "faculty" else "student"))



    download_name = submission["original_filename"] or _strip_random_prefix(safe_filename)

    return send_from_directory(

        upload_dir,

        safe_filename,

        as_attachment=True,

        download_name=download_name,

    )





# ---------------------------------------------------------------------------

# Admin Portal

# ---------------------------------------------------------------------------



@app.route("/admin")

@login_required("admin")

def admin_dashboard():

    conn = get_db()

    stats = {

        "students": conn.execute("SELECT COUNT(*) FROM users WHERE role='student'").fetchone()[0],

        "faculty": conn.execute("SELECT COUNT(*) FROM users WHERE role='faculty'").fetchone()[0],

        "assignments": conn.execute("SELECT COUNT(*) FROM assignments").fetchone()[0],

        "submissions": conn.execute("SELECT COUNT(*) FROM submissions").fetchone()[0],

    }

    users = conn.execute("SELECT id, name, email, role, roll_number, department, created_at FROM users ORDER BY role, name COLLATE NOCASE").fetchall()

    pending_faculty = conn.execute(

        "SELECT id, name, email, department, created_at FROM users WHERE role='faculty' AND approval_status='pending' ORDER BY created_at ASC"

    ).fetchall()

    assignments = conn.execute("""SELECT a.id, a.title, a.deadline, a.max_marks, u.name AS faculty_name, COUNT(s.id) AS submission_count

        FROM assignments a LEFT JOIN users u ON u.id=a.created_by LEFT JOIN submissions s ON s.assignment_id=a.id

        GROUP BY a.id ORDER BY a.id DESC""").fetchall()

    faculty_requests = conn.execute("""SELECT r.*, u.name AS faculty_name, u.email AS faculty_email
        FROM faculty_requests r JOIN users u ON u.id=r.faculty_id ORDER BY
        CASE r.status WHEN 'pending' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END, r.id DESC""").fetchall()
    notices = conn.execute("SELECT * FROM notices ORDER BY id DESC LIMIT 30").fetchall()
    return render_template("admin.html", stats=stats, users=users, assignments=assignments,
        pending_faculty=pending_faculty, faculty_requests=faculty_requests, notices=notices)





@app.route("/admin/faculty/<int:user_id>/approve", methods=["POST"])
@login_required("admin")
def approve_faculty(user_id):
    conn = get_db()
    result = conn.execute(
        "UPDATE users SET approval_status='approved' WHERE id=? AND role='faculty' AND approval_status='pending'",
        (user_id,),
    )
    conn.commit()
    flash("Faculty account approved." if result.rowcount else "Pending faculty account was not found.", "success" if result.rowcount else "warning")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/faculty/<int:user_id>/reject", methods=["POST"])
@login_required("admin")
def reject_faculty(user_id):
    conn = get_db()
    result = conn.execute(
        "UPDATE users SET approval_status='rejected' WHERE id=? AND role='faculty' AND approval_status='pending'",
        (user_id,),
    )
    conn.commit()
    flash("Faculty registration rejected." if result.rowcount else "Pending faculty account was not found.", "success" if result.rowcount else "warning")
    return redirect(url_for("admin_dashboard"))


# ---------------------------------------------------------------------------
# Admin Notice Board and Faculty Help Desk
# ---------------------------------------------------------------------------

def _now_text():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

@app.route("/admin/notices/create", methods=["POST"])
@login_required("admin")
def create_notice():
    title = request.form.get("title", "").strip()
    body = request.form.get("body", "").strip()
    audience = request.form.get("audience", "all")
    if not title or not body or audience not in ("all", "student", "faculty"):
        flash("Enter a title, message, and valid audience.", "error")
    else:
        conn = get_db()
        conn.execute("INSERT INTO notices (title, body, audience, created_by, created_at) VALUES (?, ?, ?, ?, ?)",
                     (title, body, audience, g.user["id"], _now_text()))
        conn.commit()
        flash("Notice published successfully.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/notices/<int:notice_id>/delete", methods=["POST"])
@login_required("admin")
def delete_notice(notice_id):
    conn = get_db()
    conn.execute("DELETE FROM notices WHERE id=?", (notice_id,))
    conn.commit()
    flash("Notice deleted.", "info")
    return redirect(url_for("admin_dashboard"))

@app.route("/faculty/requests/create", methods=["POST"])
@login_required("faculty")
def create_faculty_request():
    subject = request.form.get("subject", "").strip()
    message = request.form.get("message", "").strip()
    if not subject or not message:
        flash("Please enter both a subject and message.", "error")
    elif len(subject) > 160 or len(message) > 5000:
        flash("Subject or message is too long.", "error")
    else:
        conn = get_db()
        conn.execute("INSERT INTO faculty_requests (faculty_id, subject, message, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                     (g.user["id"], subject, message, _now_text(), _now_text()))
        conn.commit()
        flash("Your request has been sent to Admin.", "success")
    return redirect(url_for("teacher"))

@app.route("/admin/requests/<int:request_id>/reply", methods=["POST"])
@login_required("admin")
def reply_faculty_request(request_id):
    reply = request.form.get("admin_reply", "").strip()
    status = request.form.get("status", "in_progress")
    if status not in ("pending", "in_progress", "resolved"):
        status = "in_progress"
    conn = get_db()
    result = conn.execute("UPDATE faculty_requests SET admin_reply=?, status=?, updated_at=? WHERE id=?",
                          (reply, status, _now_text(), request_id))
    conn.commit()
    flash("Faculty request updated." if result.rowcount else "Request not found.", "success" if result.rowcount else "warning")
    return redirect(url_for("admin_dashboard"))


# ---------------------------------------------------------------------------

# CLI Helpers

# ---------------------------------------------------------------------------





@app.cli.command("create-faculty")

def create_faculty_command():

    """Create a new faculty account interactively via Flask CLI."""

    import getpass



    name = input("Faculty Name: ").strip()

    email = input("Faculty Email: ").strip().lower()

    department = input("Department [Computer Science]: ").strip() or "Computer Science"

    password = getpass.getpass("Password (min 6 chars): ")



    if not name or not EMAIL_RE.match(email) or len(password) < 6:

        print("Error: Provide a valid name, email, and password (>= 6 characters).")

        return



    conn = get_db()

    if conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone():

        print("Error: A user with that email already exists.")

        return



    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    conn.execute(

        """

        INSERT INTO users (name, email, password_hash, role, department, created_at)

        VALUES (?, ?, ?, 'faculty', ?, ?)

        """,

        (name, email, generate_password_hash(password), department, now_iso),

    )

    conn.commit()

    print(f"Faculty account created for {email}.")





@app.cli.command("create-admin")

def create_admin_command():

    """Create an admin account; no public admin registration is provided."""

    import getpass

    name = input("Admin Name: ").strip()

    email = input("Admin Email: ").strip().lower()

    password = getpass.getpass("Admin Password (min 8 chars): ")

    if len(name) < 2 or not EMAIL_RE.match(email) or len(password) < 8:

        print("Error: valid name/email and password of at least 8 characters required.")

        return

    conn = get_db()

    if conn.execute("SELECT id FROM admins WHERE email = ?", (email,)).fetchone():

        print("An admin with that email already exists.")

        return

    conn.execute("INSERT INTO admins (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)",

        (name, email, generate_password_hash(password), datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

    conn.commit()

    print(f"Admin account created for {email}.")







def bootstrap_admin_from_environment():
    """Create or refresh the deployment Admin from environment variables."""
    admin_email = os.environ.get("OAS_ADMIN_EMAIL", "").strip().lower()
    admin_name = os.environ.get("OAS_ADMIN_NAME", "").strip()
    admin_password = os.environ.get("OAS_ADMIN_PASSWORD", "")

    # Do nothing in local development unless deployment credentials are supplied.
    if not any((admin_email, admin_name, admin_password)):
        return

    if not admin_email or not admin_name or not admin_password:
        raise RuntimeError(
            "Set OAS_ADMIN_EMAIL, OAS_ADMIN_NAME, and OAS_ADMIN_PASSWORD together."
        )
    if not EMAIL_RE.match(admin_email):
        raise RuntimeError("OAS_ADMIN_EMAIL must be a valid email address.")
    if len(admin_name) < 2:
        raise RuntimeError("OAS_ADMIN_NAME must contain at least 2 characters.")
    if len(admin_password) < 12:
        raise RuntimeError("OAS_ADMIN_PASSWORD must contain at least 12 characters.")

    conn = sqlite3.connect(DATABASE)
    try:
        existing_admin = conn.execute(
            "SELECT id FROM admins WHERE email = ? COLLATE NOCASE",
            (admin_email,),
        ).fetchone()
        password_hash = generate_password_hash(admin_password)
        created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if existing_admin:
            conn.execute(
                "UPDATE admins SET name = ?, password_hash = ? WHERE id = ?",
                (admin_name, password_hash, existing_admin[0]),
            )
        else:
            conn.execute(
                "INSERT INTO admins (name, email, password_hash, created_at) "
                "VALUES (?, ?, ?, ?)",
                (admin_name, admin_email, password_hash, created_at),
            )
        conn.commit()
    finally:
        conn.close()

# Initialize database when the application starts

init_db()

# Create or refresh the deployment Admin when credentials are configured.
bootstrap_admin_from_environment()



if __name__ == "__main__":

    debug_mode = os.environ.get("FLASK_DEBUG", "1").lower() in ("1", "true", "yes")

    port = int(os.environ.get("PORT", "5001"))

    app.run(debug=debug_mode, host="127.0.0.1", port=port)