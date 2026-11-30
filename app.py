
from flask import Flask, render_template, request, redirect, url_for, flash
import sqlite3
import os
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "local-development-key")

DATABASE = "assignments.db"
UPLOAD_FOLDER = "uploads"
ALLOWED_EXTENSIONS = {"pdf"}

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS assignments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            deadline TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            assignment_name TEXT NOT NULL,
            filename TEXT NOT NULL,
            marks INTEGER DEFAULT NULL,
            feedback TEXT DEFAULT ''
        )
    """)

    conn.commit()
    conn.close()


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/student")
def student():
    conn = get_db()
    assignments = conn.execute(
        "SELECT * FROM assignments ORDER BY id DESC"
    ).fetchall()

    submissions = conn.execute(
        "SELECT * FROM submissions ORDER BY id DESC"
    ).fetchall()

    conn.close()

    return render_template(
        "student.html",
        assignments=assignments,
        submissions=submissions
    )


@app.route("/teacher")
def teacher():
    conn = get_db()

    assignments = conn.execute(
        "SELECT * FROM assignments ORDER BY id DESC"
    ).fetchall()

    submissions = conn.execute(
        "SELECT * FROM submissions ORDER BY id DESC"
    ).fetchall()

    conn.close()

    return render_template(
        "teacher.html",
        assignments=assignments,
        submissions=submissions
    )


@app.route("/create-assignment", methods=["POST"])
def create_assignment():
    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    deadline = request.form.get("deadline", "")

    if not title or not description or not deadline:
        flash("Please fill all assignment details.")
        return redirect(url_for("teacher"))

    conn = get_db()

    conn.execute(
        "INSERT INTO assignments (title, description, deadline) VALUES (?, ?, ?)",
        (title, description, deadline)
    )

    conn.commit()
    conn.close()

    flash("Assignment published successfully!")
    return redirect(url_for("teacher"))


@app.route("/submit", methods=["POST"])
def submit_assignment():
    assignment_name = request.form.get("assignment_name", "").strip()
    file = request.files.get("file")

    if not assignment_name or not file or file.filename == "":
        flash("Please provide assignment name and PDF.")
        return redirect(url_for("student"))

    if not allowed_file(file.filename):
        flash("Only PDF files are allowed.")
        return redirect(url_for("student"))

    filename = secure_filename(file.filename)

    if not filename:
        flash("Invalid filename.")
        return redirect(url_for("student"))

    filename = f"{os.urandom(8).hex()}_{filename}"
    file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))

    conn = get_db()

    conn.execute(
        "INSERT INTO submissions (assignment_name, filename) VALUES (?, ?)",
        (assignment_name, filename)
    )

    conn.commit()
    conn.close()

    flash("Assignment submitted successfully!")
    return redirect(url_for("student"))


@app.route("/evaluate/<int:submission_id>", methods=["POST"])
def evaluate(submission_id):
    marks = request.form.get("marks", "").strip()
    feedback = request.form.get("feedback", "").strip()

    try:
        marks = int(marks)
        if not 0 <= marks <= 100:
            raise ValueError
    except ValueError:
        flash("Marks must be between 0 and 100.")
        return redirect(url_for("teacher"))

    conn = get_db()

    conn.execute(
        "UPDATE submissions SET marks=?, feedback=? WHERE id=?",
        (marks, feedback, submission_id)
    )

    conn.commit()
    conn.close()

    flash("Evaluation saved successfully!")
    return redirect(url_for("teacher"))



# Initialize database when the application starts
init_db()

if __name__ == "__main__":
    app.run(debug=True)

    

