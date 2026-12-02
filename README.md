# Online Assignment Submission System

A full-stack Flask web application for managing academic assignments, student PDF submissions, deadlines, and faculty evaluations with role-based authentication.

## Tech Stack

- **Backend:** Python 3, Flask 3.1, Werkzeug Security (`scrypt`/`pbkdf2` password hashing)
- **Database:** SQLite (`assignments.db`) with automatic non-destructive schema migration
- **Frontend:** Jinja2 templates, custom responsive CSS (`static/css/style.css`)
- **Configuration:** `python-dotenv` (`.env`)

## Features

- **Authentication & Security:** Student registration, Student & Faculty login/logout, Werkzeug password hashing, session-based role-based access control (`student` vs `faculty`), and CSRF protection on all state-changing requests.
- **Student Dashboard (`/student`):** Summary metrics, assignment list with deadline/status badges, PDF upload validation (`.pdf`, `%PDF-` signature, max 10 MB), duplicate submission prevention, pre-evaluation PDF replacement, personal submission history, and marks/feedback view.
- **Faculty Dashboard (`/teacher`):** Summary metrics, create/edit/delete assignments with deadline and max-marks validation, configurable late submission policy, submission filtering by assignment and status (`Pending`, `Evaluated`, `Late`), secure PDF downloads, and marks/feedback evaluation.

## Setup & Running Locally

```bash
# 1. Create and activate virtual environment (already present as venv/)
python3 -m venv venv
source venv/bin/activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment variables (copy .env.example to .env and customize)
cp .env.example .env

# 4. Run the application
python app.py
```

The app runs at `http://127.0.0.1:5001` (or the `PORT` configured in `.env`).

### Default Faculty Account

If no faculty account exists in the database on startup, one is created using `DEFAULT_FACULTY_EMAIL` and `DEFAULT_FACULTY_PASSWORD` from `.env`. If `DEFAULT_FACULTY_PASSWORD` is omitted, a one-time random temporary password is generated and printed to the startup console, and the account is required to update it via `/change-password` on first login. You can also create faculty accounts interactively via:

```bash
flask --app app create-faculty
```

## Running Tests

```bash
venv/bin/python -m unittest discover -s tests -v
```
