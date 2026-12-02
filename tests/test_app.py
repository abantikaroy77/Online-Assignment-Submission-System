import io
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

import app as app_module


class OnlineAssignmentSystemTestCase(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="oas_test_")
        self.db_path = os.path.join(self.tmpdir, "test.db")
        self.upload_dir = os.path.join(self.tmpdir, "uploads")
        os.makedirs(self.upload_dir, exist_ok=True)

        self.faculty_email = "test.faculty@college.edu"
        self.faculty_password = secrets.token_urlsafe(12)
        os.environ["DEFAULT_FACULTY_EMAIL"] = self.faculty_email
        os.environ["DEFAULT_FACULTY_PASSWORD"] = self.faculty_password

        app_module.app.config.update(
            TESTING=True,
            DATABASE=self.db_path,
            UPLOAD_FOLDER=self.upload_dir,
            WTF_CSRF_ENABLED=True,
        )
        app_module.init_db(self.db_path)
        self.client = app_module.app.test_client()

    def tearDown(self):
        os.environ.pop("DEFAULT_FACULTY_EMAIL", None)
        os.environ.pop("DEFAULT_FACULTY_PASSWORD", None)
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _extract_csrf(self, html):
        match = re.search(
            r'name="csrf_token"\s+value="([0-9a-f]+)"', html
        )
        self.assertIsNotNone(match, "CSRF token not found in HTML response")
        return match.group(1)

    def _get_csrf(self, path="/login"):
        resp = self.client.get(path)
        return self._extract_csrf(resp.get_data(as_text=True))

    def _register_student(self, name="Alice Student", email="alice@college.edu", roll="CS101", password="Password123"):
        token = self._get_csrf("/register")
        return self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "name": name,
                "email": email,
                "roll_number": roll,
                "department": "Computer Science",
                "password": password,
                "confirm_password": password,
            },
            follow_redirects=True,
        )

    def _login(self, email, password, portal="student"):
        token = self._get_csrf(f"/login?portal={portal}")
        return self.client.post(
            "/login",
            data={
                "csrf_token": token,
                "portal": portal,
                "email": email,
                "password": password,
            },
            follow_redirects=True,
        )

    def _logout(self):
        with self.client.session_transaction() as sess:
            token = sess.get("_csrf_token")
        if not token:
            token = self._get_csrf("/")
        return self.client.post(
            "/logout",
            data={"csrf_token": token},
            follow_redirects=True,
        )

    def _pdf_bytes(self, content=b"Hello assignment PDF"):
        return b"%PDF-1.4\n" + content

    def test_landing_and_auth_redirects(self):
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Online Assignment Submission System", resp.data)
        self.assertIn(b'/login?portal=student', resp.data)
        self.assertIn(b'/login?portal=faculty', resp.data)
        self.assertNotIn(b'/faculty/login?portal=student', resp.data)

        # Ensure /student/login and /faculty/login render correct portals
        s_login = self.client.get("/student/login")
        self.assertIn(b"Student Portal Sign In", s_login.data)
        f_login = self.client.get("/faculty/login")
        self.assertIn(b"Faculty Portal Sign In", f_login.data)

        resp = self.client.get("/student", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.location)

        resp = self.client.get("/teacher", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.location)

    def test_student_registration_validation_and_hashing(self):
        # Mismatched password
        token = self._get_csrf("/register")
        resp = self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "name": "Bad Pass",
                "email": "bad@college.edu",
                "roll_number": "CS001",
                "password": "password1",
                "confirm_password": "password2",
            },
        )
        self.assertIn(b"Passwords do not match", resp.data)

        # Valid registration
        resp = self._register_student()
        self.assertIn(b"Registration successful", resp.data)

        # Duplicate email rejected
        resp = self._register_student()
        self.assertIn(b"already exists", resp.data)

        # Verify password hash in DB
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        user = conn.execute(
            "SELECT * FROM users WHERE email = ?", ("alice@college.edu",)
        ).fetchone()
        conn.close()
        self.assertIsNotNone(user)
        self.assertNotEqual(user["password_hash"], "Password123")
        self.assertEqual(user["role"], "student")

    def test_rbac_and_csrf_protection(self):
        self._register_student()
        self._login("alice@college.edu", "Password123", portal="student")

        # Student cannot access faculty dashboard
        resp = self.client.get("/teacher", follow_redirects=True)
        self.assertIn(b"You do not have permission", resp.data)

        # Student cannot create assignment even with valid CSRF
        token = self._get_csrf("/student")
        future = (datetime.now() + timedelta(days=3)).strftime("%Y-%m-%dT%H:%M")
        resp = self.client.post(
            "/create-assignment",
            data={
                "csrf_token": token,
                "title": "Hacked Assignment",
                "description": "Should fail",
                "deadline": future,
                "max_marks": "100",
            },
            follow_redirects=True,
        )
        self.assertIn(b"You do not have permission", resp.data)

        # Missing CSRF rejected
        resp = self.client.post("/logout", data={}, follow_redirects=True)
        self.assertIn(b"security token was invalid", resp.data)

    def test_full_faculty_and_student_workflow(self):
        faculty_email = self.faculty_email
        faculty_password = self.faculty_password

        # 1. Faculty login
        resp = self._login(faculty_email, faculty_password, portal="faculty")
        self.assertIn(b"Faculty Dashboard", resp.data)

        # 2. Past deadline validation on create
        token = self._get_csrf("/teacher")
        past_dt = (datetime.now() - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M")
        resp = self.client.post(
            "/create-assignment",
            data={
                "csrf_token": token,
                "title": "Past Assignment",
                "description": "Invalid past deadline",
                "deadline": past_dt,
                "max_marks": "100",
            },
            follow_redirects=True,
        )
        self.assertIn(b"cannot be in the past", resp.data)

        # 3. Create valid assignment
        future_dt = (datetime.now() + timedelta(days=5)).strftime("%Y-%m-%dT%H:%M")
        resp = self.client.post(
            "/create-assignment",
            data={
                "csrf_token": token,
                "title": "Algorithms Project",
                "description": "Implement Dijkstra shortest path.",
                "deadline": future_dt,
                "max_marks": "50",
                "allow_late": "on",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Assignment published successfully", resp.data)
        self.assertIn(b"Algorithms Project", resp.data)

        # 4. Edit assignment
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        aid = conn.execute(
            "SELECT id FROM assignments WHERE title = ?", ("Algorithms Project",)
        ).fetchone()["id"]
        conn.close()

        token = self._get_csrf(f"/edit-assignment/{aid}")
        resp = self.client.post(
            f"/edit-assignment/{aid}",
            data={
                "csrf_token": token,
                "title": "Algorithms Project v2",
                "description": "Implement Dijkstra and Bellman-Ford.",
                "deadline": future_dt,
                "max_marks": "50",
                "allow_late": "on",
            },
            follow_redirects=True,
        )
        self.assertIn(b"Assignment updated successfully", resp.data)
        self.assertIn(b"Algorithms Project v2", resp.data)

        self._logout()

        # 5. Student registers and logs in
        self._register_student("Bob Learner", "bob@college.edu", "CS202", "Secret123")
        self._login("bob@college.edu", "Secret123", portal="student")

        # Reject non-PDF and fake PDF
        token = self._get_csrf("/student")
        resp = self.client.post(
            "/submit",
            data={
                "csrf_token": token,
                "assignment_id": str(aid),
                "file": (io.BytesIO(b"plain text"), "notes.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Only PDF files are allowed", resp.data)

        resp = self.client.post(
            "/submit",
            data={
                "csrf_token": token,
                "assignment_id": str(aid),
                "file": (io.BytesIO(b"not really a pdf"), "fake.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"valid, non-empty PDF", resp.data)

        # Valid PDF upload
        resp = self.client.post(
            "/submit",
            data={
                "csrf_token": token,
                "assignment_id": str(aid),
                "file": (io.BytesIO(self._pdf_bytes()), "solution.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"Assignment submitted successfully", resp.data)

        # Duplicate submission blocked
        token = self._get_csrf("/student")
        resp = self.client.post(
            "/submit",
            data={
                "csrf_token": token,
                "assignment_id": str(aid),
                "file": (io.BytesIO(self._pdf_bytes()), "solution2.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"already submitted", resp.data)

        # Student can download own submission, another student cannot
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        sub_row = conn.execute(
            "SELECT id, filename FROM submissions WHERE assignment_id = ?", (aid,)
        ).fetchone()
        conn.close()
        sub_id = sub_row["id"]

        dl = self.client.get(f"/download/{sub_id}")
        self.assertEqual(dl.status_code, 200)
        self.assertIn(b"%PDF-1.4", dl.data)
        dl.close()

        # Resubmit before evaluation replaces file cleanly
        token = self._get_csrf("/student")
        resp = self.client.post(
            f"/resubmit/{sub_id}",
            data={
                "csrf_token": token,
                "file": (io.BytesIO(self._pdf_bytes(b"Updated content")), "solution_v2.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"updated successfully", resp.data)
        self._logout()

        # Second student cannot download Bob's submission (403)
        self._register_student("Carol", "carol@college.edu", "CS203", "Secret123")
        self._login("carol@college.edu", "Secret123", portal="student")
        dl_forbidden = self.client.get(f"/download/{sub_id}")
        self.assertEqual(dl_forbidden.status_code, 403)
        self._logout()

        # 6. Faculty evaluates submission
        self._login(faculty_email, faculty_password, portal="faculty")
        token = self._get_csrf("/teacher")

        # Out-of-range marks (max is 50) rejected
        resp = self.client.post(
            f"/evaluate/{sub_id}",
            data={"csrf_token": token, "marks": "60", "feedback": "Too high"},
            follow_redirects=True,
        )
        self.assertIn(b"between 0 and 50", resp.data)

        # Valid marks saved
        resp = self.client.post(
            f"/evaluate/{sub_id}",
            data={"csrf_token": token, "marks": "45", "feedback": "Great algorithm analysis!"},
            follow_redirects=True,
        )
        self.assertIn(b"Evaluation saved successfully", resp.data)
        self._logout()

        # Bob sees marks & feedback
        self._login("bob@college.edu", "Secret123", portal="student")
        resp = self.client.get("/student")
        self.assertIn(b"45", resp.data)
        self.assertIn(b"Great algorithm analysis!", resp.data)
        self._logout()

        # 7. Faculty deletes assignment and verifies DB + file cleanup
        self._login(faculty_email, faculty_password, portal="faculty")
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        stored_file = conn.execute(
            "SELECT filename FROM submissions WHERE id = ?", (sub_id,)
        ).fetchone()["filename"]
        conn.close()
        self.assertTrue(os.path.isfile(os.path.join(self.upload_dir, stored_file)))

        token = self._get_csrf("/teacher")
        resp = self.client.post(
            f"/delete-assignment/{aid}",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertIn(b"were deleted", resp.data)
        self.assertFalse(os.path.isfile(os.path.join(self.upload_dir, stored_file)))

    def test_late_submission_policies(self):
        # Insert two past-deadline assignments directly: one allow_late=1, one allow_late=0
        past_dt = (datetime.now() - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO assignments (title, description, deadline, max_marks, allow_late) VALUES (?, ?, ?, ?, ?)",
            ("Late Allowed Task", "Desc", past_dt, 100, 1),
        )
        conn.execute(
            "INSERT INTO assignments (title, description, deadline, max_marks, allow_late) VALUES (?, ?, ?, ?, ?)",
            ("Strict Closed Task", "Desc", past_dt, 100, 0),
        )
        conn.commit()
        late_id = conn.execute(
            "SELECT id FROM assignments WHERE title = 'Late Allowed Task'"
        ).fetchone()[0]
        closed_id = conn.execute(
            "SELECT id FROM assignments WHERE title = 'Strict Closed Task'"
        ).fetchone()[0]
        conn.close()

        self._register_student("Late Tester", "late@college.edu", "CS300", "Secret123")
        self._login("late@college.edu", "Secret123", portal="student")
        token = self._get_csrf("/student")

        # Strict assignment rejects past-deadline submission
        resp = self.client.post(
            "/submit",
            data={
                "csrf_token": token,
                "assignment_id": str(closed_id),
                "file": (io.BytesIO(self._pdf_bytes()), "closed.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"late submissions are closed", resp.data)

        # Late-allowed assignment accepts and marks as Late
        resp = self.client.post(
            "/submit",
            data={
                "csrf_token": token,
                "assignment_id": str(late_id),
                "file": (io.BytesIO(self._pdf_bytes()), "late.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"marked as Late Submission", resp.data)

        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        sub = conn.execute(
            "SELECT is_late, status FROM submissions WHERE assignment_id = ?", (late_id,)
        ).fetchone()
        conn.close()
        self.assertEqual(sub["is_late"], 1)
        self.assertEqual(sub["status"], "late")

    def test_legacy_database_migration_preserves_data(self):
        legacy_db = os.path.join(self.tmpdir, "legacy.db")
        conn = sqlite3.connect(legacy_db)
        conn.execute(
            """
            CREATE TABLE assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                deadline TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                assignment_name TEXT NOT NULL,
                filename TEXT NOT NULL,
                marks INTEGER DEFAULT NULL,
                feedback TEXT DEFAULT ''
            )
            """
        )
        conn.execute(
            "INSERT INTO assignments (title, description, deadline) VALUES (?, ?, ?)",
            ("Python Programming Assignment", "Arithmetic ops", "2026-11-29"),
        )
        conn.execute(
            "INSERT INTO submissions (assignment_name, filename, marks, feedback) VALUES (?, ?, ?, ?)",
            ("Python Programming Assignment", "9924ceabff448892_2.pdf", 85, "Good work!"),
        )
        conn.commit()
        conn.close()

        app_module.init_db(legacy_db)

        conn = sqlite3.connect(legacy_db)
        conn.row_factory = sqlite3.Row
        sub = conn.execute("SELECT * FROM submissions WHERE id = 1").fetchone()
        faculty_cnt = conn.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'faculty'"
        ).fetchone()[0]
        conn.close()

        self.assertEqual(sub["assignment_id"], 1)
        self.assertEqual(sub["original_filename"], "2.pdf")
        self.assertEqual(sub["marks"], 85)
        self.assertEqual(sub["status"], "evaluated")
        self.assertEqual(faculty_cnt, 1)

    def test_teacher_filters_and_file_size_limit(self):
        faculty_email = self.faculty_email
        faculty_password = self.faculty_password
        self._login(faculty_email, faculty_password, portal="faculty")

        future_dt = (datetime.now() + timedelta(days=4)).strftime("%Y-%m-%dT%H:%M")
        token = self._get_csrf("/teacher")
        self.client.post(
            "/create-assignment",
            data={
                "csrf_token": token,
                "title": "Filter Test Task",
                "description": "Filter test",
                "deadline": future_dt,
                "max_marks": "100",
                "allow_late": "on",
            },
            follow_redirects=True,
        )

        resp = self.client.get("/teacher?status=pending")
        self.assertEqual(resp.status_code, 200)
        resp = self.client.get("/teacher?status=evaluated")
        self.assertEqual(resp.status_code, 200)
        resp = self.client.get("/teacher?status=late")
        self.assertEqual(resp.status_code, 200)
        self._logout()

        # Test oversized upload (> 10 MB)
        self._register_student("Size Tester", "size@college.edu", "CS400", "Secret123")
        self._login("size@college.edu", "Secret123", portal="student")
        token = self._get_csrf("/student")
        oversized = b"%PDF-1.4\n" + (b"0" * (11 * 1024 * 1024))
        resp = self.client.post(
            "/submit",
            data={
                "csrf_token": token,
                "assignment_id": "1",
                "file": (io.BytesIO(oversized), "huge.pdf"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        self.assertIn(b"exceeds", resp.data)

        # Verify logout clears session
        resp = self._logout()
        self.assertIn(b"logged out", resp.data)
        resp = self.client.get("/student", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)

        # Verify static CSS and 404 page
        css_resp = self.client.get("/static/css/style.css")
        self.assertEqual(css_resp.status_code, 200)
        self.assertIn(b"--navy", css_resp.data)
        css_resp.close()

        not_found = self.client.get("/nonexistent-route")
        self.assertEqual(not_found.status_code, 404)
        self.assertIn(b"Page Not Found", not_found.data)

    def test_forced_password_change_flow(self):
        temp_pw = secrets.token_urlsafe(10)
        new_pw = secrets.token_urlsafe(12)
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """
            INSERT INTO users (name, email, password_hash, role, must_change_password, created_at)
            VALUES (?, ?, ?, 'faculty', 1, '2026-12-02 00:00:00')
            """,
            ("Temp Faculty", "temp.faculty@college.edu", generate_password_hash(temp_pw)),
        )
        conn.commit()
        conn.close()

        resp = self._login("temp.faculty@college.edu", temp_pw, portal="faculty")
        self.assertIn(b"Change Password", resp.data)

        # Cannot bypass to /teacher while must_change_password=1
        blocked = self.client.get("/teacher", follow_redirects=True)
        self.assertIn(b"change your temporary password", blocked.data)

        token = self._get_csrf("/change-password")
        resp = self.client.post(
            "/change-password",
            data={
                "csrf_token": token,
                "current_password": temp_pw,
                "new_password": new_pw,
                "confirm_password": new_pw,
            },
            follow_redirects=True,
        )
        self.assertIn(b"Password updated successfully", resp.data)
        self.assertIn(b"Faculty Dashboard", resp.data)


if __name__ == "__main__":
    unittest.main()
