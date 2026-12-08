
import os
import json
import sqlite3
import base64
import uuid
from datetime import datetime
from io import BytesIO

import cv2
import numpy as np
from flask import (
    Flask, request, jsonify, redirect, render_template, render_template_string,
    send_file, url_for,
)
from deepface import DeepFace
from werkzeug.utils import secure_filename

from auth import (
    audit, create_tables as create_auth_tables, get_current_user, has_permission,
    init_auth, login_required, permission_required,
)

app = Flask(__name__)

os.makedirs("database", exist_ok=True)
os.makedirs("uploads", exist_ok=True)

DB = os.environ.get("DATABASE_PATH", "database/attendance.db")
THRESHOLD = 0.30

app.config["DATABASE"] = DB

# Sign-in, server-side sessions, CSRF protection and role-based access control (auth/).
# Every route must say who may use it (@login_required / @permission_required);
# a route without a rule is refused for everyone.
init_auth(app)


def connect_db():
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    conn = connect_db()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS students (
            student_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            face_embedding TEXT NOT NULL,
            photo_path TEXT,
            created_at TEXT
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS attendance (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT NOT NULL,
            attendance_date TEXT NOT NULL,
            attendance_time TEXT NOT NULL,
            status TEXT DEFAULT 'Present',
            UNIQUE(student_id, attendance_date),
            FOREIGN KEY(student_id) REFERENCES students(student_id)
        )
    """)

    create_auth_tables(conn)  # users, auth_sessions, audit_log

    conn.commit()
    conn.close()


def get_embedding(image):
    result = DeepFace.represent(
        img_path=image,
        model_name="Facenet512",
        detector_backend="opencv",
        enforce_detection=True
    )

    if len(result) != 1:
        raise ValueError("Please provide an image containing exactly one face.")

    return np.array(result[0]["embedding"], dtype=np.float64)


def save_live_photo(data_url):
    """Save a captured webcam data URL and return its path and face embedding."""
    if not data_url or not data_url.startswith("data:image/"):
        raise ValueError("Please capture a photo using the camera.")
    try:
        encoded = data_url.split(",", 1)[1]
        image_bytes = base64.b64decode(encoded, validate=True)
    except Exception:
        raise ValueError("The captured photo is invalid.")

    image_array = np.frombuffer(image_bytes, np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("Unable to read the captured photo.")

    path = os.path.join("uploads", str(uuid.uuid4()) + "_live.jpg")
    with open(path, "wb") as photo_file:
        photo_file.write(image_bytes)
    try:
        embedding = get_embedding(path)
        return path, embedding
    except Exception:
        if os.path.exists(path):
            os.remove(path)
        raise


def cosine_distance(first, second):
    denominator = np.linalg.norm(first) * np.linalg.norm(second)

    if denominator == 0:
        return 1.0

    similarity = np.dot(first, second) / denominator
    return 1.0 - similarity


@app.route("/")
@login_required
def home():
    # Students have their own page that shows only their own attendance.
    if has_permission("attendance.view_own") and not has_permission("attendance.view_all"):
        return redirect(url_for("my_attendance"))

    conn = connect_db()

    # Only load the data this user's role may see (the template also hides the sections).
    students = []
    if has_permission("students.view"):
        students = conn.execute(
            "SELECT student_id, name FROM students ORDER BY name"
        ).fetchall()

    records = []
    if has_permission("attendance.view_all"):
        records = conn.execute("""
            SELECT a.id, a.student_id, s.name,
                   a.attendance_date, a.attendance_time, a.status
            FROM attendance a
            JOIN students s ON a.student_id = s.student_id
            ORDER BY a.id DESC
        """).fetchall()

    conn.close()

    return render_template_string(
        PAGE,
        students=students,
        records=records
    )


@app.route("/register", methods=["POST"])
@permission_required("students.manage")
def register():
    student_id = request.form.get("student_id", "").strip()
    name = request.form.get("name", "").strip()
    photo = request.files.get("photo")
    photo_data = request.form.get("photo_data", "").strip()

    if not student_id or not name:
        return jsonify({"error": "Please enter the student ID and name."}), 400

    has_file = bool(photo and photo.filename)
    has_live_photo = bool(photo_data)
    if has_file == has_live_photo:
        return jsonify({"error": "Choose either a photo file or capture a live photo, not both."}), 400

    conn = connect_db()
    existing = conn.execute(
        "SELECT student_id FROM students WHERE student_id = ?", (student_id,)
    ).fetchone()
    if existing:
        conn.close()
        return jsonify({"error": "Student ID already registered."}), 400

    path = None
    try:
        if has_live_photo:
            path, embedding = save_live_photo(photo_data)
        else:
            filename = secure_filename(photo.filename)
            if not filename.lower().endswith((".jpg", ".jpeg", ".png")):
                return jsonify({"error": "Only JPG and PNG images are allowed."}), 400
            path = os.path.join("uploads", str(uuid.uuid4()) + "_" + filename)
            photo.save(path)
            embedding = get_embedding(path)

        conn.execute("""
            INSERT INTO students
            (student_id, name, face_embedding, photo_path, created_at)
            VALUES (?, ?, ?, ?, ?)
        """, (student_id, name, json.dumps(embedding.tolist()), path,
              datetime.now().isoformat()))
        conn.commit()
    except Exception as e:
        conn.rollback()
        if path and os.path.exists(path):
            os.remove(path)
        return jsonify({"error": f"Registration failed: {str(e)}"}), 400
    finally:
        conn.close()

    audit("student_registered", target=student_id, detail=f"name: {name}")
    return jsonify({"message": f"{name} registered successfully!"})


@app.route("/delete_student", methods=["POST"])
@permission_required("students.manage")
def delete_student():
    student_id = request.form.get("student_id", "").strip()
    if not student_id:
        return jsonify({"error": "Student ID is required."}), 400

    conn = connect_db()
    student = conn.execute(
        "SELECT name, photo_path FROM students WHERE student_id = ?", (student_id,)
    ).fetchone()
    if not student:
        conn.close()
        return jsonify({"error": "Student not found."}), 404

    try:
        conn.execute("DELETE FROM attendance WHERE student_id = ?", (student_id,))
        conn.execute("DELETE FROM students WHERE student_id = ?", (student_id,))
        conn.commit()
    except Exception as e:
        conn.rollback()
        conn.close()
        return jsonify({"error": f"Delete failed: {str(e)}"}), 500
    finally:
        try:
            conn.close()
        except Exception:
            pass

    photo_path = student["photo_path"]
    if photo_path and os.path.exists(photo_path):
        try:
            os.remove(photo_path)
        except OSError:
            pass

    audit("student_deleted", target=student_id,
          detail=f"name: {student['name']}; attendance history deleted")
    return jsonify({"message": f"Student {student['name']} and their attendance history were deleted."})


@app.route("/delete_attendance/<int:attendance_id>", methods=["POST"])
@permission_required("students.manage")
def delete_attendance(attendance_id):
    conn = connect_db()
    record = conn.execute(
        "SELECT student_id FROM attendance WHERE id = ?", (attendance_id,)
    ).fetchone()
    if not record:
        conn.close()
        return jsonify({"error": "Attendance record not found."}), 404

    conn.execute("DELETE FROM attendance WHERE id = ?", (attendance_id,))
    conn.commit()
    conn.close()
    audit("attendance_deleted", target=record["student_id"],
          detail=f"attendance record ID: {attendance_id}")
    return jsonify({"message": "Attendance record deleted successfully."})


@app.route("/edit_student", methods=["POST"])
@permission_required("students.manage")
def edit_student():
    student_id = request.form.get("student_id", "").strip()
    name = request.form.get("name", "").strip()
    photo = request.files.get("photo")

    if not student_id or not name:
        return jsonify({"error": "Student ID and name are required."}), 400

    conn = connect_db()
    student = conn.execute(
        "SELECT * FROM students WHERE student_id = ?", (student_id,)
    ).fetchone()

    if not student:
        conn.close()
        return jsonify({"error": "Student not found."}), 404

    old_photo_path = student["photo_path"]
    new_photo_path = None

    try:
        if photo and photo.filename:
            filename = secure_filename(photo.filename)
            if not filename.lower().endswith((".jpg", ".jpeg", ".png")):
                return jsonify({"error": "Only JPG and PNG images are allowed."}), 400

            new_photo_path = os.path.join(
                "uploads", str(uuid.uuid4()) + "_" + filename
            )
            photo.save(new_photo_path)
            embedding = get_embedding(new_photo_path)

            conn.execute("""
                UPDATE students
                SET name = ?, face_embedding = ?, photo_path = ?
                WHERE student_id = ?
            """, (name, json.dumps(embedding.tolist()), new_photo_path, student_id))
        else:
            conn.execute(
                "UPDATE students SET name = ? WHERE student_id = ?",
                (name, student_id)
            )

        conn.commit()

        if new_photo_path and old_photo_path and os.path.exists(old_photo_path):
            try:
                os.remove(old_photo_path)
            except OSError:
                pass

    except Exception as e:
        conn.rollback()
        if new_photo_path and os.path.exists(new_photo_path):
            os.remove(new_photo_path)
        return jsonify({"error": f"Update failed: {str(e)}"}), 400
    finally:
        conn.close()

    # A new face photo changes whose face is accepted for this student, so log it.
    change = "face photo replaced, name: " if new_photo_path else "name: "
    audit("student_updated", target=student_id, detail=change + name)
    return jsonify({"message": f"Student {name} updated successfully."})


@app.route("/mark_attendance", methods=["POST"])
@permission_required("attendance.mark")
def mark_attendance():
    data = request.get_json(silent=True) or {}
    image_data = data.get("image", "")

    if not image_data.startswith("data:image/"):
        return jsonify({"error": "Invalid camera image."}), 400

    try:
        encoded = image_data.split(",", 1)[1]
        image_bytes = base64.b64decode(encoded)

        image_array = np.frombuffer(image_bytes, np.uint8)
        image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

        if image is None:
            return jsonify({"error": "Unable to read camera image."}), 400

        live_embedding = get_embedding(image)

    except Exception as e:
        return jsonify({"error": f"Face capture failed: {str(e)}"}), 400

    conn = connect_db()

    students = conn.execute(
        "SELECT * FROM students"
    ).fetchall()

    if not students:
        conn.close()
        return jsonify({"error": "No students registered yet."}), 400

    best_match = None
    best_distance = float("inf")

    for student in students:
        stored_embedding = np.array(
            json.loads(student["face_embedding"]),
            dtype=np.float64
        )

        distance = cosine_distance(live_embedding, stored_embedding)

        if distance < best_distance:
            best_distance = distance
            best_match = student

    if best_match is None or best_distance > THRESHOLD:
        conn.close()
        return jsonify({
            "error": "Face not recognized. Attendance not marked.",
            "distance": round(best_distance, 4)
        }), 404

    now = datetime.now()
    date = now.strftime("%Y-%m-%d")
    time = now.strftime("%I:%M:%S %p")

    try:
        conn.execute("""
            INSERT INTO attendance
            (student_id, attendance_date, attendance_time, status)
            VALUES (?, ?, ?, 'Present')
        """, (
            best_match["student_id"],
            date,
            time
        ))

        conn.commit()

        result = {
            "message": "Attendance marked successfully!",
            "student_id": best_match["student_id"],
            "name": best_match["name"],
            "date": date,
            "time": time,
            "distance": round(best_distance, 4)
        }

    except sqlite3.IntegrityError:
        result = {
            "error": f"Attendance already marked today for {best_match['name']}."
        }

    finally:
        conn.close()

    if "error" in result:
        return jsonify(result), 409

    audit("attendance_marked", target=result["student_id"],
          detail=f"face distance {result['distance']}")
    return jsonify(result)


@app.route("/export_attendance")
@permission_required("attendance.export")
def export_attendance():
    conn = connect_db()
    records = conn.execute("""
        SELECT a.student_id, s.name,
               a.attendance_date, a.attendance_time, a.status
        FROM attendance a
        JOIN students s ON a.student_id = s.student_id
        ORDER BY a.attendance_date DESC, a.attendance_time DESC
    """).fetchall()
    conn.close()

    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter

        workbook = Workbook()
        sheet = workbook.active
        sheet.title = "Attendance Records"

        headers = ["Student ID", "Student Name", "Attendance Date",
                   "Attendance Time", "Status"]
        sheet.append(headers)

        for cell in sheet[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill(
                fill_type="solid", fgColor="1E3A8A"
            )
            cell.alignment = Alignment(horizontal="center")

        for record in records:
            sheet.append([
                record["student_id"],
                record["name"],
                record["attendance_date"],
                record["attendance_time"],
                record["status"]
            ])

        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions

        column_widths = [18, 26, 20, 20, 16]
        for index, width in enumerate(column_widths, start=1):
            sheet.column_dimensions[get_column_letter(index)].width = width

        output = BytesIO()
        workbook.save(output)
        output.seek(0)

        filename = "attendance_report_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".xlsx"

        audit("attendance_exported", detail=f"{len(records)} records")
        return send_file(
            output,
            as_attachment=True,
            download_name=filename,
            mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        )

    except ImportError:
        return jsonify({
            "error": "Excel export requires openpyxl. Install it using: python -m pip install openpyxl"
        }), 500



@app.route("/records")
@permission_required("attendance.view_all", "attendance.view_own")
def records():
    query = """
        SELECT a.id, a.student_id, s.name,
               a.attendance_date, a.attendance_time, a.status
        FROM attendance a
        JOIN students s ON a.student_id = s.student_id
    """
    conn = connect_db()

    if has_permission("attendance.view_all"):
        data = conn.execute(query + " ORDER BY a.id DESC").fetchall()
    else:
        # Students get only their own rows. The student ID comes from their account,
        # never from the request, so it cannot be swapped for someone else's.
        data = conn.execute(
            query + " WHERE a.student_id = ? ORDER BY a.id DESC",
            (get_current_user().student_id,)
        ).fetchall()

    conn.close()

    return jsonify([dict(row) for row in data])


@app.route("/my-attendance")
@permission_required("attendance.view_own")
def my_attendance():
    student_id = get_current_user().student_id
    conn = connect_db()

    student = conn.execute(
        "SELECT student_id, name FROM students WHERE student_id = ?", (student_id,)
    ).fetchone()

    attendance = conn.execute("""
        SELECT attendance_date, attendance_time, status
        FROM attendance
        WHERE student_id = ?
        ORDER BY id DESC
    """, (student_id,)).fetchall()

    conn.close()

    present = sum(1 for record in attendance if record["status"] == "Present")
    return render_template(
        "my_attendance.html", student=student, records=attendance, present=present
    )


PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Face Recognition Attendance</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="csrf-token" content="{{ csrf_token() }}">
    <link rel="stylesheet" href="{{ url_for('static', filename='css/auth.css') }}">

    <style>
        * { box-sizing: border-box; }

        body {
            margin: 0;
            font-family: Arial, sans-serif;
            background: #f1f5f9;
            color: #1e293b;
        }

        header {
            background: #172554;
            color: white;
            padding: 22px;
            text-align: center;
        }

        header p { color: #cbd5e1; }

        .container {
            max-width: 1100px;
            margin: 30px auto;
            padding: 15px;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 20px;
        }

        .card {
            background: white;
            padding: 22px;
            border-radius: 12px;
            box-shadow: 0 3px 12px #00000010;
            margin-bottom: 22px;
        }

        h2 { margin-top: 0; }

        input {
            width: 100%;
            padding: 12px;
            margin: 9px 0 16px;
            border: 1px solid #cbd5e1;
            border-radius: 7px;
        }

        /* Radio buttons and checkboxes keep their normal size next to their text,
           instead of stretching across the card like the text boxes above. */
        input[type="radio"],
        input[type="checkbox"] {
            width: auto;
            padding: 0;
            margin: 0 8px 0 0;
            border: none;
            accent-color: #2563eb;
        }

        .radio-group {
            display: flex;
            flex-wrap: wrap;
            gap: 10px 28px;
            margin: 9px 0 16px;
        }

        .radio-group label {
            display: inline-flex;
            align-items: center;
            cursor: pointer;
        }

        button {
            padding: 12px 17px;
            background: #2563eb;
            color: white;
            border: none;
            border-radius: 7px;
            cursor: pointer;
            margin: 5px 3px 5px 0;
        }

        button:hover { background: #1d4ed8; }

        video {
            width: 100%;
            background: #0f172a;
            border-radius: 9px;
            margin: 10px 0;
        }

        #result {
            padding: 15px;
            margin-top: 15px;
            border-radius: 8px;
            background: #f1f5f9;
            white-space: pre-line;
        }

        .success {
            background: #dcfce7 !important;
            color: #166534;
        }

        .error {
            background: #fee2e2 !important;
            color: #991b1b;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            min-width: 600px;
        }

        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #e2e8f0;
        }

        th { background: #eff6ff; }

        .table-wrap { overflow-x: auto; }

        .present {
            color: #15803d;
            font-weight: bold;
        }

        @media(max-width: 500px) {
            .container { padding: 10px; }
        }
    </style>
</head>

<body>

<header>
    <h1>Student Attendance Management System</h1>
    <p>Intelligent Face Recognition-Based Attendance</p>
</header>

{% include "auth/_nav.html" %}

<div class="container">

    {% include "auth/_flashes.html" %}

    <div class="grid">

        {% if has_permission('students.manage') %}
        <div class="card">
            <h2>Register Student</h2>

            <form id="registerForm">
                <label>Student ID</label>
                <input name="student_id" placeholder="Example: 101" required>

                <label>Student Name</label>
                <input name="name" placeholder="Enter student name" required>

                <label>Choose Photo Method</label>
                <div class="radio-group">
                    <label><input type="radio" name="photo_method" value="file" checked onchange="setPhotoMethod()"> Upload from File</label>
                    <label><input type="radio" name="photo_method" value="live" onchange="setPhotoMethod()"> Capture Live Photo</label>
                </div>

                <div id="filePhotoOption">
                    <label>Choose Student Photo (JPG/PNG)</label>
                    <input type="file" id="registrationPhoto" name="photo" accept=".jpg,.jpeg,.png">
                </div>

                <div id="livePhotoOption" style="display:none;">
                    <video id="registerVideo" autoplay playsinline style="display:none;"></video>
                    <canvas id="registerCanvas" hidden></canvas>
                    <input type="hidden" name="photo_data" id="registrationPhotoData">
                    <button type="button" onclick="startRegistrationCamera()">Start Camera</button>
                    <button type="button" onclick="captureRegistrationPhoto()">Capture Photo</button>
                    <button type="button" onclick="stopRegistrationCamera()" style="background:#64748b;">Stop Camera</button>
                    <p id="registrationPhotoStatus">No live photo captured yet.</p>
                    <img id="registrationPhotoPreview" alt="Captured student preview" style="display:none;max-width:180px;border-radius:8px;">
                </div>

                <button type="submit">Register Student</button>
            </form>

            <div id="registerResult"></div>
        </div>
        {% endif %}

        {% if has_permission('attendance.mark') %}
        <div class="card">
            <h2>Mark Attendance</h2>

            <video id="video" autoplay playsinline></video>

            <canvas id="canvas" hidden></canvas>

            <button onclick="startCamera()">Start Camera</button>
            <button onclick="captureFace()">Capture & Verify</button>
            <button onclick="stopCamera()">Stop Camera</button>

            <div id="result">Waiting for face capture...</div>
        </div>
        {% endif %}

    </div>

    {% if has_permission('students.view') %}
    <div class="card">
        <h2>Registered Students</h2>

        <div class="table-wrap">
            <table>
                <tr>
                    <th>Student ID</th>
                    <th>Name</th>
                    {% if has_permission('students.manage') %}<th>Actions</th>{% endif %}
                </tr>

                {% for student in students %}
                <tr>
                    <td>{{ student.student_id }}</td>
                    <td>{{ student.name }}</td>
                    {% if has_permission('students.manage') %}
                    <td>
                        <button type="button" class="edit-student-button" data-student-id="{{ student.student_id }}" data-student-name="{{ student.name }}">Edit</button>
                        <button type="button" class="delete-student-button" data-student-id="{{ student.student_id }}" data-student-name="{{ student.name }}" style="background:#dc2626;">Delete</button>
                    </td>
                    {% endif %}
                </tr>
                {% else %}
                <tr><td colspan="3">No students registered.</td></tr>
                {% endfor %}
            </table>
        </div>
    </div>
    {% endif %}

    {% if has_permission('students.manage') %}
    <div id="editModal" class="card" style="display:none; border:2px solid #2563eb;">
        <h2>Edit Student Details</h2>
        <form id="editStudentForm">
            <input type="hidden" name="student_id" id="editStudentId">
            <label>Student ID</label>
            <input id="editStudentIdDisplay" disabled>
            <label>Student Name</label>
            <input name="name" id="editStudentName" required>
            <label>Replace Student Photo (optional)</label>
            <input type="file" name="photo" accept=".jpg,.jpeg,.png">
            <p style="font-size:13px;color:#64748b;">If you upload a new photo, the face-recognition data will also be updated.</p>
            <button type="submit">Save Changes</button>
            <button type="button" onclick="closeEditStudent()" style="background:#64748b;">Cancel</button>
        </form>
        <div id="editStudentResult"></div>
    </div>
    {% endif %}

    {% if has_permission('attendance.view_all') %}
    <div class="card">
        <h2>Attendance Records (SQL Database)</h2>

        {% if has_permission('attendance.export') %}
        <a href="/export_attendance" style="text-decoration:none;">
            <button type="button">Export Attendance to Excel</button>
        </a>
        {% endif %}

        <div class="table-wrap">
            <table>
                <tr>
                    <th>Student ID</th>
                    <th>Name</th>
                    <th>Date</th>
                    <th>Time</th>
                    <th>Status</th>
                    {% if has_permission('students.manage') %}<th>Action</th>{% endif %}
                </tr>

                {% for record in records %}
                <tr>
                    <td>{{ record.student_id }}</td>
                    <td>{{ record.name }}</td>
                    <td>{{ record.attendance_date }}</td>
                    <td>{{ record.attendance_time }}</td>
                    <td class="present">{{ record.status }}</td>
                    {% if has_permission('students.manage') %}
                    <td><button type="button" class="delete-attendance-button" data-attendance-id="{{ record.id }}" style="background:#dc2626;">Delete</button></td>
                    {% endif %}
                </tr>
                {% else %}
                <tr><td colspan="6">No attendance records yet.</td></tr>
                {% endfor %}
            </table>
        </div>
    </div>
    {% endif %}

</div>

<script>
let stream = null;

// Requests that change data must carry this token; the server rejects them without it
// (protection against cross-site request forgery).
const CSRF_TOKEN = document.querySelector('meta[name="csrf-token"]').content;
let registrationStream = null;

function setPhotoMethod() {
    const method = document.querySelector('input[name="photo_method"]:checked').value;
    document.getElementById("filePhotoOption").style.display = method === "file" ? "block" : "none";
    document.getElementById("livePhotoOption").style.display = method === "live" ? "block" : "none";
    document.getElementById("registrationPhoto").required = method === "file";
    if (method === "file") {
        stopRegistrationCamera();
        document.getElementById("registrationPhotoData").value = "";
    }
}

async function startRegistrationCamera() {
    try {
        stopRegistrationCamera();
        registrationStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "user" } });
        const video = document.getElementById("registerVideo");
        video.srcObject = registrationStream;
        video.style.display = "block";
        document.getElementById("registrationPhotoStatus").textContent = "Camera started. Position the student's face clearly.";
    } catch (error) {
        document.getElementById("registrationPhotoStatus").textContent = "Camera access failed: " + error.message;
    }
}

function stopRegistrationCamera() {
    if (registrationStream) {
        registrationStream.getTracks().forEach(track => track.stop());
        registrationStream = null;
    }
    const video = document.getElementById("registerVideo");
    if (video) video.srcObject = null;
}

function captureRegistrationPhoto() {
    const video = document.getElementById("registerVideo");
    if (!registrationStream || video.readyState < 2) {
        document.getElementById("registrationPhotoStatus").textContent = "Please start the camera first.";
        return;
    }
    const canvas = document.getElementById("registerCanvas");
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    canvas.getContext("2d").drawImage(video, 0, 0, canvas.width, canvas.height);
    const data = canvas.toDataURL("image/jpeg");
    document.getElementById("registrationPhotoData").value = data;
    const preview = document.getElementById("registrationPhotoPreview");
    preview.src = data;
    preview.style.display = "block";
    document.getElementById("registrationPhotoStatus").textContent = "Photo captured. You can now register the student.";
}

async function apiFetch(url, options = {}) {
    const headers = new Headers(options.headers || {});
    headers.set("X-CSRFToken", CSRF_TOKEN);

    const response = await fetch(url, { ...options, headers: headers, credentials: "same-origin" });

    if (response.status === 401) {
        // Session expired or signed out in another tab: go back to the sign-in page.
        window.location.href = "{{ url_for('auth.login') }}?next=" + encodeURIComponent(window.location.pathname);
        throw new Error("Your session has expired. Please sign in again.");
    }

    return response;
}

async function startCamera() {
    try {
        if (stream) stopCamera();

        stream = await navigator.mediaDevices.getUserMedia({
            video: { facingMode: "user" }
        });

        document.getElementById("video").srcObject = stream;

        showResult("Camera started. Position your face clearly.", "");

    } catch (error) {
        showResult("Camera access failed: " + error.message, "error");
    }
}

function stopCamera() {
    if (stream) {
        stream.getTracks().forEach(track => track.stop());
        stream = null;
    }

    document.getElementById("video").srcObject = null;
}

function showResult(message, type) {
    const box = document.getElementById("result");
    box.className = type;
    box.textContent = message;
}

// Forms only exist on the page when the user's role allows them.
const registerForm = document.getElementById("registerForm");

if (registerForm) registerForm.onsubmit = async function(e) {
    e.preventDefault();

    const method = document.querySelector('input[name="photo_method"]:checked').value;
    if (method === "file" && !document.getElementById("registrationPhoto").files.length) {
        document.getElementById("registerResult").textContent = "Please choose a photo file.";
        return;
    }
    if (method === "live" && !document.getElementById("registrationPhotoData").value) {
        document.getElementById("registerResult").textContent = "Please capture a live photo first.";
        return;
    }

    const formData = new FormData(this);
    if (method === "file") formData.delete("photo_data");
    if (method === "live") formData.delete("photo");
    const output = document.getElementById("registerResult");

    output.textContent = "Registering student and processing face...";

    try {
        const response = await apiFetch("/register", {
            method: "POST",
            body: formData
        });

        const data = await response.json();

        output.textContent = data.message || data.error;
        output.style.color = response.ok ? "green" : "red";

        if (response.ok) {
            this.reset();
            setTimeout(() => location.reload(), 1000);
        }

    } catch (error) {
        output.textContent = "Registration failed: " + error.message;
    }
};

document.querySelectorAll(".edit-student-button").forEach(button => {
    button.addEventListener("click", () => {
        openEditStudent(button.dataset.studentId, button.dataset.studentName);
    });
});

document.querySelectorAll(".delete-student-button").forEach(button => {
    button.addEventListener("click", async () => {
        const studentId = button.dataset.studentId;
        const studentName = button.dataset.studentName;
        if (!confirm(`Delete ${studentName} (${studentId})? This also deletes all attendance history for this student.`)) return;
        const formData = new FormData();
        formData.append("student_id", studentId);
        try {
            const response = await apiFetch("/delete_student", { method: "POST", body: formData });
            const data = await response.json();
            alert(data.message || data.error);
            if (response.ok) location.reload();
        } catch (error) {
            alert("Delete failed: " + error.message);
        }
    });
});

document.querySelectorAll(".delete-attendance-button").forEach(button => {
    button.addEventListener("click", async () => {
        if (!confirm("Delete this attendance record?")) return;
        try {
            const response = await apiFetch(`/delete_attendance/${button.dataset.attendanceId}`, { method: "POST" });
            const data = await response.json();
            alert(data.message || data.error);
            if (response.ok) location.reload();
        } catch (error) {
            alert("Delete failed: " + error.message);
        }
    });
});

function openEditStudent(studentId, studentName) {
    document.getElementById("editStudentId").value = studentId;
    document.getElementById("editStudentIdDisplay").value = studentId;
    document.getElementById("editStudentName").value = studentName;
    document.getElementById("editStudentForm").reset();
    document.getElementById("editStudentId").value = studentId;
    document.getElementById("editStudentIdDisplay").value = studentId;
    document.getElementById("editStudentName").value = studentName;
    document.getElementById("editStudentResult").textContent = "";
    document.getElementById("editModal").style.display = "block";
    document.getElementById("editModal").scrollIntoView({ behavior: "smooth" });
}

function closeEditStudent() {
    document.getElementById("editModal").style.display = "none";
}

const editStudentForm = document.getElementById("editStudentForm");

if (editStudentForm) editStudentForm.onsubmit = async function(e) {
    e.preventDefault();
    const output = document.getElementById("editStudentResult");
    output.textContent = "Saving changes...";
    const formData = new FormData(this);

    try {
        const response = await apiFetch("/edit_student", { method: "POST", body: formData });
        const data = await response.json();
        output.textContent = data.message || data.error;
        output.style.color = response.ok ? "green" : "red";
        if (response.ok) setTimeout(() => location.reload(), 1000);
    } catch (error) {
        output.textContent = "Update failed: " + error.message;
        output.style.color = "red";
    }
};


async function captureFace() {
    const video = document.getElementById("video");
    const canvas = document.getElementById("canvas");

    if (!stream || video.readyState < 2) {
        showResult("Please start the camera first.", "error");
        return;
    }

    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;

    const context = canvas.getContext("2d");
    context.drawImage(video, 0, 0, canvas.width, canvas.height);

    const image = canvas.toDataURL("image/jpeg");

    showResult("Verifying face. Please wait...", "");

    try {
        const response = await apiFetch("/mark_attendance", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ image: image })
        });

        const data = await response.json();

        if (response.ok) {
            showResult(
                "✓ ATTENDANCE MARKED SUCCESSFULLY\\n\\n" +
                "Name: " + data.name + "\\n" +
                "Student ID: " + data.student_id + "\\n" +
                "Date: " + data.date + "\\n" +
                "Time: " + data.time,
                "success"
            );

            setTimeout(() => location.reload(), 2500);

        } else {
            showResult(data.error || "Face not recognized.", "error");
        }

    } catch (error) {
        showResult("Verification failed: " + error.message, "error");
    }
}
</script>

</body>
</html>
"""


# Create the tables when the module loads, so the app and the `flask create-admin`
# command also work when started with `flask run` or a producon WSGI server.
initialize_database()


if __name__ == "__main__":
    print("Attendance database initialized.")
    print("Starting Student Attendance System...")
    # The Werkzeug debugger gives anyone who can open the site a Python console, which
    # bypasses every access check. Only switch it on locally, with FLASK_DEBUG=1.
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
