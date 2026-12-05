
import os
import json
import sqlite3
import base64
import uuid
from datetime import datetime
from io import BytesIO

import cv2
import numpy as np
from flask import Flask, request, jsonify, render_template_string, send_file
from deepface import DeepFace
from werkzeug.utils import secure_filename

app = Flask(__name__)

os.makedirs("database", exist_ok=True)
os.makedirs("uploads", exist_ok=True)

DB = "database/attendance.db"
THRESHOLD = 0.30


def connect_db():
    conn = sqlite3.connect(DB)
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


def save_captured_photo(data_url):
    if not data_url or not data_url.startswith("data:image/"):
        raise ValueError("Please capture a photo using the camera or choose a file.")

    try:
        header, encoded = data_url.split(",", 1)
        image_bytes = base64.b64decode(encoded, validate=True)
    except Exception:
        raise ValueError("The captured photo is invalid. Please capture it again.")

    image_array = np.frombuffer(image_bytes, np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("Unable to read the captured photo.")

    path = os.path.join("uploads", str(uuid.uuid4()) + "_camera.jpg")
    if not cv2.imwrite(path, image):
        raise ValueError("Unable to save the captured photo.")
    return path


def cosine_distance(first, second):
    denominator = np.linalg.norm(first) * np.linalg.norm(second)

    if denominator == 0:
        return 1.0

    similarity = np.dot(first, second) / denominator
    return 1.0 - similarity


@app.route("/")
def home():
    conn = connect_db()

    students = conn.execute(
        "SELECT student_id, name FROM students ORDER BY name"
    ).fetchall()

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
def register():
    student_id = request.form.get("student_id", "").strip()
    name = request.form.get("name", "").strip()
    photo = request.files.get("photo")
    captured_photo = request.form.get("captured_photo", "").strip()

    if not student_id or not name:
        return jsonify({"error": "Please enter the Student ID and name."}), 400

    if not (photo and photo.filename) and not captured_photo:
        return jsonify({"error": "Please upload a photo or capture one using the camera."}), 400

    conn = connect_db()
    existing = conn.execute(
        "SELECT student_id FROM students WHERE student_id = ?",
        (student_id,)
    ).fetchone()

    if existing:
        conn.close()
        return jsonify({"error": "Student ID already registered."}), 400

    path = None
    try:
        if captured_photo:
            path = save_captured_photo(captured_photo)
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
        """, (
            student_id,
            name,
            json.dumps(embedding.tolist()),
            path,
            datetime.now().isoformat()
        ))

        conn.commit()
        return jsonify({"message": f"{name} registered successfully!"})

    except Exception as e:
        conn.rollback()
        if path and os.path.exists(path):
            os.remove(path)
        return jsonify({"error": f"Registration failed: {str(e)}"}), 400
    finally:
        conn.close()


@app.route("/edit_student", methods=["POST"])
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

        return jsonify({"message": f"Student {name} updated successfully."})

    except Exception as e:
        conn.rollback()
        if new_photo_path and os.path.exists(new_photo_path):
            os.remove(new_photo_path)
        return jsonify({"error": f"Update failed: {str(e)}"}), 400
    finally:
        conn.close()


@app.route("/delete_student", methods=["POST"])
def delete_student():
    data = request.get_json(silent=True) or {}
    student_id = str(data.get("student_id", "")).strip()
    if not student_id:
        return jsonify({"error": "Student ID is required."}), 400

    conn = connect_db()
    student = conn.execute(
        "SELECT name, photo_path FROM students WHERE student_id = ?",
        (student_id,)
    ).fetchone()

    if not student:
        conn.close()
        return jsonify({"error": "Student not found."}), 404

    try:
        # Remove attendance history first, then the student record.
        conn.execute("DELETE FROM attendance WHERE student_id = ?", (student_id,))
        conn.execute("DELETE FROM students WHERE student_id = ?", (student_id,))
        conn.commit()

        photo_path = student["photo_path"]
        if photo_path and os.path.exists(photo_path):
            try:
                os.remove(photo_path)
            except OSError:
                pass

        return jsonify({"message": f"{student['name']} and their attendance history were deleted."})
    except Exception as e:
        conn.rollback()
        return jsonify({"error": f"Could not delete student: {str(e)}"}), 500
    finally:
        conn.close()


@app.route("/delete_attendance/<int:attendance_id>", methods=["POST"])
def delete_attendance(attendance_id):
    conn = connect_db()
    cursor = conn.execute("DELETE FROM attendance WHERE id = ?", (attendance_id,))
    conn.commit()
    conn.close()

    if cursor.rowcount == 0:
        return jsonify({"error": "Attendance record not found."}), 404
    return jsonify({"message": "Attendance record deleted."})


@app.route("/mark_attendance", methods=["POST"])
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

    return jsonify(result)


@app.route("/export_attendance")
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
def records():
    conn = connect_db()

    data = conn.execute("""
        SELECT a.id, a.student_id, s.name,
               a.attendance_date, a.attendance_time, a.status
        FROM attendance a
        JOIN students s ON a.student_id = s.student_id
        ORDER BY a.id DESC
    """).fetchall()

    conn.close()

    return jsonify([dict(row) for row in data])


PAGE = """
<!DOCTYPE html>
<html>
<head>
    <title>Face Recognition Attendance</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">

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

        .danger-button { background: #dc2626; }
        .danger-button:hover { background: #b91c1c; }
        .secondary-button { background: #475569; }
        .camera-panel { margin: 12px 0; padding: 12px; background: #f8fafc; border-radius: 8px; }
        .camera-panel video { max-height: 260px; object-fit: cover; }
        .small-note { color: #64748b; font-size: 13px; }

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

<div class="container">

    <div class="grid">

        <div class="card">
            <h2>Register Student</h2>

            <form id="registerForm">
                <label>Student ID</label>
                <input name="student_id" placeholder="Example: 101" required>

                <label>Student Name</label>
                <input name="name" placeholder="Enter student name" required>

                <label>Choose Photo Method</label>
                <div>
                    <label><input type="radio" name="photo_method" value="file" checked onchange="changeRegistrationMethod()" style="width:auto;"> Upload from File</label>
                    <label style="margin-left:12px;"><input type="radio" name="photo_method" value="camera" onchange="changeRegistrationMethod()" style="width:auto;"> Capture Live Photo</label>
                </div>

                <div id="filePhotoOption">
                    <label>Select Student Photo (JPG/PNG)</label>
                    <input type="file" id="registrationFile" name="photo" accept=".jpg,.jpeg,.png">
                </div>

                <div id="cameraPhotoOption" class="camera-panel" style="display:none;">
                    <video id="registrationVideo" autoplay playsinline></video>
                    <canvas id="registrationCanvas" hidden></canvas>
                    <input type="hidden" id="capturedPhoto" name="captured_photo">
                    <button type="button" onclick="startRegistrationCamera()">Start Camera</button>
                    <button type="button" onclick="captureRegistrationPhoto()">Capture Photo</button>
                    <button type="button" class="secondary-button" onclick="stopRegistrationCamera()">Stop Camera</button>
                    <p id="photoCaptureStatus" class="small-note">Start the camera and capture a clear front-facing photo.</p>
                    <img id="registrationPreview" alt="Captured student photo preview" style="display:none;width:150px;border-radius:8px;">
                </div>

                <button type="submit">Register Student</button>
            </form>

            <div id="registerResult"></div>
        </div>

        <div class="card">
            <h2>Mark Attendance</h2>

            <video id="video" autoplay playsinline></video>

            <canvas id="canvas" hidden></canvas>

            <button onclick="startCamera()">Start Camera</button>
            <button onclick="captureFace()">Capture & Verify</button>
            <button onclick="stopCamera()">Stop Camera</button>

            <div id="result">Waiting for face capture...</div>
        </div>

    </div>

    <div class="card">
        <h2>Registered Students</h2>

        <div class="table-wrap">
            <table>
                <tr>
                    <th>Student ID</th>
                    <th>Name</th>
                    <th>Action</th>
                </tr>

                {% for student in students %}
                <tr>
                    <td>{{ student.student_id }}</td>
                    <td>{{ student.name }}</td>
                    <td>
                        <button type="button" class="edit-student-button" data-student-id="{{ student.student_id }}" data-student-name="{{ student.name }}">Edit</button>
                        <button type="button" class="danger-button delete-student-button" data-student-id="{{ student.student_id }}" data-student-name="{{ student.name }}">Delete</button>
                    </td>
                </tr>
                {% else %}
                <tr><td colspan="3">No students registered.</td></tr>
                {% endfor %}
            </table>
        </div>
    </div>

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

    <div class="card">
        <h2>Attendance Records (SQL Database)</h2>

        <a href="/export_attendance" style="text-decoration:none;">
            <button type="button">Export Attendance to Excel</button>
        </a>

        <div class="table-wrap">
            <table>
                <tr>
                    <th>Student ID</th>
                    <th>Name</th>
                    <th>Date</th>
                    <th>Time</th>
                    <th>Status</th>
                    <th>Action</th>
                </tr>

                {% for record in records %}
                <tr>
                    <td>{{ record.student_id }}</td>
                    <td>{{ record.name }}</td>
                    <td>{{ record.attendance_date }}</td>
                    <td>{{ record.attendance_time }}</td>
                    <td class="present">{{ record.status }}</td>
                    <td><button type="button" class="danger-button" onclick="deleteAttendance({{ record.id }})">Delete</button></td>
                </tr>
                {% else %}
                <tr><td colspan="6">No attendance records yet.</td></tr>
                {% endfor %}
            </table>
        </div>
    </div>

</div>

<script>
let stream = null;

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

let registrationStream = null;

function changeRegistrationMethod() {
    const method = document.querySelector('input[name="photo_method"]:checked').value;
    document.getElementById("filePhotoOption").style.display = method === "file" ? "block" : "none";
    document.getElementById("cameraPhotoOption").style.display = method === "camera" ? "block" : "none";
    document.getElementById("registrationFile").value = "";
    document.getElementById("capturedPhoto").value = "";
    document.getElementById("registrationPreview").style.display = "none";
    document.getElementById("photoCaptureStatus").textContent = "Start the camera and capture a clear front-facing photo.";
    stopRegistrationCamera();
}

async function startRegistrationCamera() {
    try {
        stopRegistrationCamera();
        registrationStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "user" } });
        const video = document.getElementById("registrationVideo");
        video.srcObject = registrationStream;
        await video.play();
        document.getElementById("photoCaptureStatus").textContent = "Camera is ready. Look at the camera and click Capture Photo.";
    } catch (error) {
        document.getElementById("photoCaptureStatus").textContent = "Camera access failed: " + error.message;
    }
}

function stopRegistrationCamera() {
    if (registrationStream) {
        registrationStream.getTracks().forEach(track => track.stop());
        registrationStream = null;
    }
    const video = document.getElementById("registrationVideo");
    if (video) video.srcObject = null;
}

function captureRegistrationPhoto() {
    const video = document.getElementById("registrationVideo");
    if (!registrationStream || video.readyState < 2) {
        document.getElementById("photoCaptureStatus").textContent = "Please start the camera first.";
        return;
    }
    const canvas = document.getElementById("registrationCanvas");
    canvas.width = video.videoWidth;
    canvas.height = video.videoHeight;
    canvas.getContext("2d").drawImage(video, 0, 0, canvas.width, canvas.height);
    const photoData = canvas.toDataURL("image/jpeg", 0.9);
    document.getElementById("capturedPhoto").value = photoData;
    const preview = document.getElementById("registrationPreview");
    preview.src = photoData;
    preview.style.display = "block";
    document.getElementById("photoCaptureStatus").textContent = "Photo captured. You can now register this student.";
}

document.getElementById("registerForm").onsubmit = async function(e) {
    e.preventDefault();
    const method = document.querySelector('input[name="photo_method"]:checked').value;
    const file = document.getElementById("registrationFile").files[0];
    const captured = document.getElementById("capturedPhoto").value;
    const output = document.getElementById("registerResult");

    if (method === "file" && !file) {
        output.textContent = "Please choose a student photo file.";
        output.style.color = "red";
        return;
    }
    if (method === "camera" && !captured) {
        output.textContent = "Please start the camera and capture a photo first.";
        output.style.color = "red";
        return;
    }

    const formData = new FormData(this);
    if (method === "file") formData.delete("captured_photo");
    if (method === "camera") formData.delete("photo");
    output.textContent = "Registering student and processing face. Please wait...";
    output.style.color = "#334155";

    try {
        const response = await fetch("/register", { method: "POST", body: formData });
        const data = await response.json();
        output.textContent = data.message || data.error;
        output.style.color = response.ok ? "green" : "red";
        if (response.ok) {
            stopRegistrationCamera();
            this.reset();
            changeRegistrationMethod();
            setTimeout(() => location.reload(), 1200);
        }
    } catch (error) {
        output.textContent = "Registration failed: " + error.message;
        output.style.color = "red";
    }
};

async function deleteStudent(studentId, studentName) {
    if (!confirm("Delete " + studentName + "? This also deletes all attendance records for this student.")) return;
    try {
        const response = await fetch("/delete_student", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ student_id: studentId })
        });
        const data = await response.json();
        if (!response.ok) { alert(data.error || "Could not delete student."); return; }
        alert(data.message);
        location.reload();
    } catch (error) { alert("Delete failed: " + error.message); }
}

async function deleteAttendance(attendanceId) {
    if (!confirm("Delete this attendance record?")) return;
    try {
        const response = await fetch("/delete_attendance/" + attendanceId, { method: "POST" });
        const data = await response.json();
        if (!response.ok) { alert(data.error || "Could not delete attendance record."); return; }
        location.reload();
    } catch (error) { alert("Delete failed: " + error.message); }
}

document.querySelectorAll(".edit-student-button").forEach(button => {
    button.addEventListener("click", () => {
        openEditStudent(button.dataset.studentId, button.dataset.studentName);
    });
});

document.querySelectorAll(".delete-student-button").forEach(button => {
    button.addEventListener("click", () => {
        deleteStudent(button.dataset.studentId, button.dataset.studentName);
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

document.getElementById("editStudentForm").onsubmit = async function(e) {
    e.preventDefault();
    const output = document.getElementById("editStudentResult");
    output.textContent = "Saving changes...";
    const formData = new FormData(this);

    try {
        const response = await fetch("/edit_student", { method: "POST", body: formData });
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
        const response = await fetch("/mark_attendance", {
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


if __name__ == "__main__":
    initialize_database()
    print("Attendance database initialized.")
    print("Starting Student Attendance System...")
    app.run(debug=True)
