# Intelligent Face Recognition-Based Student Attendance Management System

A Python-based web application that automates student attendance using face recognition. The system registers students, recognizes their faces through a webcam, records attendance in an SQLite database, and allows attendance records to be exported to Excel.

## Project Overview

Traditional attendance methods such as manual registers and ID-based systems can be time-consuming and may allow proxy attendance.

This project uses face recognition to identify registered students and automatically record their attendance, making the process faster and more organized.

## Features

- **Student Registration:** Register students using their ID, name and photograph.
- **Face Recognition:** Identify registered students using webcam images.
- **Automatic Attendance:** Mark attendance after successful face verification.
- **Duplicate Prevention:** Prevent a student from marking attendance more than once per day.
- **Attendance Records:** Store and display attendance details from the SQL database.
- **Excel Export:** Download attendance records as an Excel spreadsheet.
- **Unknown Face Rejection:** Reject faces that do not match registered students.
- **Secure Sign-in and Role-Based Access:** Administrator, teacher, attendance-kiosk and student accounts, each limited to what its role needs, with an audit log of security events.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Web application and backend |
| DeepFace | Face recognition and feature extraction |
| FaceNet512 | Face recognition model |
| ONNX Runtime | Runs the face recognition model |
| OpenCV | Image processing and webcam capture |
| NumPy | Numerical operations and face comparison |
| SQLite | Student and attendance database |
| HTML, CSS, JavaScript | Frontend development |
| OpenPyXL | Excel report generation |

## System Workflow

1. The administrator registers a student by entering their ID, name and photograph.
2. The system extracts facial features and stores the face embedding in the database.
3. The student stands in front of the webcam.
4. The system captures the face and extracts its facial features.
5. The extracted features are compared with registered student embeddings.
6. If a matching face is found, attendance is recorded automatically.
7. Attendance details can be viewed on the website and exported to Excel.

## Project Structure

```text
Intelligent_Student_Attendance/
│
├── app.py
├── requirements.txt
├── README.md
│
├── auth/                  # sign-in, sessions, roles and permissions
├── templates/             # sign-in, account, admin and student pages
├── static/css/auth.css
├── tests/                 # automated authentication and access-control tests
├── docs/
│   └── authentication-and-access-control.md
│
├── database/
│   └── attendance.db
│
├── uploads/
│   └── student_photos/
│
└── venv/
```

*Note: The database, uploaded photographs, virtual environment and `instance/` folder (which holds the generated secret key) are generated or maintained locally and must not be committed to GitHub.*

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/kalyanramgeda/Intelligent-Student-Attendance-System.git
```

### 2. Open the Project Folder

```bash
cd Intelligent-Student-Attendance-System
```

### 3. Create a Virtual Environment

```bash
py -3.11 -m venv venv
```

### 4. Activate the Environment (Windows PowerShell)

```powershell
.\venv\Scripts\Activate.ps1
```

### 5. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

The face recognition model runs on ONNX Runtime, so TensorFlow is not needed. The first time the app processes a face photo, DeepFace downloads the Facenet512 model (about 94 MB) into a `.deepface` folder in your home directory, so that first run needs an internet connection. To keep the model somewhere else, set the `DEEPFACE_HOME` environment variable.

If this virtual environment already has packages from an earlier setup, such as `opencv-python` or TensorFlow, delete the `venv` folder and repeat steps 3 to 5. Two OpenCV packages in one environment break `cv2`.

### 6. Create the First Administrator Account

There are no default accounts. Create an administrator and choose a password (at least 12 characters):

```bash
flask --app app create-admin your-name
```

If an administrator password is ever lost, `flask --app app reset-password your-name` sets a new one.

### 7. Start the Application

```bash
python app.py
```

### 8. Open in Your Browser

```text
http://127.0.0.1:5000
```

Sign in with the administrator account, then create accounts for teachers, attendance kiosks and students on the **Users** page.

## Database

The project uses SQLite to maintain two main tables:

**Students**
- Student ID
- Student Name
- Face Embedding
- Photograph Path
- Registration Date

**Attendance**
- Attendance ID
- Student ID
- Attendance Date
- Attendance Time
- Attendance Status

A student can have only one attendance record per day.

**Users, Sessions and Audit Log** (authentication and access control)
- `users`: username, scrypt password hash, role, linked student ID (student accounts), active flag
- `auth_sessions`: server-side sign-in sessions (only a hash of each session token is stored)
- `audit_log`: sign-ins, refused requests, account changes, face enrolment and exports

## Authentication and Access Control

Every page requires signing in, and each account has one role:

| Role | Can do |
|---|---|
| Administrator | Everything: register students and their face photos, take attendance, view and export records, manage accounts, read the audit log |
| Teacher | Take attendance, view the student list and all attendance, export to Excel |
| Attendance kiosk | Take attendance only (for a shared classroom computer) |
| Student | View their own attendance only |

Passwords are stored as salted scrypt hashes, sessions expire after 30 minutes of inactivity, repeated wrong passwords lock the account temporarily, and all forms are protected against cross-site request forgery. See [docs/authentication-and-access-control.md](docs/authentication-and-access-control.md) for the design, configuration and how to protect new routes.

For deployment, set a `SECRET_KEY` environment variable, serve the site over HTTPS and set `SESSION_COOKIE_SECURE=1`. For development auto-reload, set `FLASK_DEBUG=1` on your own machine only.

## Running the Tests

```bash
python -m pip install pytest
python -m pytest tests
```

The tests replace the face recognition model with a stub, so they need no camera and no model download. Password hashing is deliberately slow, so the tests take from about a minute to a few minutes, depending on the computer and the Python build.

## Team Contributions

This project is developed by a team of six members from different specializations:

- **Cloud Computing (2 Members):** Application deployment, cloud infrastructure and storage planning.
- **Data Science (1 Member):** Face-recognition model analysis, facial feature extraction and recognition evaluation.
- **Cybersecurity (3 Members):** Application development, authentication, access control, data protection and security testing.

All team members collaborate on integration, testing and documentation.

## Limitations and Future Enhancements.

- Implement liveness detection to help prevent photo-based spoofing.
- Add multi-factor authentication for administrator accounts.
- Add attendance percentage calculations and detailed reports.
- Explore cloud deployment and centralized database storage.
- Improve recognition performance under different lighting conditions.

## Privacy and Security

Student photographs and facial embeddings are biometric data. They should be handled securely and must not be uploaded to a public repository. This project is an academic prototype and requires additional security and liveness checks before real-world deployment.

## Project Objective

The objective is to develop a simple, efficient and automated student attendance management system using face recognition, reducing manual work and improving attendance record managements.