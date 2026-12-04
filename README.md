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

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Web application and backend |
| DeepFace | Face recognition and feature extraction |
| FaceNet512 | Face recognition model |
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
├── database/
│   └── attendance.db
│
├── uploads/
│   └── student_photos/
│
└── venv/
```

*Note: The database, uploaded photographs and virtual environment are generated or maintained locally and should not be committed to GitHub.*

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

### 6. Start the Application

```bash
python app.py
```

### 7. Open in Your Browser

```text
http://127.0.0.1:5000
```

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

## Team Contributions

This project is developed by a team of six members from different specializations:

- **Cloud Computing (2 Members):** Application deployment, cloud infrastructure and storage planning.
- **Data Science (1 Member):** Face-recognition model analysis, facial feature extraction and recognition evaluation.
- **Cybersecurity (3 Members):** Application development, authentication, access control, data protection and security testing.

All team members collaborate on integration, testing and documentation.

## Limitations and Future Enhancements.

- Implement liveness detection to help prevent photo-based spoofing.
- Develop separate administrator and student login dashboards.
- Add attendance percentage calculations and detailed reports.
- Explore cloud deployment and centralized database storage.
- Improve recognition performance under different lighting conditions.

## Privacy and Security

Student photographs and facial embeddings are biometric data. They should be handled securely and must not be uploaded to a public repository. This project is an academic prototype and requires additional security and liveness checks before real-world deployment.

## Project Objective

The objective is to develop a simple, efficient and automated student attendance management system using face recognition, reducing manual work and improving attendance record management.