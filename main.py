from flask import Flask, flash, render_template, request, redirect, url_for, session, abort
import pymysql
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from flask_mail import Mail, Message
from pymysql.cursors import DictCursor
from datetime import date
import os
import random
import secrets
import logging
from dotenv import load_dotenv
from hmac import compare_digest
import hashlib
import time
import re

# Load environment variables
load_dotenv()

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
# Generate strong secret key from environment or create one
app.secret_key = os.getenv('SECRET_KEY') or secrets.token_hex(32)

# --- Flask-Mail Configuration (Load from environment) ---
app.config['MAIL_SERVER'] = os.getenv('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.getenv('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = os.getenv('MAIL_USE_TLS', 'True').lower() == 'true'
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')

if not app.config['MAIL_USERNAME'] or not app.config['MAIL_PASSWORD']:
    logger.warning("Email configuration not set in environment variables")

mail = Mail(app)

UPLOAD_FOLDER = "static/uploads"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER

if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)

@app.before_request
def check_student_access():
    # Strict role-based access control to prevent students from accessing admin routes
    if "user" in session and session.get("role") == "student":
        allowed_endpoints = [
            'student_dashboard', 'my_results', 'my_attendance', 
            'my_assignments', 'my_courses', 'login', 'logout', 'static',
            'student_profile', 'search',
            'settings',
        ]
        if request.endpoint and request.endpoint not in allowed_endpoints:
            return redirect(url_for('student_dashboard'))

# ---------------- DATABASE CONNECTION ----------------

def get_connection():
    """Create database connection with error handling"""
    try:
        conn = pymysql.connect(
            host=os.getenv('DB_HOST', 'localhost'),
            user=os.getenv('DB_USER', 'root'),
            password=os.getenv('DB_PASSWORD', ''),
            database=os.getenv('DB_NAME', 'db_school'),
            cursorclass=DictCursor,
            connect_timeout=5
        )
        return conn
    except pymysql.Error as e:
        logger.error(f"Database connection failed: {e}", exc_info=True)
        raise RuntimeError("Database connection failed. Please contact support.")
    except Exception as e:
        logger.error(f"Unexpected error during connection: {e}", exc_info=True)
        raise

@app.context_processor
def inject_user():
    user_info = None
    if 'user' in session:
        role = session.get('role')
        try:
            conn = get_connection()
            cursor = conn.cursor(pymysql.cursors.DictCursor)
            try:
                if role == 'admin':
                    cursor.execute("SELECT * FROM admin_login WHERE email=%s", (session['user'],))
                    user_info = cursor.fetchone()
                elif role == 'teacher':
                    cursor.execute("SELECT * FROM teachers WHERE email=%s", (session['user'],))
                    user_info = cursor.fetchone()
                elif role == 'student':
                    cursor.execute("SELECT * FROM students WHERE email=%s", (session['user'],))
                    user_info = cursor.fetchone()
            except pymysql.Error as e:
                logger.error(f"Error fetching user info: {e}", exc_info=True)
            finally:
                cursor.close()
                conn.close()
        except RuntimeError as e:
            logger.error(f"Connection error in context processor: {e}")
    return dict(current_user=user_info)

# ---------------- ROUTES ----------------

@app.route("/")
def index():
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        # Clear existing session data to force a fresh login with OTP
        session.clear()
        email = request.form.get("email")
        password = request.form.get("password")

        conn = get_connection()
        # FIX: Yahan DictCursor add karein taaki hum teacher["email"] use kar sakein
        cursor = conn.cursor(pymysql.cursors.DictCursor) 

        # 1. Check Admin
       # For admin login
        cursor.execute("SELECT * FROM admin_login WHERE email=%s", (email,))
        admin = cursor.fetchone()
        if admin and check_password_hash(admin["password"], password):
            session["user"] = admin["email"]
            session["role"] = "admin"
            conn.close()
            return redirect(url_for("dashboard"))

        # Same pattern for teachers and students
        cursor.execute("SELECT * FROM teachers WHERE email=%s", (email,))
        teacher = cursor.fetchone()
        if teacher and check_password_hash(teacher["password"], password):
            session["user"] = teacher["email"]
            session["teacher_id"] = teacher["id"]
            session["role"] = "teacher"
            conn.close()
            return redirect(url_for("dashboard"))

        # ... baki student wala code same rahega ...

        # 3. Check Student (Only Students get OTP)
        cursor.execute("SELECT * FROM students WHERE email=%s", (email,))
        student_user = cursor.fetchone()
        conn.close()
        
        # Verify password for student
        if student_user and not check_password_hash(student_user['password'], password):
            student_user = None

        if student_user:
            otp = str(random.randint(100000, 999999))
            
            # Temporary session data
            session["pending_student_id"] = student_user["id"]
            session["temp_otp"] = otp
            session["temp_email"] = student_user["email"]

            # --- SEND ACTUAL EMAIL ---
            try:
                msg = Message('Login Verification Code', 
                              sender=app.config['MAIL_USERNAME'], 
                              recipients=[email])
                msg.body = f"Hello {student_user['name']},\n\nYour login OTP is: {otp}\n\nPlease do not share this with anyone."
                mail.send(msg)
                flash("OTP has been sent to your registered email.", "info")
                return redirect(url_for("verify_otp"))
            except Exception as e:
                flash(f"Error sending email: {str(e)}", "danger")
                return redirect(url_for("login"))
        
        return render_template("admin/login.html", error="Invalid credentials")

    return render_template("admin/login.html")

@app.route("/verify_otp", methods=["GET", "POST"])
def verify_otp():
    if "pending_student_id" not in session:
        return redirect(url_for("login"))
    
    if request.method == "POST":
        entered_otp = request.form.get("otp")
        
        if entered_otp == session.get("temp_otp"):
            # OTP verified - create permanent session
            session["user"] = session["temp_email"]
            session["student_id"] = session["pending_student_id"]
            session["role"] = "student"
            
            # Clear temporary session data
            session.pop("pending_student_id", None)
            session.pop("temp_otp", None)
            session.pop("temp_email", None)
            
            flash("Login successful!", "success")
            return redirect(url_for("student_dashboard"))
        else:
            flash("Invalid OTP. Please try again.", "danger")
    
    return render_template("user/verify_otp.html")

@app.route("/resend_otp")
def resend_otp():
    if "pending_student_id" not in session:
        return redirect(url_for("login"))
    
    # Generate new OTP
    otp = str(random.randint(100000, 999999))
    session["temp_otp"] = otp
    
    try:
        msg = Message('Login Verification Code', 
                      sender=app.config['MAIL_USERNAME'], 
                      recipients=[session["temp_email"]])
        msg.body = f"Hello,\n\nYour new login OTP is: {otp}\n\nPlease do not share this with anyone."
        mail.send(msg)
        flash("New OTP has been sent to your email.", "info")
    except Exception as e:
        flash(f"Error sending email: {str(e)}", "danger")
    
    return redirect(url_for("verify_otp"))

@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email")
        
        conn = get_connection()
        cursor = conn.cursor()
        
        # Check all tables for the email
        cursor.execute("SELECT email FROM admin_login WHERE email=%s", (email,))
        if cursor.fetchone():
            session["reset_email"] = email
            session["reset_table"] = "admin_login"
            conn.close()
            return redirect(url_for("send_otp_reset"))
        
        cursor.execute("SELECT email FROM teachers WHERE email=%s", (email,))
        if cursor.fetchone():
            session["reset_email"] = email
            session["reset_table"] = "teachers"
            conn.close()
            return redirect(url_for("send_otp_reset"))
        
        cursor.execute("SELECT email FROM students WHERE email=%s", (email,))
        if cursor.fetchone():
            session["reset_email"] = email
            session["reset_table"] = "students"
            conn.close()
            return redirect(url_for("send_otp_reset"))
        
        conn.close()
        flash("Email not found in our system.", "danger")
    
    return render_template("admin/forgot_password.html")

@app.route("/send_otp_reset", methods=["GET", "POST"])
def send_otp_reset():
    if "reset_email" not in session:
        return redirect(url_for("login"))
    
    if request.method == "POST":
        # Use secure random generation instead of random.randint
        otp = str(secrets.randbelow(1000000)).zfill(6)
        session["reset_otp"] = otp
        session["reset_otp_time"] = time.time()
        session["reset_otp_attempts"] = 0
        
        try:
            msg = Message('Password Reset OTP', 
                          sender=app.config['MAIL_USERNAME'], 
                          recipients=[session["reset_email"]])
            msg.body = f"Hello,\n\nYour password reset OTP is: {otp}\n\nThis OTP is valid for 10 minutes.\n\nPlease do not share this with anyone."
            mail.send(msg)
            logger.info(f"Password reset OTP sent to {session['reset_email']}")
            flash("OTP has been sent to your email.", "success")
            return redirect(url_for("verify_otp_reset"))
        except Exception as e:
            logger.error(f"Error sending password reset OTP: {e}", exc_info=True)
            flash("Error sending OTP. Please try again.", "danger")
    
    return render_template("admin/send_otp_reset.html")

@app.route("/verify_otp_reset", methods=["GET", "POST"])
def verify_otp_reset():
    if "reset_email" not in session:
        return redirect(url_for("login"))
    
    if request.method == "POST":
        entered_otp = request.form.get("otp", "").strip()
        
        # Check OTP expiration (10 minutes)
        otp_created_at = session.get("reset_otp_time", 0)
        if time.time() - otp_created_at > 600:  # 10 minutes
            session.pop("reset_otp", None)
            session.pop("reset_otp_time", None)
            flash("OTP has expired. Please request a new one.", "danger")
            return redirect(url_for("forgot_password"))
        
        # Rate limiting: 3 attempts
        reset_otp_attempts = session.get("reset_otp_attempts", 0)
        if reset_otp_attempts >= 3:
            flash("Too many failed attempts. Please request a new OTP.", "danger")
            return redirect(url_for("forgot_password"))
        
        # Validate OTP with constant-time comparison
        stored_otp = session.get("reset_otp", "")
        if entered_otp and compare_digest(entered_otp, stored_otp):
            session["otp_verified"] = True
            logger.info(f"OTP verified for {session['reset_email']}")
            return redirect(url_for("reset_password"))
        else:
            session["reset_otp_attempts"] = reset_otp_attempts + 1
            remaining = 3 - session["reset_otp_attempts"]
            flash(f"Invalid OTP. {remaining} attempts remaining.", "danger")
    
    return render_template("admin/verify_otp_reset.html")

@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    if "reset_email" not in session or not session.get("otp_verified"):
        return redirect(url_for("login"))
    
    if request.method == "POST":
        new_password = request.form.get("password")  # Changed from "new_password" to match form
        confirm_password = request.form.get("confirm_password")
        
        # Validate passwords match
        if not new_password or not confirm_password:
            flash("Please enter both passwords.", "danger")
            return render_template("admin/reset_password.html")
        
        if new_password != confirm_password:
            flash("Passwords do not match.", "danger")
            return render_template("admin/reset_password.html")
        
        # Validate password strength
        if len(new_password) < 6:
            flash("Password must be at least 6 characters long.", "danger")
            return render_template("admin/reset_password.html")
        
        email = session.get("reset_email")
        table = session.get("reset_table")
        
        # Hash the password for security
        hashed_password = generate_password_hash(new_password, method='pbkdf2:sha256')

        conn = get_connection()
        cursor = conn.cursor()
        
        try:
            # Use safe conditional queries to prevent SQL errors
            if table == "admin_login":
                cursor.execute("UPDATE admin_login SET password=%s WHERE email=%s", (hashed_password, email))
            elif table == "teachers":
                cursor.execute("UPDATE teachers SET password=%s WHERE email=%s", (hashed_password, email))
            elif table == "students":
                cursor.execute("UPDATE students SET password=%s WHERE email=%s", (hashed_password, email))
            else:
                flash("Invalid user type.", "danger")
                return redirect(url_for("login"))
            conn.commit()
            logger.info(f"Password reset successfully for {email}")
            
            # Clear session
            session.pop("reset_email", None)
            session.pop("reset_otp", None)
            session.pop("reset_table", None)
            session.pop("otp_verified", None)
            
            flash("Password updated successfully. You can now login.", "success")
            return redirect(url_for("login"))
        except Exception as e:
            logger.error(f"Error updating password for {email}: {e}", exc_info=True)
            flash("Error updating password. Please try again.", "danger")
        finally:
            conn.close()
    
    return render_template("admin/reset_password.html")

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))

    role = session.get("role")
    if role not in ["admin", "teacher"]:
        return redirect(url_for("student_dashboard"))

    conn = get_connection()
    cursor = conn.cursor()
    
    # Counts
    cursor.execute("SELECT COUNT(*) as total FROM students")
    total_students = cursor.fetchone()["total"] or 0
    cursor.execute("SELECT COUNT(*) as total FROM teachers")
    total_teachers = cursor.fetchone()["total"] or 0
    cursor.execute("SELECT COUNT(*) as total FROM courses")
    total_courses = cursor.fetchone()["total"] or 0
    cursor.execute("SELECT COUNT(*) as total FROM assignments")
    total_assignments = cursor.fetchone()["total"] or 0
    
    # Pie Chart Data
    s_count = total_students
    t_count = total_teachers
    
    # Attendance Bar Chart (Last 5 days)
    cursor.execute("""
        SELECT attendance_date, COUNT(*) as count 
        FROM attendance WHERE status = 'Present' 
        GROUP BY attendance_date ORDER BY attendance_date DESC LIMIT 5
    """)
    attendance_data = cursor.fetchall()
    dates = [d["attendance_date"].strftime("%Y-%m-%d") if d["attendance_date"] else "" for d in reversed(attendance_data)]
    counts = [d["count"] for d in reversed(attendance_data)]
    
    # Performance Chart (Top 10)
    cursor.execute("""
        SELECT s.name, MAX(CAST(tr.gpa AS DECIMAL(4,2))) as gpa 
        FROM table_result tr 
        JOIN students s ON tr.student_id = s.id 
        WHERE tr.gpa IS NOT NULL
        GROUP BY s.id ORDER BY gpa DESC LIMIT 10
    """)
    perf_data = cursor.fetchall()
    perf_labels = [p["name"] for p in perf_data]
    perf_scores = [float(p["gpa"]) if p["gpa"] else 0 for p in perf_data]
    
    # Semester Chart
    cursor.execute("SELECT semester, AVG(marks_obtained) as avg FROM table_result GROUP BY semester ORDER BY semester")
    res_data = cursor.fetchall()
    res_labels = [f"Sem {r['semester']}" for r in res_data]
    res_avg = [float(r["avg"]) for r in res_data]
    
    conn.close()
    
    return render_template("admin/dashboard.html", 
                         total_students=total_students,
                         total_teachers=total_teachers,
                         total_courses=total_courses,
                         total_assignments=total_assignments,
                         s_count=s_count, t_count=t_count,
                         dates=dates, counts=counts,
                         perf_labels=perf_labels, perf_scores=perf_scores,
                         res_labels=res_labels, res_avg=res_avg)



@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

# ---------------- ADMIN ROUTES ----------------

@app.route("/admin/students")
def students_table():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM students")
    students = cursor.fetchall()
    conn.close()

    return render_template("admin/students_table.html", students=students)

# ---------------- ADD STUDENT ----------------
@app.route("/add_student", methods=["POST"])
def add_student():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    password = request.form.get("password")
    hashed_password = generate_password_hash(password) if password else ""

    cursor.execute("""
        INSERT INTO students (name, roll, semester, email, password, phone, gender)
        VALUES (%s,%s,%s,%s,%s,%s,%s)
    """, (
        request.form.get("name"),
        request.form.get("roll"),
        request.form.get("semester"),
        request.form.get("email"),
        hashed_password,
        request.form.get("phone"),
        request.form.get("gender")
    ))

    conn.commit()
    conn.close()

    return redirect(url_for("students_table"))

# ---------------- DELETE STUDENT ----------------
@app.route("/delete_student/<int:id>", methods=["POST"])
def delete_student(id):
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("DELETE FROM students WHERE id=%s", (id,))

    conn.commit()
    conn.close()

    return redirect(url_for("students_table"))

# ---------------- EDIT STUDENT ----------------
@app.route("/edit_student/<int:id>", methods=["POST"])
def edit_student(id):
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    password = request.form.get("password")
    
    if password:
        hashed_password = generate_password_hash(password)
        cursor.execute("""
            UPDATE students 
            SET name=%s, roll=%s, semester=%s, email=%s,
                password=%s, phone=%s, gender=%s
            WHERE id=%s
        """, (
            request.form.get("name"),
            request.form.get("roll"),
            request.form.get("semester"),
            request.form.get("email"),
            hashed_password,
            request.form.get("phone"),
            request.form.get("gender"),
            id
        ))
    else:
        cursor.execute("""
            UPDATE students 
            SET name=%s, roll=%s, semester=%s, email=%s,
                phone=%s, gender=%s
            WHERE id=%s
        """, (
            request.form.get("name"),
            request.form.get("roll"),
            request.form.get("semester"),
            request.form.get("email"),
            request.form.get("phone"),
            request.form.get("gender"),
            id
        ))

    conn.commit()
    conn.close()

    return redirect(url_for("students_table"))

# view_students is an alias for students_table
@app.route("/view_students")
def view_students():
    return redirect(url_for('students_table'))

# ---------------- TEACHERS TABLE ----------------
@app.route("/admin/teachers")
def teachers_table():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM teachers")
    teachers = cursor.fetchall()
    conn.close()

    return render_template("admin/teachers_table.html", teachers=teachers)

@app.route("/teachers_table")
def teachers_table_alias():
    return teachers_table()

# ---------------- ADD TEACHER ----------------
@app.route("/add_teacher", methods=["POST"])
def add_teacher():
    if "user" not in session:     
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    password = request.form.get("password")
    hashed_password = generate_password_hash(password) if password else ""

    cursor.execute("""
        INSERT INTO teachers (name, email, password, phone, gender)
        VALUES (%s,%s,%s,%s,%s)
    """, (
        request.form.get("name"),
        request.form.get("email"),
        hashed_password,
        request.form.get("phone"),
        request.form.get("gender")
    ))

    conn.commit()
    conn.close()

    return redirect(url_for("teachers_table"))

# ---------------- DELETE TEACHER ----------------
@app.route("/delete_teacher/<int:id>", methods=["POST"])
def delete_teacher(id):
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("DELETE FROM teachers WHERE id=%s", (id,))

    conn.commit()
    conn.close()

    return redirect(url_for("teachers_table"))

# ---------------- EDIT TEACHER ----------------
@app.route("/edit_teacher/<int:id>", methods=["POST"])
def edit_teacher(id):
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    password = request.form.get("password")
    
    if password:
        hashed_password = generate_password_hash(password)
        cursor.execute("""
            UPDATE teachers
            SET name=%s, email=%s, password=%s, phone=%s, gender=%s
            WHERE id=%s
        """, (
            request.form.get("name"),
            request.form.get("email"),
            hashed_password,
            request.form.get("phone"),
            request.form.get("gender"),
            id
        ))
    else:
        cursor.execute("""
            UPDATE teachers
            SET name=%s, email=%s, phone=%s, gender=%s
            WHERE id=%s
        """, (
            request.form.get("name"),
            request.form.get("email"),
            request.form.get("phone"),
            request.form.get("gender"),
            id
        ))

    conn.commit()
    conn.close()

    return redirect(url_for("teachers_table"))

# view_teachers is an alias for teachers_table
@app.route("/view_teachers")
def view_teachers():
    return redirect(url_for('teachers_table'))

# ---------------- ASSIGNMENTS ----------------
@app.route("/assignments")
def assignments():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM assignments ORDER BY uploaded_at DESC")
    assignments = cursor.fetchall()
    conn.close()

    return render_template("admin/assignment.html", assignments=assignments)

@app.route("/upload_assignment", methods=["POST"])
def upload_assignment():
    if "user" not in session:
        return redirect(url_for("login"))

    title = request.form.get("title")
    subject = request.form.get("subject")
    semester_name = request.form.get("semester")
    file = request.files["file"]

    if file:
        if not os.path.exists(app.config["UPLOAD_FOLDER"]):
            os.makedirs(app.config["UPLOAD_FOLDER"])
        filename = secure_filename(file.filename)
        file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))

        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO assignments (title, subject, semester, filename, status)
            VALUES (%s,%s,%s,%s,'Pending')
        """, (title, subject, semester_name, filename))
        conn.commit()
        conn.close()

    return redirect(url_for("assignments"))

@app.route("/complete_assignment/<int:id>", methods=["POST"])
def complete_assignment(id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("UPDATE assignments SET status='Completed' WHERE id=%s", (id,))
    conn.commit()
    conn.close()

    return redirect(url_for("assignments"))

@app.route("/delete_assignment/<int:id>", methods=["POST"])
def delete_assignment(id):
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("DELETE FROM assignments WHERE id=%s", (id,))
    conn.commit()
    conn.close()

    return redirect(url_for("assignments"))

@app.route("/view_submissions/<int:id>")
def view_submissions(id):
    conn = get_connection()
    cursor = conn.cursor()

    # Get assignment details
    cursor.execute("SELECT * FROM assignments WHERE id=%s", (id,))
    assignment = cursor.fetchone()

    # Get submissions with student info
    cursor.execute("""
        SELECT asub.*, s.name, s.roll, s.semester
        FROM assignment_submissions asub
        JOIN students s ON asub.student_id = s.id
        WHERE asub.assignment_id=%s
    """, (id,))
    submissions = cursor.fetchall()
    conn.close()

    return render_template("admin/view_submissions.html", 
                           submissions=submissions, 
                           assignment=assignment)

@app.route("/approve_submission/<int:sub_id>/<string:status>", methods=["POST"])
def approve_submission(sub_id, status):
    if "user" not in session:
        return redirect(url_for("login"))

    if status not in ["Approved", "Rejected"]:
        flash("Invalid status.", "danger")
        return redirect(url_for("assignments"))

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        UPDATE assignment_submissions 
        SET status=%s 
        WHERE id=%s
    """, (status, sub_id))

    conn.commit()

    # Get assignment_id to redirect back to correct submissions page
    cursor.execute("SELECT assignment_id FROM assignment_submissions WHERE id=%s", (sub_id,))
    result = cursor.fetchone()
    conn.close()

    if result:
        flash(f"Submission {status.lower()} successfully!", "success")
        return redirect(url_for("view_submissions", id=result["assignment_id"]))

    return redirect(url_for("assignments"))

# ---------------- ATTENDANCE ----------------
@app.route("/attendance_table")
def attendance_table():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    filter_date = request.args.get("date")
    if filter_date:
        today = filter_date
    else:
        today = date.today().strftime("%Y-%m-%d")
    
    # Get attendance counts
    cursor.execute("SELECT COUNT(*) as count FROM attendance WHERE attendance_date=%s AND status='Present'", (today,))
    present_count = cursor.fetchone()["count"]
    
    cursor.execute("SELECT COUNT(*) as count FROM attendance WHERE attendance_date=%s AND status='Absent'", (today,))
    absent_count = cursor.fetchone()["count"]

    # Get today's attendance
    cursor.execute("""
        SELECT s.id, s.name, s.roll, 
               COALESCE(a.status, 'Present') as status
        FROM students s
        LEFT JOIN attendance a ON s.id = a.student_id AND a.attendance_date = %s
        ORDER BY s.roll
    """, (today,))
    
    attendance = cursor.fetchall()
    conn.close()

    return render_template("admin/attendance_table.html", 
                         attendance=attendance, 
                         today=today,
                         present_count=present_count,
                         absent_count=absent_count)

@app.route("/save_bulk_attendance", methods=["POST"])
def save_bulk_attendance():
    if "user" not in session:
        return redirect(url_for("login"))

    attn_date = request.form.get('attn_date')
    
    conn = get_connection()
    cursor = conn.cursor()
    
    # Get all students
    cursor.execute("SELECT id FROM students")
    students = cursor.fetchall()
    
    for student in students:
        student_id = student["id"]
        status = request.form.get(f"status_{student_id}", "Present")
        
        # Insert or update attendance
        query = """
            INSERT INTO attendance (student_id, attendance_date, status) 
            VALUES (%s, %s, %s)
            ON DUPLICATE KEY UPDATE status = %s
        """
        cursor.execute(query, (student_id, attn_date, status, status))
    
    conn.commit()
    conn.close()
    
    flash("Attendance saved successfully!", "success")
    return redirect(url_for('attendance_table'))

# ---------------- RESULTS ----------------
@app.route("/add_result")
def add_result():
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, roll FROM students")
    students = cursor.fetchall()
    conn.close()
    return render_template("admin/add_result.html", students=students)

@app.route("/save_result", methods=["POST"])
def save_result():
    if "user" not in session:
        return redirect(url_for("login"))
    # ... session check ...
    student_id = request.form.get("student_id")
    subjects = request.form.getlist("subject[]")
    marks = request.form.getlist("marks[]")
    total_marks_list = request.form.getlist("total_marks[]")
    exam_type = request.form.get("exam_type")
    semester = request.form.get("semester") # Naya field
    gpa = request.form.get("gpa")

    conn = get_connection()
    cursor = conn.cursor()
    
    for i in range(len(subjects)):
        if subjects[i].strip():
            cursor.execute("""
                INSERT INTO table_result (student_id, subject, marks_obtained, total_marks, exam_type, semester, gpa, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, NOW())
            """, (student_id, subjects[i], marks[i], total_marks_list[i], exam_type, semester, gpa))
            
    conn.commit()
    conn.close()
    return redirect(url_for('view_result'))

@app.route("/view_result")
def view_result():
    if "user" not in session:
        return redirect(url_for("login"))
    conn = get_connection()
    cursor = conn.cursor()
    # JOIN links student ID to their actual Name and Roll Number
    cursor.execute("""
        SELECT tr.*, s.name, s.roll
        FROM table_result tr
        JOIN students s ON tr.student_id = s.id
        ORDER BY tr.created_at DESC
    """)
    results = cursor.fetchall()
    conn.close()
    return render_template("admin/view_result.html", results=results)



# ---------------- STUDENT DASHBOARD ----------------
@app.route("/student_dashboard")
def student_dashboard():
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")

    conn = get_connection()
    cursor = conn.cursor()

    # Get student info
    cursor.execute("SELECT * FROM students WHERE id=%s", (student_id,))
    student = cursor.fetchone()

    # Get attendance stats
    cursor.execute("""
        SELECT 
            COALESCE(SUM(CASE WHEN status = 'Present' THEN 1 ELSE 0 END), 0) as present,
            COALESCE(SUM(CASE WHEN status = 'Absent' THEN 1 ELSE 0 END), 0) as absent,
            COUNT(*) as total
        FROM attendance WHERE student_id = %s
    """, (student_id,))
    attendance_stats = cursor.fetchone()
    present_days = int(attendance_stats["present"] or 0)
    absent_days = int(attendance_stats["absent"] or 0)
    total_days = int(attendance_stats["total"] or 0)
    attendance_pct = (present_days / total_days * 100) if total_days > 0 else 0

    # Get latest results
    cursor.execute("SELECT subject, marks_obtained, total_marks, exam_type FROM table_result WHERE student_id = %s ORDER BY created_at DESC LIMIT 5", (student_id,))
    recent_results = cursor.fetchall()

    # Get all results for charts
    cursor.execute("SELECT subject, marks_obtained, total_marks FROM table_result WHERE student_id = %s", (student_id,))
    all_results = cursor.fetchall()
    subject_labels = [r["subject"] for r in all_results]
    subject_marks = [int(r["marks_obtained"]) for r in all_results]
    subject_total = [int(r["total_marks"]) for r in all_results]

    # Get GPA data
    cursor.execute("""
        SELECT semester, MAX(CAST(gpa AS DECIMAL(4,2))) as gpa 
        FROM table_result 
        WHERE student_id = %s AND gpa IS NOT NULL 
        GROUP BY semester ORDER BY semester
    """, (student_id,))
    perf_data = cursor.fetchall()
    sem_labels = [f"Sem {p['semester']}" for p in perf_data]
    gpa_values = [float(p["gpa"]) if p["gpa"] else 0 for p in perf_data]

    # Latest performance
    cursor.execute("""
        SELECT MAX(CAST(gpa AS DECIMAL(4,2))) as gpa, semester 
        FROM table_result 
        WHERE student_id = %s AND gpa IS NOT NULL 
        GROUP BY semester ORDER BY semester DESC LIMIT 1
    """, (student_id,))
    latest_performance = cursor.fetchone()

    # Assignments stats
    semester = student["semester"] if student else None
    cursor.execute("SELECT COUNT(*) as total FROM assignments WHERE semester = %s", (semester,))
    total_assignments = cursor.fetchone()["total"] or 0
    cursor.execute("SELECT COUNT(*) as total FROM assignment_submissions WHERE student_id = %s", (student_id,))
    submitted_assignments = cursor.fetchone()["total"] or 0

    # Monthly attendance
    cursor.execute("""
        SELECT DATE_FORMAT(attendance_date, '%%Y-%%m') as month,
               SUM(CASE WHEN status='Present' THEN 1 ELSE 0 END) as present,
               SUM(CASE WHEN status='Absent' THEN 1 ELSE 0 END) as absent
        FROM attendance WHERE student_id = %s
        GROUP BY DATE_FORMAT(attendance_date, '%%Y-%%m') ORDER BY month
    """, (student_id,))
    monthly = cursor.fetchall()
    month_labels = [m["month"] for m in monthly]
    month_present = [int(m["present"] or 0) for m in monthly]
    month_absent = [int(m["absent"] or 0) for m in monthly]

    conn.close()

    return render_template("user/student_side.html",
                         profile=student,
                         attendance_pct=round(attendance_pct, 1),
                         present_days=present_days,
                         absent_days=absent_days,
                         total_days=total_days,
                         recent_results=recent_results,
                         submitted_assignments=submitted_assignments,
                         total_assignments=total_assignments,
                         latest_performance=latest_performance,
                         sem_labels=sem_labels,
                         gpa_values=gpa_values,
                         subject_labels=subject_labels,
                         subject_marks=subject_marks,
                         subject_total=subject_total,
                         month_labels=month_labels,
                         month_present=month_present,
                         month_absent=month_absent)

@app.route("/my_results")
def my_results():
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT subject, marks_obtained, total_marks, exam_type, semester, gpa, created_at
        FROM table_result WHERE student_id = %s ORDER BY created_at DESC
    """, (student_id,))
    results = cursor.fetchall()
    conn.close()

    # Compute chart data
    subject_labels = [r["subject"] for r in results]
    marks_data = [int(r["marks_obtained"]) for r in results]
    total_data = [int(r["total_marks"]) for r in results]
    total_obtained = sum(marks_data)
    total_possible = sum(total_data)
    overall_pct = round((total_obtained / total_possible * 100), 1) if total_possible > 0 else 0

    conn = get_connection()
    cursor = conn.cursor()
    
    # Get GPA data
    cursor.execute("""
        SELECT semester, MAX(CAST(gpa AS DECIMAL(4,2))) as gpa 
        FROM table_result 
        WHERE student_id = %s AND gpa IS NOT NULL 
        GROUP BY semester ORDER BY semester
    """, (student_id,))
    perf_data = cursor.fetchall()
    sem_labels = [f"Sem {p['semester']}" for p in perf_data]
    gpa_values = [float(p["gpa"]) if p["gpa"] else 0 for p in perf_data]

    # Latest performance
    cursor.execute("""
        SELECT MAX(CAST(gpa AS DECIMAL(4,2))) as gpa, semester 
        FROM table_result 
        WHERE student_id = %s AND gpa IS NOT NULL 
        GROUP BY semester ORDER BY semester DESC LIMIT 1
    """, (student_id,))
    latest_performance = cursor.fetchone()
    conn.close()

    return render_template("user/my_results.html", results=results,
                         overall_pct=overall_pct, subject_labels=subject_labels,
                         marks_data=marks_data, total_data=total_data,
                         sem_labels=sem_labels, gpa_values=gpa_values,
                         latest_performance=latest_performance)

@app.route("/my_attendance")
def my_attendance():
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT attendance_date, status FROM attendance WHERE student_id = %s ORDER BY attendance_date DESC", (student_id,))
    all_records = cursor.fetchall()

    present_days = sum(1 for r in all_records if r["status"] == "Present")
    absent_days = sum(1 for r in all_records if r["status"] == "Absent")
    total_days = len(all_records)
    pct = round((present_days / total_days * 100), 1) if total_days > 0 else 0

    filter_date = request.args.get("date")
    if filter_date:
        records = [r for r in all_records if str(r["attendance_date"]) == filter_date]
    else:
        records = all_records

    # Monthly data
    cursor.execute("""
        SELECT DATE_FORMAT(attendance_date, '%%Y-%%m') as month,
               SUM(CASE WHEN status='Present' THEN 1 ELSE 0 END) as present,
               SUM(CASE WHEN status='Absent' THEN 1 ELSE 0 END) as absent
        FROM attendance WHERE student_id = %s
        GROUP BY DATE_FORMAT(attendance_date, '%%Y-%%m') ORDER BY month
    """, (student_id,))
    monthly = cursor.fetchall()
    month_labels = [m["month"] for m in monthly]
    month_present = [int(m["present"] or 0) for m in monthly]
    month_absent = [int(m["absent"] or 0) for m in monthly]
    conn.close()

    return render_template("user/my_attendance.html", records=records,
                         total_days=total_days, present_days=present_days,
                         absent_days=absent_days, pct=pct,
                         month_labels=month_labels, month_present=month_present,
                         month_absent=month_absent, filter_date=filter_date)

@app.route("/my_assignments", methods=["GET", "POST"])
def my_assignments():
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")
    conn = get_connection()
    cursor = conn.cursor()

    if request.method == "POST":
        assignment_id = request.form.get("assignment_id")
        file = request.files.get("submitted_file")

        if file and assignment_id:
            from werkzeug.utils import secure_filename
            filename = secure_filename(f"student_{student_id}_{assignment_id}_{file.filename}")
            
            # Ensure upload folder exists
            if not os.path.exists(app.config["UPLOAD_FOLDER"]):
                os.makedirs(app.config["UPLOAD_FOLDER"])
                
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))

            # Check for existing submission
            cursor.execute("SELECT id FROM assignment_submissions WHERE assignment_id=%s AND student_id=%s", 
                          (assignment_id, student_id))
            existing = cursor.fetchone()

            if existing:
                cursor.execute("""
                    UPDATE assignment_submissions 
                    SET filename=%s, submitted_at=NOW(), status='Submitted'
                    WHERE id=%s
                """, (filename, existing["id"]))
            else:
                cursor.execute("""
                    INSERT INTO assignment_submissions (assignment_id, student_id, filename, submitted_at, status)
                    VALUES (%s, %s, %s, NOW(), 'Submitted')
                """, (assignment_id, student_id, filename))
            
            conn.commit()
            flash("Assignment submitted successfully!", "success")
        else:
            flash("Please select a file to upload.", "warning")
        
        # After POST, redirect to GET to show the updated list
        conn.close()
        return redirect(url_for("my_assignments"))

    # GET logic
    cursor.execute("""
        SELECT a.id, a.title, a.subject, a.uploaded_at, a.filename, a.semester,
               asub.submitted_at as submission_date, asub.filename as submitted_file,
               COALESCE(asub.status, 'Pending') as submission_status
        FROM assignments a
        LEFT JOIN assignment_submissions asub ON a.id = asub.assignment_id AND asub.student_id = %s
        WHERE a.semester = (SELECT semester FROM students WHERE id = %s)
        ORDER BY a.uploaded_at DESC
    """, (student_id, student_id))
    
    assignments = cursor.fetchall()
    conn.close()

    return render_template("user/my_assignments.html", assignments=assignments)

@app.route("/submit_assignment/<int:assignment_id>", methods=["GET", "POST"])
def submit_assignment(assignment_id):
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")
    conn = get_connection()
    cursor = conn.cursor()

    if request.method == "POST":
        file = request.files.get("submitted_file")
        if file:
            from werkzeug.utils import secure_filename
            filename = secure_filename(f"student_{student_id}_{assignment_id}_{file.filename}")
            file.save(os.path.join(app.config["UPLOAD_FOLDER"], filename))

            cursor.execute("SELECT id FROM assignment_submissions WHERE assignment_id=%s AND student_id=%s", 
                          (assignment_id, student_id))
            existing = cursor.fetchone()

            if existing:
                cursor.execute("UPDATE assignment_submissions SET filename=%s, submitted_at=NOW(), status='Submitted' WHERE id=%s", (filename, existing["id"]))
            else:
                cursor.execute("INSERT INTO assignment_submissions (assignment_id, student_id, filename, submitted_at, status) VALUES (%s, %s, %s, NOW(), 'Submitted')", (assignment_id, student_id, filename))
            
            conn.commit()
            conn.close()
            flash("Assignment submitted successfully!", "success")
            return redirect(url_for("my_assignments"))

    # GET logic
    cursor.execute("SELECT * FROM assignments WHERE id=%s", (assignment_id,))
    assignment = cursor.fetchone()
    conn.close()

    if not assignment:
        flash("Assignment not found.", "danger")
        return redirect(url_for("my_assignments"))

    return render_template("user/submit_assignment.html", assignment=assignment)

# ---------------- TEACHER DASHBOARD ----------------
# @app.route("/dashboard")
# def dashboard():
#     if "user" not in session or session.get("role") != "teacher":
#         return redirect(url_for("login"))

#     teacher_id = session.get("teacher_id")

#     conn = get_connection()
#     cursor = conn.cursor()

#     # Get teacher info
#     cursor.execute("SELECT * FROM teachers WHERE id=%s", (teacher_id,))
#     teacher = cursor.fetchone()

#     # Get statistics
#     cursor.execute("SELECT COUNT(*) as total FROM students")
#     total_students = cursor.fetchone()["total"]

#     cursor.execute("""
#         SELECT COUNT(*) as total FROM assignments 
#         WHERE semester IN (SELECT DISTINCT semester FROM students)
#     """)
#     total_assignments = cursor.fetchone()["total"]

#     conn.close()

#     return render_template("templates/admin/dashboard.html", 
#                          teacher=teacher,
#                          total_students=total_students,
#                          total_assignments=total_assignments)

# ---------------- LECTURES ----------------
@app.route("/manage_lectures")
def manage_lectures():
    if "user" not in session:
        return redirect(url_for("login"))

    teacher_id = session.get("teacher_id")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT l.*, t.name as teacher_name,
               TIMESTAMPDIFF(MINUTE, l.start_time, l.end_time) as duration_minutes,
               (SELECT COUNT(*) FROM lecture_attendance la WHERE la.lecture_id = l.id) as students_joined
        FROM lectures l
        LEFT JOIN teachers t ON l.teacher_id = t.id
        WHERE l.teacher_id = %s
        ORDER BY l.lecture_date DESC, l.start_time DESC
    """, (teacher_id,))
    lectures = cursor.fetchall()

    # Get subjects for dropdown
    cursor.execute("SELECT course_name FROM courses ORDER BY course_name")
    subjects = cursor.fetchall()
    conn.close()

    # Format duration for display
    formatted_lectures = []
    for lecture in lectures:
        lecture_data = dict(lecture)
        duration_min = lecture_data.get("duration_minutes")
        if duration_min:
            hours = duration_min // 60
            minutes = duration_min % 60
            lecture_data["duration_minutes"] = f"{hours}h {minutes}m" if hours > 0 else f"{minutes}m"
        formatted_lectures.append(lecture_data)

    active_count = sum(1 for l in formatted_lectures if l.get('status') == 'Active')

    return render_template("admin/manage_lectures.html", lectures=formatted_lectures, active_count=active_count, subjects=subjects)

@app.route("/start_lecture", methods=["POST"])
def start_lecture():
    if "user" not in session or session.get("role") != "teacher":
        return redirect(url_for("login"))

    teacher_id = session.get("teacher_id")
    subject = request.form.get("subject")
    semester = request.form.get("semester")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO lectures (subject, teacher_id, semester, lecture_date, start_time, status)
        VALUES (%s, %s, %s, CURDATE(), CURTIME(), 'Active')
    """, (subject, teacher_id, semester))
    conn.commit()
    conn.close()

    flash("Lecture started successfully!", "success")
    return redirect(url_for("manage_lectures"))

@app.route("/end_lecture/<int:lecture_id>", methods=["POST"])
def end_lecture(lecture_id):
    if "user" not in session or session.get("role") != "teacher":
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE lectures 
        SET end_time = CURTIME(), status = 'Completed'
        WHERE id = %s AND teacher_id = %s
    """, (lecture_id, session.get("teacher_id")))
    conn.commit()
    conn.close()

    flash("Lecture ended successfully!", "success")
    return redirect(url_for("manage_lectures"))

@app.route("/view_lecture_attendance/<int:lecture_id>")
def view_lecture_attendance(lecture_id):
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()

    # Get lecture info
    cursor.execute("SELECT * FROM lectures WHERE id = %s", (lecture_id,))
    lecture = cursor.fetchone() or {}

    cursor.execute("""
        SELECT la.joined_at as join_time, la.left_at as leave_time, s.name, s.roll
        FROM lecture_attendance la
        JOIN students s ON la.student_id = s.id
        WHERE la.lecture_id = %s
        ORDER BY s.roll
    """, (lecture_id,))
    attendance = cursor.fetchall()
    conn.close()

    return render_template("admin/view_lecture_attendance.html", attendance=attendance, lecture=lecture)

# Student lecture attendance
@app.route("/attend_lectures")
def attend_lectures():
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")

    conn = get_connection()
    cursor = conn.cursor()
    
    # Get student's semester
    cursor.execute("SELECT semester FROM students WHERE id = %s", (student_id,))
    student_row = cursor.fetchone()
    student_semester = student_row["semester"] if student_row else None

    # Get active lectures for student's semester
    cursor.execute("""
    SELECT l.*, t.name as teacher_name,
           (SELECT COUNT(*) FROM lecture_attendance la 
            WHERE la.lecture_id = l.id 
            AND la.student_id = %s 
            AND la.left_at IS NULL) as joined
    FROM lectures l
    LEFT JOIN teachers t ON l.teacher_id = t.id
    WHERE l.semester = %s AND l.status = 'Active'
    ORDER BY l.lecture_date DESC, l.start_time DESC
""", (student_id, student_semester))
    
    lectures = cursor.fetchall()
    conn.close()

    return render_template("user/attend_lectures.html", lectures=lectures)

@app.route("/join_lecture/<int:lecture_id>", methods=["POST"])
def join_lecture(lecture_id):
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")

    conn = get_connection()
    cursor = conn.cursor()
    
    cursor.execute("SELECT id FROM lecture_attendance WHERE lecture_id = %s AND student_id = %s", (lecture_id, student_id))
    
    if not cursor.fetchone():
        cursor.execute("INSERT INTO lecture_attendance (lecture_id, student_id, joined_at) VALUES (%s, %s, NOW())", (lecture_id, student_id))
        conn.commit()
        flash("Successfully joined lecture!", "success")
    else:
        flash("You have already joined this lecture.", "info")
    
    conn.close()
    return redirect(url_for("attend_lectures"))

@app.route("/leave_lecture/<int:lecture_id>", methods=["POST"])
def leave_lecture(lecture_id):
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE lecture_attendance SET left_at = NOW() WHERE lecture_id = %s AND student_id = %s", (lecture_id, student_id))
    conn.commit()
    conn.close()
    flash("Successfully left lecture!", "success")
    return redirect(url_for("attend_lectures"))

# ---------------- COURSES ----------------
@app.route("/courses")
def courses():
    if "user" not in session:
        return redirect(url_for("login"))

    role = session.get("role")
    
    if role == "admin" or role == "teacher":
        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM courses ORDER BY department, semester, course_name")
        courses = cursor.fetchall()
        conn.close()
        return render_template("admin/courses.html", courses=courses)
    else:  # student
        student_id = session.get("student_id")
        conn = get_connection()
        cursor = conn.cursor()
        
        # Get student's semester
        cursor.execute("SELECT semester FROM students WHERE id = %s", (student_id,))
        student_row = cursor.fetchone()
        semester = student_row["semester"] if student_row else None
        
        # Get courses for student's semester
        cursor.execute("""
            SELECT * FROM courses 
            WHERE semester = %s 
            ORDER BY department, course_name
        """, (semester,))
        
        courses = cursor.fetchall()
        conn.close()
        return render_template("user/my_courses.html", courses=courses)

@app.route("/save_new_subject", methods=["POST"])
def save_new_subject():
    if "user" not in session:
        return redirect(url_for("login"))

    dept = request.form.get("department")
    name = request.form.get("course_name")
    sem = request.form.get("semester")
    code = request.form.get("course_code")

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO courses (department, course_name, semester, course_code) 
        VALUES (%s, %s, %s, %s)
    """, (dept, name, sem, code))
    conn.commit()
    conn.close()

    flash("Course added successfully!", "success")
    return redirect(url_for("courses"))

@app.route("/delete_course/<int:id>", methods=["POST"])
def delete_course(id):
    if "user" not in session:
        return redirect(url_for("login"))

    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM courses WHERE id = %s", (id,))
    conn.commit()
    conn.close()

    flash("Course deleted successfully!", "success")
    return redirect(url_for("courses"))


# ---------------- PROFILE ----------------
@app.route("/student_profile", methods=["GET", "POST"])
def student_profile():
    if "user" not in session or session.get("role") != "student":
        return redirect(url_for("login"))

    student_id = session.get("student_id")

    if request.method == "POST":
        name = request.form.get("name")
        phone = request.form.get("phone")
        gender = request.form.get("gender")

        conn = get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE students SET name=%s, phone=%s, gender=%s WHERE id=%s
        """, (name, phone, gender, student_id))
        conn.commit()
        conn.close()

        flash("Profile updated successfully!", "success")
        return redirect(url_for("student_profile"))

    # GET request
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM students WHERE id = %s", (student_id,))
    student = cursor.fetchone()
    conn.close()

    return render_template("user/student_profile.html", profile=student)

@app.route("/teacher_profile", methods=["GET", "POST"])
def teacher_profile():
    if "user" not in session:
        return redirect(url_for("login"))

    role = session.get("role")
    user_id = session.get("teacher_id") if role == "teacher" else session.get("user")

    if request.method == "POST":
        name = request.form.get("name")
        phone = request.form.get("phone")
        gender = request.form.get("gender")

        conn = get_connection()
        cursor = conn.cursor()
        
        if role == "teacher":
            cursor.execute("""
                UPDATE teachers SET name=%s, phone=%s, gender=%s WHERE id=%s
            """, (name, phone, gender, user_id))
        else:  # admin
            cursor.execute("""
                UPDATE admin_login SET name=%s, phone=%s, gender=%s WHERE email=%s
            """, (name, phone, gender, user_id))
        
        conn.commit()
        conn.close()

        flash("Profile updated successfully!", "success")
        return redirect(url_for("teacher_profile"))

    # GET request
    conn = get_connection()
    cursor = conn.cursor()
    
    if role == "teacher":
        cursor.execute("SELECT * FROM teachers WHERE id = %s", (user_id,))
        user = cursor.fetchone()
    else:  # admin
        cursor.execute("SELECT * FROM admin_login WHERE email = %s", (user_id,))
        user = cursor.fetchone()
    
    # Stats for profile
    cursor.execute("SELECT COUNT(*) as total FROM students")
    total_students = cursor.fetchone()["total"]
    cursor.execute("SELECT COUNT(*) as total FROM assignments")
    total_assignments = cursor.fetchone()["total"]
    cursor.execute("SELECT COUNT(*) as total FROM courses")
    total_courses = cursor.fetchone()["total"]
    
    conn.close()

    return render_template("admin/teacher_profile.html", profile=user, role=role,
                         total_students=total_students, total_assignments=total_assignments,
                         total_courses=total_courses)

# ---------------- SETTINGS ----------------
@app.route("/settings", methods=["GET", "POST"])
def settings():
    if "user" not in session:
        return redirect(url_for("login"))

    role = session.get("role")
    user_id_col = "id" if role in ("teacher", "student") else "email"
    user_id_val = session.get("teacher_id") if role == "teacher" else session.get("student_id") if role == "student" else session.get("user")
    table_name = "teachers" if role == "teacher" else "students" if role == "student" else "admin_login"
    base_layout = "admin/layout.html" if role in ("admin", "teacher") else "user/Student_layout.html"

    conn = get_connection()
    cursor = conn.cursor()

    # Add missing columns if they don't exist
    if role == "admin":
        try:
            cursor.execute("ALTER TABLE admin_login ADD COLUMN phone VARCHAR(20)")
        except: pass
        try:
            cursor.execute("ALTER TABLE admin_login ADD COLUMN gender VARCHAR(10)")
        except: pass
    elif role == "teacher":
        try:
            cursor.execute("ALTER TABLE teachers ADD COLUMN phone VARCHAR(20)")
        except: pass
        try:
            cursor.execute("ALTER TABLE teachers ADD COLUMN gender VARCHAR(10)")
        except: pass
    elif role == "student":
        try:
            cursor.execute("ALTER TABLE students ADD COLUMN phone VARCHAR(20)")
        except: pass
        try:
            cursor.execute("ALTER TABLE students ADD COLUMN gender VARCHAR(10)")
        except: pass

    # Add notification columns
    for table in ["admin_login", "teachers", "students"]:
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN email_notif TINYINT DEFAULT 1")
        except: pass
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN sms_notif TINYINT DEFAULT 0")
        except: pass
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN two_factor TINYINT DEFAULT 0")
        except: pass
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN language VARCHAR(50) DEFAULT 'English (US)'")
        except: pass
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN timezone VARCHAR(50) DEFAULT '(GMT-08:00) Pacific Time'")
        except: pass
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN privacy_profile VARCHAR(20) DEFAULT 'Public'")
        except: pass
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN assignment_alerts TINYINT DEFAULT 1")
        except: pass

    conn.commit()

    # Get current settings
    if role == "admin":
        cursor.execute("SELECT * FROM admin_login WHERE email=%s", (user_id_val,))
    else:
        cursor.execute(f"SELECT * FROM {table_name} WHERE id=%s", (user_id_val,))
    
    current_user = cursor.fetchone()
    settings = {}
    if current_user:
        # Map column indices to setting names
       settings = dict(current_user) if current_user else {}

    if request.method == "POST":
        action = request.form.get("action")
        
        if action == "update_password":
            new_password = request.form.get("new_password")
            if new_password:
               hashed = generate_password_hash(new_password)
               if role == "admin":
                   cursor.execute("UPDATE admin_login SET password=%s WHERE email=%s", (hashed, user_id_val))
               else:
                   cursor.execute(f"UPDATE {table_name} SET password=%s WHERE id=%s", (hashed, user_id_val))
                
        elif action == "update_notifications":
            email_notif = 1 if request.form.get("email_notif") else 0
            sms_notif = 1 if request.form.get("sms_notif") else 0
            if role == "admin":
                cursor.execute("UPDATE admin_login SET email_notif=%s, sms_notif=%s WHERE email=%s", (email_notif, sms_notif, user_id_val))
            else:
                cursor.execute(f"UPDATE {table_name} SET email_notif=%s, sms_notif=%s WHERE id=%s", (email_notif, sms_notif, user_id_val))
            flash("Notification preferences updated!", "success")
            
        elif action == "update_security":
            two_factor = 1 if request.form.get("two_factor") else 0
            if role == "admin":
                cursor.execute("UPDATE admin_login SET two_factor=%s WHERE email=%s", (two_factor, user_id_val))
            else:
                cursor.execute(f"UPDATE {table_name} SET two_factor=%s WHERE id=%s", (two_factor, user_id_val))
            flash("Security settings updated!", "success")
            
        elif action == "update_preferences":
            language = request.form.get("language")
            timezone = request.form.get("timezone")
            privacy = request.form.get("privacy_profile")
            assignment_alerts = 1 if request.form.get("assignment_alerts") else 0
            if role == "admin":
                cursor.execute("""
                    UPDATE admin_login 
                    SET language=%s, timezone=%s, privacy_profile=%s, assignment_alerts=%s 
                    WHERE email=%s
                """, (language, timezone, privacy, assignment_alerts, user_id_val))
            else:
                cursor.execute(f"""
                    UPDATE {table_name} 
                    SET language=%s, timezone=%s, privacy_profile=%s, assignment_alerts=%s 
                    WHERE id=%s
                """, (language, timezone, privacy, assignment_alerts, user_id_val))
            flash("Preferences updated!", "success")
            
        elif action == "delete_account" and role != "admin":
            cursor.execute(f"DELETE FROM {table_name} WHERE id=%s", (user_id_val,))
            conn.commit()
            conn.close()
            session.clear()
            flash("Account deleted successfully.", "success")
            return redirect(url_for("login"))

        conn.commit()
        # Refresh settings
        if role == "admin":
            cursor.execute("SELECT * FROM admin_login WHERE email=%s", (user_id_val,))
        else:
            cursor.execute(f"SELECT * FROM {table_name} WHERE id=%s", (user_id_val,))
        current_user = cursor.fetchone()
        if current_user:
            settings = dict(current_user)

    conn.close()
    return render_template("settings.html", settings=settings, base_layout=base_layout)

# ---------------- SEARCH ----------------
@app.route("/search")
def search():
    if "user" not in session:
        return redirect(url_for("login"))

    query = request.args.get("q", "")
    student_results = []
    teacher_results = []

    if query:
        conn = get_connection()
        cursor = conn.cursor()
        
        # Search students
        cursor.execute("""
            SELECT 'student' as type, id, name, email, roll as detail, semester 
            FROM students 
            WHERE name LIKE %s OR email LIKE %s OR roll LIKE %s
        """, (f"%{query}%", f"%{query}%", f"%{query}%"))
        
        student_results = cursor.fetchall()
        
        # Search teachers
        cursor.execute("""
            SELECT 'teacher' as type, id, name, email, phone as detail, 'N/A' as semester
            FROM teachers 
            WHERE name LIKE %s OR email LIKE %s OR phone LIKE %s
        """, (f"%{query}%", f"%{query}%", f"%{query}%"))
        
        teacher_results = cursor.fetchall()
        
        results = student_results + teacher_results
        conn.close()

    return render_template("admin/search_results.html", students=student_results, teachers=teacher_results, query=query,
                         base_layout="admin/layout.html" if session.get('role') in ('admin','teacher') else "user/student_layout.html")


if __name__ == "__main__":
    app.run(debug=True)
