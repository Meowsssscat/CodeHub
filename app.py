# app.py
from flask import Flask, render_template, request, redirect, url_for, session, flash
from supabase import create_client, Client
from dotenv import load_dotenv
import os, requests

load_dotenv()

app = Flask(__name__, static_folder="static", template_folder="templates")
app.secret_key = os.getenv("SECRET_KEY", "dev-secret")

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_ANON_KEY = os.getenv("SUPABASE_ANON_KEY")
SUPABASE_SERVICE_ROLE_KEY = os.getenv("SUPABASE_SERVICE_ROLE_KEY")  # optional, used only for admin actions
ALLOWED_EMAIL_DOMAIN = os.getenv("ALLOWED_EMAIL_DOMAIN", "lspu.edu.ph")

# normal client (anon key) for auth and simple selects
supabase = create_client(SUPABASE_URL, SUPABASE_ANON_KEY)
# admin client (service role) for server-only operations if needed
supabase_admin = None
if SUPABASE_SERVICE_ROLE_KEY:
    supabase_admin = create_client(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY)

def _safe_data(resp):
    if resp is None:
        return None
    if hasattr(resp, "data"):
        return resp.data
    if isinstance(resp, dict):
        return resp.get("data")
    return None

# ----------------------
# Students lookup (uses admin client if available, else anon)
# ----------------------
def get_student_by_id_and_email(student_id: str, email: str):
    client = supabase_admin or supabase
    r = client.table("students").select("*").eq("student_id", student_id).eq("email", email).limit(1).execute()
    data = _safe_data(r)
    return data[0] if data else None

def get_student_by_email(email: str):
    client = supabase_admin or supabase
    r = client.table("students").select("*").eq("email", email).limit(1).execute()
    data = _safe_data(r)
    return data[0] if data else None


# ----------------------
# Routes
# ----------------------
@app.route("/")
def home():
    user = session.get("user")
    if not user:
        return redirect(url_for("login"))

    name = user.get("name") or user.get("email")  # fallback if name missing
    return render_template(
        "base.html",
        content=f"Hello {name}!"
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        student_id = request.form.get("student_id", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not student_id or not email or not password:
            flash("Please fill all fields.")
            return redirect(url_for("register"))

        if not email.endswith("@" + ALLOWED_EMAIL_DOMAIN):
            flash(f"Please use your official @{ALLOWED_EMAIL_DOMAIN} email.")
            return redirect(url_for("register"))

        if len(password) < 6:
            flash("Password must be at least 6 characters.")
            return redirect(url_for("register"))

        # Check students table
        student = get_student_by_id_and_email(student_id, email)
        if not student:
            flash("Student ID and email do not match our records.")
            return redirect(url_for("register"))

        # Create auth user
        try:
            resp = supabase.auth.sign_up({"email": email, "password": password})
            # try multiple response shapes
            user = getattr(resp, "user", None) or (resp.get("user") if isinstance(resp, dict) else None)
            # you could store the auth id back to students table here if you add that column
            flash("Account created. Please check your email for verification before logging in.")
            return redirect(url_for("login"))
        except Exception as e:
            flash(f"Registration failed: {e}")
            return redirect(url_for("register"))

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Provide email and password.")
            return redirect(url_for("login"))

        try:
            resp = supabase.auth.sign_in_with_password({"email": email, "password": password})
            user = getattr(resp, "user", None) or (resp.get("user") if isinstance(resp, dict) else None)

            if not user:
                flash("Invalid credentials.")
                return redirect(url_for("login"))

            # deny login if email not confirmed
            confirmed = None
            if isinstance(user, dict):
                confirmed = user.get("email_confirmed_at")
            else:
                confirmed = getattr(user, "email_confirmed_at", None)

            if not confirmed:
                flash("Please verify your email before logging in. Use 'Resend' if you didn't receive it.")
                session["_pending_email"] = email
                return redirect(url_for("login"))

            # successful login: attach student info from students table
            student = get_student_by_email(email)
            session["user"] = {
                "id": user.get("id") if isinstance(user, dict) else getattr(user, "id", None),
                "email": email,
                "student_id": student.get("student_id") if student else None,
                "name": student.get("name") if student else None,
                "year": student.get("year") if student else None,
                "section": student.get("section") if student else None
            }

            flash("Logged in successfully.")
            return redirect(url_for("home"))

        except Exception as e:
            flash(f"Login failed: {e}")
            return redirect(url_for("login"))

    return render_template("login.html")

@app.route("/resend", methods=["GET","POST"])
def resend():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if not email:
            flash("Provide an email.")
            return redirect(url_for("resend"))

        url = f"{SUPABASE_URL}/auth/v1/recover"
        headers = {
            "apikey": SUPABASE_ANON_KEY,
            "Authorization": f"Bearer {SUPABASE_ANON_KEY}",
            "Content-Type": "application/json"
        }
        r = requests.post(url, headers=headers, json={"email": email})
        if r.status_code in (200, 204):
            flash("If that email exists, a recovery/verification message was sent.")
        else:
            flash("Could not send email. Try again later.")
        return redirect(url_for("login"))

    pref = session.pop("_pending_email", "")
    return render_template("resend.html", email=pref)

@app.route("/logout")
def logout():
    session.pop("user", None)
    flash("You have been logged out.")
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True)
