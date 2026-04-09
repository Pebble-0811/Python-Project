from flask import Flask, request, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, current_user
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.utils import secure_filename
from functools import wraps
from dotenv import load_dotenv
import os

# =========================
# Load ENV
# =========================
load_dotenv()

app = Flask(__name__)

app.config['SECRET_KEY'] = os.getenv('FLASK_SECRET_KEY')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
app.config['UPLOAD_FOLDER'] = 'uploads'

db = SQLAlchemy(app)

# =========================
# Task 1: Security Headers
# =========================
Talisman(app, content_security_policy=None, force_https=False)

# =========================
# Task 2: Rate Limiting
# =========================
limiter = Limiter(get_remote_address, app=app,
                  default_limits=["200 per day", "50 per hour"])

# =========================
# Login Manager
# =========================
login_manager = LoginManager(app)

# =========================
# User Model (RBAC)
# =========================
class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100))
    password = db.Column(db.String(100))
    is_admin = db.Column(db.Boolean, default=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# =========================
# RBAC Decorator
# =========================
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated_function

# =========================
# Create DB (run once)
# =========================
@app.route("/create_db")
def create_db():
    db.create_all()
    return "Database Created"

# =========================
# Create User (testing)
# =========================
@app.route("/create_user")
def create_user():
    user = User(username="user", password="123")
    admin = User(username="admin", password="admin123", is_admin=True)

    db.session.add(user)
    db.session.add(admin)
    db.session.commit()

    return "Users Created"

# =========================
# Task 2: Login (Rate Limited)
# =========================
@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    username = request.form.get("username")
    password = request.form.get("password")

    user = User.query.filter_by(username=username, password=password).first()

    if user:
        login_user(user)
        return "Login Success"

    return "Invalid Credentials"

# =========================
# Task 3: Secure Upload
# =========================
ALLOWED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route("/upload", methods=["POST"])
def upload():
    file = request.files['file']

    if file and allowed_file(file.filename):
        filename = secure_filename(file.filename)
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        return "File Uploaded Securely"

    return "Invalid File"

# =========================
# Task 5: Admin Route
# =========================
@app.route("/admin")
@admin_required
def admin():
    return "Welcome Admin"

# =========================
# Home
# =========================
@app.route("/")
def home():
    return "Secure Flask App Running"

# =========================
# Run App
# =========================
if __name__ == "__main__":
    app.run(debug=True)