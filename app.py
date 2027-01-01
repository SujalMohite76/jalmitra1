import os, secrets, sqlite3
from functools import wraps
from flask import Flask, g, render_template, request, redirect, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "jalmitra.db")
KEY = os.path.join(BASE, "secret.key")
if not os.path.exists(KEY):
    with open(KEY, "w") as f:
        f.write(secrets.token_hex(32))

app = Flask(__name__)
with open(KEY) as f:
    app.secret_key = f.read()
app.config.update(MAX_CONTENT_LENGTH=3 * 1024 * 1024, SESSION_COOKIE_SAMESITE="Lax")

CATEGORIES = ["Pipe leakage", "Dirty water", "Water shortage", "Irregular supply", "Damaged tank", "Water wastage", "Other"]
SEVERITY = ["Low", "Medium", "High"]
STATUS = ["Pending", "In Progress", "Resolved"]

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def run(sql, args=()):
    cur = db().execute(sql, args)
    db().commit()
    return cur.fetchall()

with sqlite3.connect(DB) as con:
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS issues(id INTEGER PRIMARY KEY, user_id INTEGER, category TEXT, location TEXT,
      description TEXT, severity TEXT, photo TEXT, status TEXT DEFAULT 'Pending', remark TEXT DEFAULT '',
      created TEXT DEFAULT CURRENT_DATE);
    CREATE TABLE IF NOT EXISTS supports(user_id INTEGER, issue_id INTEGER, UNIQUE(user_id, issue_id));
    """)

@app.before_request
def csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)

def login_required(view):
    @wraps(view)
    def inner(*a, **k):
        if "uid" not in session:
            flash("Log in first.")
            return redirect("/login")
        return view(*a, **k)
    return inner

def val(name):
    return request.form.get(name, "").strip()

@app.route("/")
def home():
    counts = {r["status"]: r["n"] for r in run("SELECT status, COUNT(*) n FROM issues GROUP BY status")}
    cats = run("SELECT category, COUNT(*) n FROM issues GROUP BY category ORDER BY n DESC")
    return render_template("home.html", stats={s: counts.get(s, 0) for s in STATUS}, cats=cats)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name, email, pw = val("name"), val("email").lower(), request.form.get("password", "")
        if not name or "@" not in email or len(pw) < 8:
            flash("Enter a name, a valid email and a password of at least 8 characters.")
        else:
            role = "citizen" if run("SELECT 1 FROM users") else "admin"
            try:
                run("INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)",
                    (name, email, generate_password_hash(pw), role))
                flash(f"Account created as {role}. Log in now.")
                return redirect("/login")
            except sqlite3.IntegrityError:
                flash("That email is already registered.")
    return render_template("auth.html", register=True)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = run("SELECT * FROM users WHERE email=?", (val("email").lower(),))
        if u and check_password_hash(u[0]["password"], request.form.get("password", "")):
            session.clear()
            session.update(uid=u[0]["id"], name=u[0]["name"], role=u[0]["role"])
            return redirect("/issues")
        flash("Email or password is incorrect.")
    return render_template("auth.html", register=False)

@app.post("/logout")
def logout():
    session.clear()
    return redirect("/")

@app.route("/report", methods=["GET", "POST"])
@login_required
def report():
    if request.method == "POST":
        cat, loc, desc, sev = val("category"), val("location"), val("description"), val("severity")
        photo = request.files.get("photo")
        ext = os.path.splitext(photo.filename)[1].lower() if photo and photo.filename else ""
        if cat not in CATEGORIES or sev not in SEVERITY or not loc or not desc:
            flash("Fill in all the fields.")
        elif ext not in ("", ".jpg", ".jpeg", ".png"):
            flash("The photo must be a JPG or PNG file.")
        else:
            name = secrets.token_hex(8) + ext if ext else ""
            if name:
                photo.save(os.path.join(BASE, "static", "uploads", name))
            run("INSERT INTO issues(user_id,category,location,description,severity,photo) VALUES(?,?,?,?,?,?)",
                (session["uid"], cat, loc, desc, sev, name))
            flash("Issue reported.")
            return redirect("/issues")
    return render_template("report.html", categories=CATEGORIES, severity=SEVERITY)

@app.route("/issues")
def issues():
    q = request.args.get("q", "")
    mine = request.args.get("mine") == "1" and "uid" in session
    sql = """SELECT i.*, (SELECT COUNT(*) FROM supports s WHERE s.issue_id=i.id) votes FROM issues i
             WHERE (category LIKE ? OR location LIKE ? OR status LIKE ?)"""
    args = [f"%{q}%"] * 3
    if mine:
        sql += " AND user_id=?"
        args.append(session["uid"])
    return render_template("issues.html", issues=run(sql + " ORDER BY votes DESC, i.id DESC", args), q=q, statuses=STATUS)

@app.post("/support/<int:id>")
@login_required
def support(id):
    run("INSERT OR IGNORE INTO supports SELECT ?, id FROM issues WHERE id=?", (session["uid"], id))
    return redirect("/issues")

@app.post("/update/<int:id>")
@login_required
def update(id):
    if session["role"] != "admin" or val("status") not in STATUS:
        abort(403)
    run("UPDATE issues SET status=?, remark=? WHERE id=?", (val("status"), val("remark"), id))
    flash("Issue updated.")
    return redirect("/issues")

@app.route("/tips")
def tips():
    return render_template("tips.html")

if __name__ == "__main__":
    app.run()
