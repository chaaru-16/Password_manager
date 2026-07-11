from flask import Flask, render_template, request, redirect, url_for, session
import string, random, sqlite3, os
from cryptography.fernet import Fernet

app = Flask(__name__)
app.secret_key = "super_secret_flask_key"

# --- Encryption Key ---
if not os.path.exists("secret.key"):
    with open("secret.key", "wb") as key_file:
        key_file.write(Fernet.generate_key())
with open("secret.key", "rb") as key_file:
    key = key_file.read()
fernet = Fernet(key)

# --- Database Setup ---
def init_db():
    conn = sqlite3.connect("passwords.db")
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site TEXT,
            username TEXT,
            password BLOB
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS masterkey (
            id INTEGER PRIMARY KEY,
            key TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ---------------- ROUTES ---------------- #

@app.route("/", methods=["GET", "POST"])
def login():
    conn = sqlite3.connect("passwords.db")
    c = conn.cursor()
    c.execute("SELECT key FROM masterkey WHERE id=1")
    master = c.fetchone()
    conn.close()

    if not master:
        return redirect(url_for("set_master"))

    if request.method == "POST":
        entered_key = request.form["master_key"]
        if entered_key == master[0]:
            session["logged_in"] = True
            return redirect(url_for("dashboard"))
        else:
            return render_template("login.html", error="Incorrect Master Key")

    return render_template("login.html")

@app.route("/set_master", methods=["GET", "POST"])
def set_master():
    conn = sqlite3.connect("passwords.db")
    c = conn.cursor()
    c.execute("SELECT * FROM masterkey")
    existing = c.fetchone()

    if existing:
        return redirect(url_for("login"))

    if request.method == "POST":
        key_value = request.form["master_key"]
        c.execute("INSERT INTO masterkey (id, key) VALUES (1, ?)", (key_value,))
        conn.commit()
        conn.close()
        return redirect(url_for("login"))

    conn.close()
    return render_template("set_master.html")

@app.route("/dashboard")
def dashboard():
    if not session.get("logged_in"):
        return redirect(url_for("login"))
    return render_template("dashboard.html")

@app.route("/generate", methods=["GET", "POST"])
def generate():
    password = None
    if request.method == "POST":
        length = int(request.form["length"])
        use_digits = "digits" in request.form
        use_special = "special" in request.form
        use_tamil = "tamil" in request.form
        use_hindi = "hindi" in request.form

        characters = string.ascii_letters

        if use_digits:
            characters += string.digits
        if use_special:
            characters += string.punctuation
        if use_tamil:
            characters += "அஆஇஈஉஊஎஏஐஒஓஔக் சஞடதநபமயரலவழளறன"
        if use_hindi:
            characters += "अआइईउऊएऐओऔकखगघचछजझटठडढतथदधनपफबभमयरलवशषसह"

        password = ''.join(random.choice(characters) for _ in range(length))

    return render_template("index.html", password=password)

@app.route("/vault", methods=["GET", "POST"])
def vault():
    if not session.get("logged_in"):
        return redirect(url_for("login"))

    conn = sqlite3.connect("passwords.db")
    c = conn.cursor()

    if request.method == "POST":
        site = request.form["site"]
        username = request.form["username"]
        pwd = request.form["password"]
        enc_pwd = fernet.encrypt(pwd.encode())
        c.execute("INSERT INTO passwords (site, username, password) VALUES (?, ?, ?)", (site, username, enc_pwd))
        conn.commit()

    c.execute("SELECT id, site, username, password FROM passwords")
    data = c.fetchall()
    conn.close()

    # Decrypt only for display
    passwords = [(i, s, u, fernet.decrypt(p).decode()) for i, s, u, p in data]

    return render_template("vault.html", passwords=passwords)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True, port=5005)
