import os
import re
import sqlite3
import secrets
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, flash, redirect, render_template, request, session, url_for
from atm import ATMClient
from bank import BankServer

BASE_DIR = Path(__file__).resolve().parent
DATABASE_PATH = os.environ.get("DATABASE_PATH", str(BASE_DIR / "secureatm.db"))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-only-change-this-secret")
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "0") == "1"


def get_db():
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    Path(DATABASE_PATH).parent.mkdir(parents=True, exist_ok=True)
    with get_db() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS account (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            pin TEXT NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event TEXT NOT NULL,
            result TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        db.execute("INSERT OR IGNORE INTO account (id, pin) VALUES (1, '1234')")


def current_pin():
    with get_db() as db:
        row = db.execute("SELECT pin FROM account WHERE id=1").fetchone()
        return row["pin"]


def save_pin(pin):
    with get_db() as db:
        db.execute("UPDATE account SET pin=? WHERE id=1", (pin,))


def log_event(event, result):
    with get_db() as db:
        db.execute(
            "INSERT INTO events(event, result, created_at) VALUES (?, ?, ?)",
            (event, result, datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


@app.before_request
def prepare_csrf():
    csrf_token()


@app.context_processor
def inject_globals():
    return {"csrf_token": csrf_token}


def run_secure_pin_change(old_pin, new_pin):
    """Run the original ATM->Bank crypto demonstration for one web request."""
    bank = BankServer(user_pin=current_pin())
    atm = ATMClient(bank)
    atm.start_handshake()
    verified = atm.respond_to_challenge()
    if not verified:
        log_event("ATM challenge authentication", "REJECTED")
        return False, "Bank could not verify the ATM challenge."
    response = atm.send_pin_change(old_pin, new_pin)
    if response == "SUCCESS: PIN changed":
        save_pin(bank.user_pin)
        log_event("Encrypted PIN change", "SUCCESS")
        return True, response
    log_event("Encrypted PIN change", "REJECTED")
    return False, response


@app.get("/")
def index():
    with get_db() as db:
        events = db.execute(
            "SELECT event, result, created_at FROM events ORDER BY id DESC LIMIT 6"
        ).fetchall()
    return render_template("index.html", events=events)


@app.post("/change-pin")
def change_pin():
    supplied_token = request.form.get("_csrf", "")
    if not secrets.compare_digest(supplied_token, session.get("_csrf", "")):
        flash("Your form session expired. Please try again.", "error")
        return redirect(url_for("index"))

    old_pin = request.form.get("old_pin", "").strip()
    new_pin = request.form.get("new_pin", "").strip()
    confirm_pin = request.form.get("confirm_pin", "").strip()

    if not all(re.fullmatch(r"\d{4,6}", pin) for pin in (old_pin, new_pin, confirm_pin)):
        flash("PINs must contain 4 to 6 digits.", "error")
        return redirect(url_for("index"))
    if new_pin == old_pin:
        flash("Choose a new PIN different from your current PIN.", "error")
        return redirect(url_for("index"))
    if new_pin != confirm_pin:
        flash("New PIN and confirmation do not match.", "error")
        return redirect(url_for("index"))

    success, message = run_secure_pin_change(old_pin, new_pin)
    flash(message, "success" if success else "error")
    return redirect(url_for("index"))


@app.get("/health")
def health():
    return {"status": "ok", "service": "SecureATM"}, 200


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)
