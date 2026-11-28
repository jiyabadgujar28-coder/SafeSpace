from urllib.parse import urlparse
import os
import re
import sqlite3
from flask import Flask, redirect, render_template, request, session, url_for

app = Flask(__name__)
app.secret_key = os.environ.get(
    "SECRET_KEY", "safespace_anonymous_student_secret_key_2026"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "safespace.db")
IMG_DIR = os.path.join(BASE_DIR, "static", "images")


def ensure_image_dir():
  os.makedirs(IMG_DIR, exist_ok=True)


def init_db():
  conn = sqlite3.connect(DB_PATH)
  c = conn.cursor()
  c.execute("""
        CREATE TABLE IF NOT EXISTS stories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            member_label TEXT NOT NULL,
            scam_type TEXT NOT NULL,
            experience TEXT NOT NULL
        )
    """)
  c.execute("SELECT COUNT(*) FROM stories")
  if c.fetchone()[0] == 0:
    c.execute(
        "INSERT INTO stories (member_label, scam_type, experience) VALUES (?, ?,"
        " ?)",
        (
            "Anonymous",
            "Fake Typing / Job Trap",
            (
                "Asked for a small fee, Registration fee, Delivery fee, taxes"
                " fee, and tell that they return with advanced salary and"
                " blocked me after payment. Never pay upfront for easy work!"
            ),
        ),
    )
  conn.commit()
  conn.close()


def get_all_stories():
  conn = sqlite3.connect(DB_PATH)
  c = conn.cursor()
  c.execute(
      "SELECT id, member_label, scam_type, experience FROM stories ORDER BY id"
      " DESC"
  )
  stories = c.fetchall()
  conn.close()
  return stories


def analyze_link(raw_url: str):
  url = (raw_url or "").strip()
  if not url:
    return None

  target = url if re.match(r"^https?://", url, re.IGNORECASE) else f"http://{url}"
  parsed = urlparse(target)
  host = (parsed.hostname or "").lower()
  full_lower = target.lower()

  risk_flags = []
  if not host or "." not in host:
    risk_flags.append("Invalid or incomplete website address.")
  if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
    risk_flags.append("Uses a raw IP address instead of a real domain.")
  if target.lower().startswith("http://"):
    risk_flags.append("Uses unencrypted HTTP instead of HTTPS.")

  shorteners = {
      "bit.ly",
      "tinyurl.com",
      "t.me",
      "cutt.ly",
      "rb.gy",
      "is.gd",
      "goo.gl",
  }
  if host in shorteners:
    risk_flags.append("Shortened/redirect link—real destination is hidden.")

  suspicious_words = [
      "free-money",
      "easy-cash",
      "typing-job",
      "part-time-pay",
      "claim-prize",
      "kyc-update",
      "verify-upi",
      "bonus-reward",
      "double-money",
      "urgent-refund",
  ]
  matched_words = [w for w in suspicious_words if w in full_lower]
  if matched_words:
    risk_flags.append(
        f"Contains high-risk scam keywords: {', '.join(matched_words)}."
    )

  if len(host) > 32 or host.count("-") >= 3:
    risk_flags.append("Lookalike or overly long domain name.")

  if len(risk_flags) >= 2:
    verdict = "High Scam Risk — Do Not Click or Pay"
    level = "danger"
  elif len(risk_flags) == 1:
    verdict = "Caution — Verify Before Trusting"
    level = "warn"
  else:
    verdict = "No Obvious Scam Pattern Found — Still Stay Alert"
    level = "safe"

  return {
      "input_url": url,
      "host": host or "Unknown",
      "verdict": verdict,
      "level": level,
      "reasons": (
          risk_flags
          if risk_flags
          else [
              "Standard domain structure; avoid sharing OTP, PIN, or upfront"
              " fees."
          ]
      ),
  }


ensure_image_dir()
init_db()


@app.route("/", methods=["GET", "POST"])
def login():
  if request.method == "POST":
    try:
      age = int(request.form.get("age", 0))
    except (ValueError, TypeError):
      age = 0

    if age <= 0 or age > 18:
      return render_template(
          "login.html",
          error=(
              "Sorry, this space is strictly for students aged 18 or below, if"
              " you are adult and entered inside then you are consider as a"
              " nonchalent."
          ),
      )

    session["verified_student"] = True
    session["member_label"] = "Anonymous"
    session["enter_popup"] = "Welcome to SafeSpace! You are not alone."
    return redirect(url_for("home"))

  return render_template("login.html")


@app.route("/safespace", methods=["GET", "POST"])
@app.route("/home", methods=["GET", "POST"])
def home():
  if not session.get("verified_student"):
    return redirect(url_for("login"))

  link_result = None
  if request.method == "POST":
    link_result = analyze_link(request.form.get("check_url", ""))

  popup_message = session.pop("enter_popup", None) or session.pop(
      "popup_message", None
  )

  return render_template(
      "home.html",
      member_label="Anonymous",
      popup_message=popup_message,
      link_result=link_result,
  )


@app.route("/share", methods=["GET", "POST"])
def share_page():
  if not session.get("verified_student"):
    return redirect(url_for("login"))

  if request.method == "POST":
    scam_type = (request.form.get("scam_type") or "Scam Warning").strip()
    experience = (request.form.get("experience") or "").strip()

    if experience:
      clean_experience = re.sub(
          r"\b\d{7,15}\b", "[number hidden for safety]", experience
      )
      conn = sqlite3.connect(DB_PATH)
      c = conn.cursor()
      c.execute(
          "INSERT INTO stories (member_label, scam_type, experience) VALUES (?,"
          " ?, ?)",
          ("Anonymous", scam_type, clean_experience),
      )
      conn.commit()
      conn.close()
      session["popup_message"] = (
          "Your story is live! Thank you for helping peers stay safe."
      )

    return redirect(url_for("share_page"))

  popup_message = session.pop("popup_message", None)
  return render_template(
      "share.html",
      stories=get_all_stories(),
      member_label="Anonymous",
      popup_message=popup_message,
  )


@app.route("/stories")
def stories_page():
  if not session.get("verified_student"):
    return redirect(url_for("login"))

  return render_template(
      "stories.html",
      stories=get_all_stories(),
      member_label="Anonymous",
  )


@app.route("/helpline")
def helpline_page():
  if not session.get("verified_student"):
    return redirect(url_for("login"))

  return render_template("helpline.html", member_label="Anonymous")


@app.route("/logout")
def logout():
  session.clear()
  return redirect(url_for("login"))


if __name__ == "__main__":
  port = int(os.environ.get("PORT", 5000))
  app.run(host="0.0.0.0", port=port, debug=False)