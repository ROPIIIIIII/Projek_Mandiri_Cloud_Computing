"""Aplikasi Web Sistem Informasi Layanan & Jadwal Klinik - Puskesmas Pasawahan.

Dikemas dalam Docker container dengan praktik dasar Security Hardening:
- Password hashing (werkzeug.security)
- Session-based authentication & cookie hardening
- Role-Based Access Control (RBAC) dengan Least Privilege (ADMIN / USER)
- CSRF protection pada seluruh form state-changing
- Secret management murni via environment variables (tanpa hard-code)
- Security logging ke stdout untuk pemantauan insiden
- Parameterized SQLite queries & HTTP security headers
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import secrets
import sqlite3
import sys
from datetime import date, datetime, timedelta
from functools import wraps
from typing import Any, Callable, Optional

from flask import (
    Flask,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_PATH = os.path.join(BASE_DIR, "data", "puskesmas_pasawahan.db")

ALLOWED_POLI = (
    "Poli Umum",
    "Poli Gigi",
    "Poli KIA & KB",
    "Poli Lansia",
    "Poli Gizi",
)
ALLOWED_STATUS = ("Tersedia", "Penuh")
ALLOWED_ROLES = ("ADMIN", "USER")

KODE_JADWAL_PATTERN = re.compile(r"^[A-Z0-9-]{3,20}$")
NO_RM_PATTERN = re.compile(r"^[A-Z0-9-]{4,25}$")
ADMIN_PATH_PREFIXES = ("/admin/", "/jadwal/", "/pasien/")

SEED_JADWAL = (
    (
        "JDW-001",
        "dr. Ahmad Fauzi",
        "Poli Umum",
        "Senin - Kamis",
        "08:00 - 12:00",
        30,
        "Tersedia",
    ),
    (
        "JDW-002",
        "drg. Siti Rahmawati",
        "Poli Gigi",
        "Senin, Rabu, Jumat",
        "08:30 - 12:00",
        15,
        "Tersedia",
    ),
    (
        "JDW-003",
        "Bdn. Ratna Sari, S.Tr.Keb",
        "Poli KIA & KB",
        "Selasa - Jumat",
        "08:00 - 11:30",
        20,
        "Penuh",
    ),
    (
        "JDW-004",
        "dr. Hendra Wijaya",
        "Poli Lansia",
        "Selasa & Kamis",
        "09:00 - 12:00",
        20,
        "Tersedia",
    ),
    (
        "JDW-005",
        "Nadia Putri, S.Gz",
        "Poli Gizi",
        "Rabu & Jumat",
        "08:30 - 11:30",
        12,
        "Tersedia",
    ),
)

SEED_PASIEN = (
    (
        "RM-2026-001",
        "Budi Santoso",
        "Poli Umum",
        "Demam dan batuk sejak 3 hari lalu",
        "2026-12-14",
    ),
    (
        "RM-2026-002",
        "Dewi Lestari",
        "Poli KIA & KB",
        "Pemeriksaan kehamilan rutin trimester II",
        "2026-12-14",
    ),
    (
        "RM-2026-003",
        "H. Suparman",
        "Poli Lansia",
        "Kontrol tekanan darah dan nyeri sendi",
        "2026-12-13",
    ),
)


def _configure_logging() -> logging.Logger:
    """Konfigurasi logger agar seluruh log keamanan dikirim ke stdout."""
    logger = logging.getLogger("puskesmas_pasawahan.security")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


def _sanitize_log(value: Any) -> str:
    """Bersihkan karakter kontrol untuk mencegah log injection (CRLF)."""
    text = str(value) if value is not None else "-"
    cleaned = "".join(ch if ch >= " " and ch != "\x7f" else "_" for ch in text)
    return cleaned[:120]


def _get_client_ip() -> str:
    """Ambil alamat IP klien secara aman."""
    return _sanitize_log(request.remote_addr or "-")


def _require_env(var_name: str) -> str:
    """Ambil environment variable wajib tanpa fallback hard-coded."""
    value = os.environ.get(var_name, "").strip()
    if not value:
        raise RuntimeError(
            f"Environment variable wajib '{var_name}' belum diatur. "
            "Silakan atur melalui flag '-e' pada docker run atau environment sistem "
            "(lihat .env.example)."
        )
    return value


def _get_db_path() -> str:
    """Tentukan lokasi file database SQLite."""
    return os.environ.get("DATABASE_PATH", DEFAULT_DB_PATH).strip() or DEFAULT_DB_PATH


def get_db() -> sqlite3.Connection:
    """Dapatkan koneksi SQLite untuk siklus request saat ini."""
    if "db" not in g:
        db_path = app.config["DATABASE_PATH"]
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        conn = sqlite3.connect(db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def _init_database(db_path: str, logger: logging.Logger) -> None:
    """Inisialisasi skema tabel SQLite dan auto-seeding jika database kosong."""
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('ADMIN', 'USER'))
            );

            CREATE TABLE IF NOT EXISTS jadwal_dokter (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kode_jadwal TEXT UNIQUE NOT NULL,
                nama_dokter TEXT NOT NULL,
                poli TEXT NOT NULL,
                hari_praktik TEXT NOT NULL,
                jam_praktik TEXT NOT NULL,
                kuota_harian INTEGER NOT NULL CHECK (kuota_harian > 0),
                status TEXT NOT NULL CHECK (status IN ('Tersedia', 'Penuh'))
            );

            CREATE TABLE IF NOT EXISTS pasien (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                no_rm TEXT UNIQUE NOT NULL,
                nama_pasien TEXT NOT NULL,
                poli_tujuan TEXT NOT NULL,
                keluhan TEXT NOT NULL,
                tanggal_kunjungan TEXT NOT NULL
            );
            """
        )

        # Auto-seeding akun ADMIN dan USER dari environment variables.
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            admin_username = _require_env("ADMIN_USERNAME")
            admin_password = _require_env("ADMIN_PASSWORD")
            user_username = _require_env("USER_USERNAME")
            user_password = _require_env("USER_PASSWORD")

            if admin_username == user_username:
                raise RuntimeError(
                    "ADMIN_USERNAME dan USER_USERNAME tidak boleh sama."
                )

            conn.executemany(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                [
                    (
                        admin_username,
                        generate_password_hash(admin_password),
                        "ADMIN",
                    ),
                    (
                        user_username,
                        generate_password_hash(user_password),
                        "USER",
                    ),
                ],
            )
            logger.info(
                "SEED_USERS | Berhasil menginisialisasi 2 akun awal (ADMIN dan USER) "
                "dari environment variables."
            )

        # Auto-seeding 5 data dummy jadwal dokter.
        jadwal_count = conn.execute("SELECT COUNT(*) FROM jadwal_dokter").fetchone()[0]
        if jadwal_count == 0:
            conn.executemany(
                """
                INSERT INTO jadwal_dokter
                    (kode_jadwal, nama_dokter, poli, hari_praktik, jam_praktik, kuota_harian, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                SEED_JADWAL,
            )
            logger.info(
                "SEED_JADWAL | Berhasil menambahkan %d data awal jadwal dokter.",
                len(SEED_JADWAL),
            )

        # Auto-seeding 3 data dummy kunjungan pasien.
        pasien_count = conn.execute("SELECT COUNT(*) FROM pasien").fetchone()[0]
        if pasien_count == 0:
            conn.executemany(
                """
                INSERT INTO pasien
                    (no_rm, nama_pasien, poli_tujuan, keluhan, tanggal_kunjungan)
                VALUES (?, ?, ?, ?, ?)
                """,
                SEED_PASIEN,
            )
            logger.info(
                "SEED_PASIEN | Berhasil menambahkan %d data awal kunjungan pasien.",
                len(SEED_PASIEN),
            )

        conn.commit()
    finally:
        conn.close()


def _get_or_create_csrf_token() -> str:
    """Ambil token CSRF dari session atau buat token acak baru."""
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def _is_valid_csrf(submitted_token: str) -> bool:
    """Validasi token CSRF dengan perbandingan waktu-konstan."""
    expected_token = session.get("csrf_token", "")
    if not expected_token or not submitted_token:
        return False
    return hmac.compare_digest(expected_token, submitted_token)


def _validate_jadwal_form(form: Any) -> tuple[dict[str, Any], list[str]]:
    """Validasi input form jadwal dokter di sisi server."""
    errors: list[str] = []
    data: dict[str, Any] = {
        "kode_jadwal": (form.get("kode_jadwal") or "").strip().upper(),
        "nama_dokter": (form.get("nama_dokter") or "").strip(),
        "poli": (form.get("poli") or "").strip(),
        "hari_praktik": (form.get("hari_praktik") or "").strip(),
        "jam_praktik": (form.get("jam_praktik") or "").strip(),
        "kuota_harian": (form.get("kuota_harian") or "").strip(),
        "status": (form.get("status") or "").strip(),
    }

    if not KODE_JADWAL_PATTERN.match(data["kode_jadwal"]):
        errors.append(
            "Kode jadwal wajib berisi 3-20 karakter huruf kapital, angka, atau tanda hubung "
            "(contoh: JDW-006)."
        )
    if not (3 <= len(data["nama_dokter"]) <= 100):
        errors.append("Nama dokter wajib diisi (3-100 karakter).")
    if data["poli"] not in ALLOWED_POLI:
        errors.append("Poli yang dipilih tidak valid.")
    if not (3 <= len(data["hari_praktik"]) <= 60):
        errors.append("Hari praktik wajib diisi (3-60 karakter).")
    if not (3 <= len(data["jam_praktik"]) <= 40):
        errors.append("Jam praktik wajib diisi (3-40 karakter).")

    try:
        kuota_int = int(data["kuota_harian"])
        if not (1 <= kuota_int <= 500):
            raise ValueError("out of range")
        data["kuota_harian_int"] = kuota_int
    except ValueError:
        errors.append("Kuota harian wajib berupa angka bulat antara 1 sampai 500.")
        data["kuota_harian_int"] = 0

    if data["status"] not in ALLOWED_STATUS:
        errors.append("Status jadwal harus 'Tersedia' atau 'Penuh'.")

    return data, errors


def _validate_pasien_form(form: Any) -> tuple[dict[str, Any], list[str]]:
    """Validasi input form kunjungan pasien di sisi server."""
    errors: list[str] = []
    data: dict[str, Any] = {
        "no_rm": (form.get("no_rm") or "").strip().upper(),
        "nama_pasien": (form.get("nama_pasien") or "").strip(),
        "poli_tujuan": (form.get("poli_tujuan") or "").strip(),
        "keluhan": (form.get("keluhan") or "").strip(),
        "tanggal_kunjungan": (form.get("tanggal_kunjungan") or "").strip(),
    }

    if not NO_RM_PATTERN.match(data["no_rm"]):
        errors.append(
            "Nomor Rekam Medis wajib berisi 4-25 karakter huruf kapital, angka, atau tanda hubung "
            "(contoh: RM-2026-004)."
        )
    if not (2 <= len(data["nama_pasien"]) <= 100):
        errors.append("Nama pasien wajib diisi (2-100 karakter).")
    if data["poli_tujuan"] not in ALLOWED_POLI:
        errors.append("Poli tujuan yang dipilih tidak valid.")
    if not (3 <= len(data["keluhan"]) <= 300):
        errors.append("Keluhan wajib diisi (3-300 karakter).")

    try:
        datetime.strptime(data["tanggal_kunjungan"], "%Y-%m-%d")
    except ValueError:
        errors.append("Tanggal kunjungan wajib menggunakan format YYYY-MM-DD yang valid.")

    return data, errors


def create_app() -> Flask:
    """Factory aplikasi Flask dengan konfigurasi keamanan lengkap."""
    application = Flask(__name__)
    security_logger = _configure_logging()

    # Secret Key wajib berasal dari environment variable (tanpa nilai hard-code).
    application.config["SECRET_KEY"] = _require_env("FLASK_SECRET_KEY")
    application.config["DATABASE_PATH"] = _get_db_path()
    application.config["SESSION_COOKIE_HTTPONLY"] = True
    application.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    application.config["SESSION_COOKIE_SECURE"] = (
        os.environ.get("SESSION_COOKIE_SECURE", "false").strip().lower() == "true"
    )
    application.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=2)
    application.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB

    _init_database(application.config["DATABASE_PATH"], security_logger)
    application.logger.handlers = security_logger.handlers
    application.logger.setLevel(logging.INFO)
    application.logger.propagate = False

    def _log_access_denied(reason: str = "RBAC_FORBIDDEN") -> None:
        security_logger.warning(
            "ACCESS_DENIED_403 | reason=%s | user=%s | role=%s | method=%s | endpoint=%s | ip=%s",
            _sanitize_log(reason),
            _sanitize_log(session.get("username", "anonymous")),
            _sanitize_log(session.get("role", "NONE")),
            _sanitize_log(request.method),
            _sanitize_log(request.path),
            _get_client_ip(),
        )

    def _render_forbidden(message: Optional[str] = None):
        return (
            render_template(
                "error_403.html",
                requested_path=request.path,
                error_message=message,
            ),
            403,
        )

    def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
        """Decorator untuk memastikan pengguna sudah terautentikasi."""

        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if (
                "user_id" not in session
                or "username" not in session
                or session.get("role") not in ALLOWED_ROLES
            ):
                security_logger.warning(
                    "UNAUTHENTICATED_ACCESS | method=%s | endpoint=%s | ip=%s",
                    _sanitize_log(request.method),
                    _sanitize_log(request.path),
                    _get_client_ip(),
                )
                flash("Silakan login terlebih dahulu untuk mengakses halaman ini.", "warning")
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def admin_required(view: Callable[..., Any]) -> Callable[..., Any]:
        """Decorator RBAC untuk membatasi akses hanya bagi role ADMIN."""

        @wraps(view)
        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if (
                "user_id" not in session
                or "username" not in session
                or session.get("role") not in ALLOWED_ROLES
            ):
                security_logger.warning(
                    "UNAUTHENTICATED_ACCESS | method=%s | endpoint=%s | ip=%s",
                    _sanitize_log(request.method),
                    _sanitize_log(request.path),
                    _get_client_ip(),
                )
                flash("Silakan login terlebih dahulu untuk mengakses halaman ini.", "warning")
                return redirect(url_for("login"))

            if session.get("role") != "ADMIN":
                _log_access_denied("USER_ROLE_RESTRICTED")
                return _render_forbidden()

            return view(*args, **kwargs)

        return wrapped

    @application.context_processor
    def inject_globals() -> dict[str, Any]:
        return {
            "csrf_token": _get_or_create_csrf_token,
            "allowed_poli": ALLOWED_POLI,
            "allowed_status": ALLOWED_STATUS,
            "current_username": session.get("username"),
            "current_role": session.get("role"),
            "today_iso": date.today().isoformat(),
        }

    @application.teardown_appcontext
    def close_db(_exc: Optional[BaseException]) -> None:
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    @application.before_request
    def enforce_rbac_and_csrf():
        # Defense-in-depth: tolak setiap request role USER ke path /admin, /jadwal/*, /pasien/*
        # (termasuk GET langsung ke URL route POST seperti /jadwal/hapus/1) dengan 403.
        if (
            "user_id" in session
            and session.get("role") != "ADMIN"
            and (
                request.path == "/admin"
                or any(request.path.startswith(prefix) for prefix in ADMIN_PATH_PREFIXES)
            )
        ):
            _log_access_denied("DIRECT_RESTRICTED_PATH")
            return _render_forbidden()

        # Validasi CSRF pada seluruh request POST.
        if request.method == "POST":
            submitted = request.form.get("csrf_token", "")
            if not _is_valid_csrf(submitted):
                _log_access_denied("CSRF_TOKEN_INVALID")
                return _render_forbidden(
                    "Permintaan ditolak karena token keamanan formulir (CSRF) tidak valid atau kedaluwarsa. "
                    "Silakan muat ulang halaman dan coba kembali."
                )
        return None

    @application.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "script-src 'self' https://cdn.jsdelivr.net; "
            "font-src 'self' https://cdn.jsdelivr.net data:; "
            "img-src 'self' data:; "
            "base-uri 'self'; "
            "frame-ancestors 'none'; "
            "form-action 'self'"
        )
        if request.path.startswith(("/admin", "/dashboard", "/jadwal/", "/pasien/")):
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
        return response

    @application.errorhandler(403)
    def handle_403(_error):
        return _render_forbidden()

    @application.errorhandler(404)
    def handle_404(_error):
        return (
            """<!doctype html>
<html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>404 - Halaman Tidak Ditemukan | Puskesmas Pasawahan</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body class="bg-light d-flex align-items-center min-vh-100">
<div class="container text-center py-5">
  <h1 class="display-3 fw-bold text-success">404</h1>
  <h2 class="h4 mb-3">Halaman Tidak Ditemukan</h2>
  <p class="text-muted mb-4">Alamat yang Anda tuju tidak tersedia di Sistem Informasi Klinik Puskesmas Pasawahan.</p>
  <a href="/dashboard" class="btn btn-success px-4">Kembali ke Dashboard</a>
</div></body></html>""",
            404,
        )

    @application.errorhandler(500)
    def handle_500(_error):
        security_logger.error(
            "INTERNAL_SERVER_ERROR | endpoint=%s | ip=%s",
            _sanitize_log(request.path),
            _get_client_ip(),
        )
        return (
            """<!doctype html>
<html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>500 - Kesalahan Server | Puskesmas Pasawahan</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
</head><body class="bg-light d-flex align-items-center min-vh-100">
<div class="container text-center py-5">
  <h1 class="display-3 fw-bold text-danger">500</h1>
  <h2 class="h4 mb-3">Terjadi Kesalahan Internal</h2>
  <p class="text-muted mb-4">Sistem mengalami gangguan sementara. Silakan coba beberapa saat lagi.</p>
  <a href="/dashboard" class="btn btn-success px-4">Kembali ke Dashboard</a>
</div></body></html>""",
            500,
        )

    @application.route("/health", methods=["GET"])
    def health():
        """Endpoint ringan untuk pemeriksaan kesehatan container."""
        return {"status": "ok"}, 200

    @application.route("/", methods=["GET"])
    def index():
        if "user_id" in session and session.get("role") in ALLOWED_ROLES:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @application.route("/login", methods=["GET", "POST"])
    def login():
        if "user_id" in session and session.get("role") in ALLOWED_ROLES:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""

            if not username or not password:
                security_logger.warning(
                    "LOGIN_FAILED | user=%s | reason=EMPTY_CREDENTIALS | endpoint=%s | ip=%s",
                    _sanitize_log(username),
                    _sanitize_log(request.path),
                    _get_client_ip(),
                )
                flash("Username dan password wajib diisi.", "danger")
                return render_template("login.html", entered_username=username), 401

            conn = get_db()
            user = conn.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if user is None or not check_password_hash(user["password_hash"], password):
                security_logger.warning(
                    "LOGIN_FAILED | user=%s | reason=INVALID_CREDENTIALS | endpoint=%s | ip=%s",
                    _sanitize_log(username),
                    _sanitize_log(request.path),
                    _get_client_ip(),
                )
                flash(
                    "Username atau password salah. Silakan periksa kembali kredensial Anda.",
                    "danger",
                )
                return render_template("login.html", entered_username=username), 401

            # Bersihkan session lama untuk mencegah session fixation.
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["csrf_token"] = secrets.token_hex(32)

            security_logger.info(
                "LOGIN_SUCCESS | user=%s | role=%s | endpoint=%s | ip=%s",
                _sanitize_log(user["username"]),
                _sanitize_log(user["role"]),
                _sanitize_log(request.path),
                _get_client_ip(),
            )
            flash(f"Selamat datang, {user['username']}!", "success")
            return redirect(url_for("dashboard"))

        return render_template("login.html", entered_username="")

    @application.route("/logout", methods=["POST"])
    @login_required
    def logout():
        username = session.get("username", "unknown")
        role = session.get("role", "NONE")
        session.clear()
        security_logger.info(
            "LOGOUT | user=%s | role=%s | endpoint=%s | ip=%s",
            _sanitize_log(username),
            _sanitize_log(role),
            _sanitize_log(request.path),
            _get_client_ip(),
        )
        flash("Anda telah berhasil keluar dari sistem.", "info")
        return redirect(url_for("login"))

    @application.route("/dashboard", methods=["GET"])
    @login_required
    def dashboard():
        conn = get_db()
        search_query = (request.args.get("q") or "").strip()
        selected_poli = (request.args.get("poli") or "").strip()

        summary = conn.execute(
            """
            SELECT
                COUNT(DISTINCT poli) AS total_poli,
                COUNT(*) AS total_dokter,
                COALESCE(SUM(kuota_harian), 0) AS total_kuota,
                COALESCE(SUM(CASE WHEN status = 'Tersedia' THEN 1 ELSE 0 END), 0) AS total_tersedia
            FROM jadwal_dokter
            """
        ).fetchone()

        clauses: list[str] = []
        params: list[Any] = []
        if selected_poli in ALLOWED_POLI:
            clauses.append("poli = ?")
            params.append(selected_poli)
        else:
            selected_poli = ""

        if search_query:
            like_pattern = f"%{search_query}%"
            clauses.append("(nama_dokter LIKE ? OR kode_jadwal LIKE ? OR poli LIKE ?)")
            params.extend([like_pattern, like_pattern, like_pattern])

        sql = (
            "SELECT id, kode_jadwal, nama_dokter, poli, hari_praktik, jam_praktik, "
            "kuota_harian, status FROM jadwal_dokter"
        )
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY kode_jadwal ASC"

        jadwal_list = conn.execute(sql, params).fetchall()

        return render_template(
            "dashboard.html",
            summary=summary,
            jadwal_list=jadwal_list,
            search_query=search_query,
            selected_poli=selected_poli,
        )

    @application.route("/admin", methods=["GET"])
    @login_required
    @admin_required
    def admin_panel():
        conn = get_db()
        summary = conn.execute(
            """
            SELECT
                COUNT(DISTINCT poli) AS total_poli,
                COUNT(*) AS total_dokter,
                COALESCE(SUM(kuota_harian), 0) AS total_kuota
            FROM jadwal_dokter
            """
        ).fetchone()
        total_pasien = conn.execute("SELECT COUNT(*) FROM pasien").fetchone()[0]

        jadwal_list = conn.execute(
            """
            SELECT id, kode_jadwal, nama_dokter, poli, hari_praktik, jam_praktik,
                   kuota_harian, status
            FROM jadwal_dokter
            ORDER BY kode_jadwal ASC
            """
        ).fetchall()

        pasien_list = conn.execute(
            """
            SELECT id, no_rm, nama_pasien, poli_tujuan, keluhan, tanggal_kunjungan
            FROM pasien
            ORDER BY tanggal_kunjungan DESC, id DESC
            """
        ).fetchall()

        return render_template(
            "admin.html",
            summary=summary,
            total_pasien=total_pasien,
            jadwal_list=jadwal_list,
            pasien_list=pasien_list,
        )

    @application.route("/jadwal/tambah", methods=["GET", "POST"])
    @login_required
    @admin_required
    def jadwal_tambah():
        if request.method == "POST":
            data, errors = _validate_jadwal_form(request.form)
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "form_jadwal.html", mode="tambah", form_data=data, jadwal_id=None
                ), 400

            conn = get_db()
            try:
                conn.execute(
                    """
                    INSERT INTO jadwal_dokter
                        (kode_jadwal, nama_dokter, poli, hari_praktik, jam_praktik, kuota_harian, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        data["kode_jadwal"],
                        data["nama_dokter"],
                        data["poli"],
                        data["hari_praktik"],
                        data["jam_praktik"],
                        data["kuota_harian_int"],
                        data["status"],
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                flash(
                    f"Kode jadwal '{data['kode_jadwal']}' sudah digunakan. Gunakan kode lain.",
                    "danger",
                )
                return render_template(
                    "form_jadwal.html", mode="tambah", form_data=data, jadwal_id=None
                ), 409

            security_logger.info(
                "ADMIN_ACTION | action=CREATE_JADWAL | kode=%s | user=%s | ip=%s",
                _sanitize_log(data["kode_jadwal"]),
                _sanitize_log(session.get("username")),
                _get_client_ip(),
            )
            flash(f"Jadwal {data['kode_jadwal']} berhasil ditambahkan.", "success")
            return redirect(url_for("admin_panel"))

        empty_data = {
            "kode_jadwal": "",
            "nama_dokter": "",
            "poli": ALLOWED_POLI[0],
            "hari_praktik": "",
            "jam_praktik": "",
            "kuota_harian": "20",
            "status": "Tersedia",
        }
        return render_template(
            "form_jadwal.html", mode="tambah", form_data=empty_data, jadwal_id=None
        )

    @application.route("/jadwal/edit/<int:jadwal_id>", methods=["GET", "POST"])
    @login_required
    @admin_required
    def jadwal_edit(jadwal_id: int):
        conn = get_db()
        existing = conn.execute(
            """
            SELECT id, kode_jadwal, nama_dokter, poli, hari_praktik, jam_praktik,
                   kuota_harian, status
            FROM jadwal_dokter
            WHERE id = ?
            """,
            (jadwal_id,),
        ).fetchone()
        if existing is None:
            return handle_404(None)

        if request.method == "POST":
            data, errors = _validate_jadwal_form(request.form)
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template(
                    "form_jadwal.html", mode="edit", form_data=data, jadwal_id=jadwal_id
                ), 400

            try:
                conn.execute(
                    """
                    UPDATE jadwal_dokter
                    SET kode_jadwal = ?, nama_dokter = ?, poli = ?, hari_praktik = ?,
                        jam_praktik = ?, kuota_harian = ?, status = ?
                    WHERE id = ?
                    """,
                    (
                        data["kode_jadwal"],
                        data["nama_dokter"],
                        data["poli"],
                        data["hari_praktik"],
                        data["jam_praktik"],
                        data["kuota_harian_int"],
                        data["status"],
                        jadwal_id,
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                flash(
                    f"Kode jadwal '{data['kode_jadwal']}' sudah digunakan oleh jadwal lain.",
                    "danger",
                )
                return render_template(
                    "form_jadwal.html", mode="edit", form_data=data, jadwal_id=jadwal_id
                ), 409

            security_logger.info(
                "ADMIN_ACTION | action=UPDATE_JADWAL | id=%d | kode=%s | user=%s | ip=%s",
                jadwal_id,
                _sanitize_log(data["kode_jadwal"]),
                _sanitize_log(session.get("username")),
                _get_client_ip(),
            )
            flash(f"Jadwal {data['kode_jadwal']} berhasil diperbarui.", "success")
            return redirect(url_for("admin_panel"))

        form_data = {
            "kode_jadwal": existing["kode_jadwal"],
            "nama_dokter": existing["nama_dokter"],
            "poli": existing["poli"],
            "hari_praktik": existing["hari_praktik"],
            "jam_praktik": existing["jam_praktik"],
            "kuota_harian": str(existing["kuota_harian"]),
            "status": existing["status"],
        }
        return render_template(
            "form_jadwal.html", mode="edit", form_data=form_data, jadwal_id=jadwal_id
        )

    @application.route("/jadwal/hapus/<int:jadwal_id>", methods=["POST"])
    @login_required
    @admin_required
    def jadwal_hapus(jadwal_id: int):
        conn = get_db()
        existing = conn.execute(
            "SELECT id, kode_jadwal FROM jadwal_dokter WHERE id = ?",
            (jadwal_id,),
        ).fetchone()
        if existing is None:
            flash("Data jadwal dokter tidak ditemukan.", "warning")
            return redirect(url_for("admin_panel"))

        conn.execute("DELETE FROM jadwal_dokter WHERE id = ?", (jadwal_id,))
        conn.commit()

        security_logger.info(
            "ADMIN_ACTION | action=DELETE_JADWAL | id=%d | kode=%s | user=%s | ip=%s",
            jadwal_id,
            _sanitize_log(existing["kode_jadwal"]),
            _sanitize_log(session.get("username")),
            _get_client_ip(),
        )
        flash(f"Jadwal {existing['kode_jadwal']} berhasil dihapus.", "success")
        return redirect(url_for("admin_panel"))

    @application.route("/pasien/tambah", methods=["GET", "POST"])
    @login_required
    @admin_required
    def pasien_tambah():
        if request.method == "POST":
            data, errors = _validate_pasien_form(request.form)
            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("form_pasien.html", form_data=data), 400

            conn = get_db()
            try:
                conn.execute(
                    """
                    INSERT INTO pasien
                        (no_rm, nama_pasien, poli_tujuan, keluhan, tanggal_kunjungan)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        data["no_rm"],
                        data["nama_pasien"],
                        data["poli_tujuan"],
                        data["keluhan"],
                        data["tanggal_kunjungan"],
                    ),
                )
                conn.commit()
            except sqlite3.IntegrityError:
                flash(
                    f"Nomor Rekam Medis '{data['no_rm']}' sudah terdaftar. Gunakan nomor lain.",
                    "danger",
                )
                return render_template("form_pasien.html", form_data=data), 409

            # Tidak mencatat detail keluhan medis sensitif ke dalam log aplikasi.
            security_logger.info(
                "ADMIN_ACTION | action=CREATE_PASIEN | no_rm=%s | user=%s | ip=%s",
                _sanitize_log(data["no_rm"]),
                _sanitize_log(session.get("username")),
                _get_client_ip(),
            )
            flash(f"Data kunjungan pasien {data['no_rm']} berhasil ditambahkan.", "success")
            return redirect(url_for("admin_panel"))

        empty_data = {
            "no_rm": "",
            "nama_pasien": "",
            "poli_tujuan": ALLOWED_POLI[0],
            "keluhan": "",
            "tanggal_kunjungan": date.today().isoformat(),
        }
        return render_template("form_pasien.html", form_data=empty_data)

    @application.route("/pasien/hapus/<int:pasien_id>", methods=["POST"])
    @login_required
    @admin_required
    def pasien_hapus(pasien_id: int):
        conn = get_db()
        existing = conn.execute(
            "SELECT id, no_rm FROM pasien WHERE id = ?",
            (pasien_id,),
        ).fetchone()
        if existing is None:
            flash("Data kunjungan pasien tidak ditemukan.", "warning")
            return redirect(url_for("admin_panel"))

        conn.execute("DELETE FROM pasien WHERE id = ?", (pasien_id,))
        conn.commit()

        security_logger.info(
            "ADMIN_ACTION | action=DELETE_PASIEN | id=%d | no_rm=%s | user=%s | ip=%s",
            pasien_id,
            _sanitize_log(existing["no_rm"]),
            _sanitize_log(session.get("username")),
            _get_client_ip(),
        )
        flash(f"Data kunjungan pasien {existing['no_rm']} berhasil dihapus.", "success")
        return redirect(url_for("admin_panel"))

    return application


app = create_app()


if __name__ == "__main__":
    listen_port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=listen_port, debug=False)
