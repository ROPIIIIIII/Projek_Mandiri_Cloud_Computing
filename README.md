# Sistem Informasi Layanan & Jadwal Klinik — Puskesmas Pasawahan

Aplikasi web berbasis **Python (Flask)** dan **SQLite** yang dikemas dalam **Docker Container** dengan penerapan standar keamanan dasar (*Security Hardening*) untuk tugas mata kuliah **Secure Containerized Application**.

---

## 1. Deskripsi Aplikasi & Struktur Container

Aplikasi ini membantu mengelola informasi layanan dan jadwal praktik dokter di **Puskesmas Pasawahan** serta pencatatan data kunjungan pasien (data medis sensitif) dengan pemisahan hak akses berbasis peran (*Role-Based Access Control* / RBAC):

- **Role `ADMIN` (Petugas Loket / Admin Puskesmas)**
  - Akses penuh ke `/dashboard` dan `/admin`.
  - Dapat menambah, mengubah, dan menghapus **Jadwal Praktik Dokter**.
  - Dapat melihat, menambah, dan menghapus **Data Kunjungan Pasien** (data sensitif medis).
- **Role `USER` (Staf Umum / Pengunjung)**
  - Hanya memiliki akses *read-only* pada `/dashboard` untuk melihat ringkasan layanan dan jadwal dokter.
  - Seluruh tombol Tambah, Edit, Hapus, serta menu `/admin` disembunyikan.
  - Akses langsung ke `/admin`, `/jadwal/...`, atau `/pasien/...` ditolak dengan HTTP **403 Forbidden** (`403 - ACCESS DENIED`).

### Praktik *Security Hardening* yang Diterapkan

| Lapisan Keamanan | Implementasi |
| --- | --- |
| **Password Hashing** | Menggunakan `werkzeug.security` (`generate_password_hash` dan `check_password_hash`), tidak pernah menyimpan password dalam bentuk *plaintext*. |
| **RBAC & Least Privilege** | Decorator `@login_required` dan `@admin_required`, ditambah proteksi `before_request` untuk menolak akses langsung `USER` ke endpoint admin/CRUD dengan status `403`. |
| **Secret Management** | Seluruh nilai sensitif (`FLASK_SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `USER_USERNAME`, `USER_PASSWORD`) dibaca murni melalui `os.environ.get()` tanpa nilai *hard-code*. |
| **Session & CSRF Protection** | Cookie `HttpOnly`, `SameSite=Lax`, rotasi sesi saat login, serta token CSRF berbasis `secrets.token_hex(32)` + `hmac.compare_digest` pada seluruh form `POST`. |
| **SQL Injection Prevention** | Seluruh query SQLite menggunakan *parameterized queries* (`?`). |
| **Security Headers** | Menambahkan `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, dan `Cache-Control: no-store` pada halaman privat. |
| **Monitoring & Logging** | Modul `logging` Python menulis kejadian `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`, `ACCESS_DENIED_403`, dan `ADMIN_ACTION` ke `stdout` (tanpa mencatat password maupun keluhan pasien sensitif). |
| **Container Hardening** | Base image minimal `python:3.11-slim`, berjalan sebagai non-root user `appuser`, direktori `/app/data` dimiliki oleh `appuser`, `debug=False`, `HEALTHCHECK`, serta `.dockerignore` mengecualikan `.env`, `*.db`, dan `data/`. |

### Struktur Proyek

```text
puskesmas-pasawahan/
├── app.py                  # Aplikasi utama Flask, DB init/seeding, RBAC, logging
├── requirements.txt        # Dependensi Python (Flask, Werkzeug)
├── Dockerfile              # Definisi image container minimal & non-root
├── .dockerignore           # Mengecualikan .env, *.db, data/, cache, git, IDE
├── .gitignore              # Mengecualikan file rahasia dan runtime dari Git
├── .env.example            # Template environment variables (tanpa kredensial asli)
├── README.md               # Dokumentasi & panduan pengujian keamanan
└── templates/
    ├── base.html           # Layout utama Bootstrap 5 tema hijau-tosca Puskesmas
    ├── login.html          # Halaman autentikasi pengguna
    ├── dashboard.html      # Ringkasan layanan & tabel jadwal dokter
    ├── admin.html          # Panel Admin (jadwal dokter & data sensitif pasien)
    ├── form_jadwal.html    # Form tambah / edit jadwal dokter
    ├── form_pasien.html    # Form tambah kunjungan pasien
    └── error_403.html      # Halaman penolakan akses 403 - ACCESS DENIED
```

### Struktur Container

- **Base Image**: `python:3.11-slim`
- **Working Directory**: `/app`
- **Database Path**: `/app/data/puskesmas_pasawahan.db` (otomatis dibuat dan di-*seed* saat container pertama kali berjalan dengan database kosong)
- **User Runtime**: `appuser` (non-root, pemilik `/app` dan `/app/data`)
- **Exposed Port**: `5000` (`host="0.0.0.0"`, `debug=False`)
- **Output Log**: `stdout` (`PYTHONUNBUFFERED=1`) agar langsung terbaca melalui `docker logs`

---

## 2. Konfigurasi & Menjalankan Container dengan Docker

Pastikan Anda berada di dalam direktori `puskesmas-pasawahan/`:

```bash
cd puskesmas-pasawahan
```

### Langkah 1: Build Docker Image

```bash
docker build -t puskesmas-pasawahan .
```

### Langkah 2: Siapkan Environment Variables

Jangan menaruh kredensial asli di source code maupun di repository. Buat `FLASK_SECRET_KEY` acak dengan perintah:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

### Langkah 3: Jalankan Container dengan Flag `-e`

Ganti seluruh placeholder di bawah ini dengan nilai rahasia Anda sendiri.

**Linux / macOS / Git Bash:**

```bash
docker run -d \
  --name puskesmas-app \
  -p 5000:5000 \
  -e FLASK_SECRET_KEY="<isi_secret_key_acak_minimal_32_byte>" \
  -e ADMIN_USERNAME="<username_admin>" \
  -e ADMIN_PASSWORD="<password_admin_kuat>" \
  -e USER_USERNAME="<username_user>" \
  -e USER_PASSWORD="<password_user_kuat>" \
  puskesmas-pasawahan
```

**Windows PowerShell:**

```powershell
docker run -d `
  --name puskesmas-app `
  -p 5000:5000 `
  -e FLASK_SECRET_KEY="<isi_secret_key_acak_minimal_32_byte>" `
  -e ADMIN_USERNAME="<username_admin>" `
  -e ADMIN_PASSWORD="<password_admin_kuat>" `
  -e USER_USERNAME="<username_user>" `
  -e USER_PASSWORD="<password_user_kuat>" `
  puskesmas-pasawahan
```

> **Catatan Opsional (Persistensi Data):** Jika ingin data SQLite tetap tersimpan saat container dihapus dan dibuat ulang, tambahkan volume `-v puskesmas_data:/app/data`.

> **Catatan Opsional (File `.env`):** Anda juga dapat menyalin `.env.example` menjadi `.env`, mengisi nilainya, lalu menjalankan container dengan flag `--env-file .env`. File `.env` sudah dikecualikan dari Git (`.gitignore`) dan Docker build context (`.dockerignore`).

> **Catatan HTTPS Produksi:** Jika aplikasi dijalankan di belakang reverse proxy HTTPS/TLS, set `-e SESSION_COOKIE_SECURE=true`.

Setelah container berjalan, buka browser di:

```text
http://localhost:5000
```

---

## 3. Data Awal Otomatis (*Auto-Seeding*)

Saat aplikasi pertama kali dijalankan dan tabel SQLite masih kosong:

1. **2 akun pengguna** dibuat otomatis dari environment variables (`ADMIN_USERNAME`/`ADMIN_PASSWORD` dengan role `ADMIN`, serta `USER_USERNAME`/`USER_PASSWORD` dengan role `USER`). Password disimpan sebagai hash.
2. **5 data dummy Jadwal Dokter**: `JDW-001` s.d. `JDW-005` mencakup **Poli Umum**, **Poli Gigi**, **Poli KIA & KB**, **Poli Lansia**, dan **Poli Gizi**.
3. **3 data dummy Kunjungan Pasien**: `RM-2026-001` s.d. `RM-2026-003`.

---

## 4. Panduan 5 Skenario Pengujian Keamanan

Jalankan skenario berikut dan ambil tangkapan layar (*screenshot*) sebagai bukti pengujian tugas kuliah.

### Skenario 1: Login Valid (`ADMIN` dan `USER`)

1. Buka `http://localhost:5000/login`.
2. Masuk menggunakan kredensial `ADMIN` yang Anda set pada `docker run`.
   - **Hasil yang diharapkan**: Berhasil masuk ke `/dashboard`, navbar menampilkan username dan badge **`ADMIN`**, serta menu **Panel Admin** dan tombol **Tambah/Edit/Hapus** terlihat. Buka `/admin` untuk memastikan tabel manajemen jadwal dokter dan **Data Kunjungan Pasien** tampil.
3. Klik **Keluar**, lalu masuk kembali menggunakan kredensial `USER`.
   - **Hasil yang diharapkan**: Berhasil masuk ke `/dashboard`, navbar menampilkan username dan badge **`USER`**, mode akses tertulis *Read-Only (USER)*, dan seluruh menu `/admin` serta tombol Tambah/Edit/Hapus tidak ditampilkan.
4. Periksa log keamanan di terminal:
   ```bash
   docker logs puskesmas-app
   ```
   Pastikan muncul entri `LOGIN_SUCCESS` beserta username dan role.

### Skenario 2: Login Gagal (Password Salah)

1. Pada halaman `/login`, masukkan username yang valid dengan password yang salah, lalu klik **Masuk ke Dashboard**.
   - **Hasil yang diharapkan**: Akses ditolak dengan status HTTP `401` dan tampil pesan error jelas: *"Username atau password salah. Silakan periksa kembali kredensial Anda."*
2. Cek log keamanan container:
   ```bash
   docker logs puskesmas-app
   ```
   Pastikan tercatat entri `LOGIN_FAILED | user=<username> | reason=INVALID_CREDENTIALS | endpoint=/login`.

### Skenario 3: Pengujian RBAC (`USER` Mengakses `/admin` → `ACCESS DENIED`)

1. Pastikan Anda sedang login sebagai akun ber-role **`USER`**.
2. Ubah URL browser secara langsung ke:
   - `http://localhost:5000/admin`
   - `http://localhost:5000/jadwal/tambah`
   - `http://localhost:5000/jadwal/edit/1`
   - `http://localhost:5000/jadwal/hapus/1`
   - `http://localhost:5000/pasien/tambah`
   - **Hasil yang diharapkan**: Seluruh percobaan ditolak dengan status HTTP **`403 Forbidden`** dan menampilkan halaman error dengan teks besar **`403 - ACCESS DENIED`**.
3. Periksa log keamanan container:
   ```bash
   docker logs puskesmas-app
   ```
   Pastikan tercatat entri `ACCESS_DENIED_403` beserta username, role `USER`, method, dan endpoint yang dicoba.

### Skenario 4: Verifikasi Tidak Ada Kredensial yang Di-hardcode di Source Code

Periksa seluruh file kode agar memastikan tidak ada nilai password atau `SECRET_KEY` yang ditulis langsung (*hard-code*), melainkan hanya dibaca melalui `os.environ.get()`.

**Windows PowerShell:**

```powershell
Select-String -Path ".\app.py" -Pattern "os\.environ\.get|SECRET_KEY|PASSWORD"
```

**Linux / macOS / Git Bash:**

```bash
grep -nE "os\.environ\.get|SECRET_KEY|PASSWORD" app.py
```

**Hasil yang diharapkan**: Seluruh pengambilan `FLASK_SECRET_KEY`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`, `USER_USERNAME`, dan `USER_PASSWORD` dilakukan melalui fungsi `_require_env()` yang memanggil `os.environ.get(...)` tanpa nilai default berupa kredensial.

### Skenario 5: Verifikasi Container Berjalan sebagai Non-Root User

Jalankan perintah berikut pada container yang sedang aktif:

```bash
docker exec puskesmas-app whoami
```

Anda juga dapat memeriksa UID/GID dan kepemilikan direktori database:

```bash
docker exec puskesmas-app id
docker exec puskesmas-app ls -la /app/data
```

**Hasil yang diharapkan**:
- `whoami` menampilkan `appuser` (**bukan** `root`).
- Direktori `/app/data` dan file `puskesmas_pasawahan.db` dimiliki oleh `appuser:appuser` sehingga SQLite dapat membaca dan menulis tanpa error `readonly database`.

---

## 5. Manajemen Container & Pembersihan

```bash
# Melihat status & healthcheck container
docker ps

# Memantau log keamanan secara real-time
docker logs -f puskesmas-app

# Menghentikan dan menghapus container
docker stop puskesmas-app
docker rm puskesmas-app
```

---

## 6. Menjalankan Secara Lokal Tanpa Docker (Opsional untuk Pengembangan)

```powershell
# Buat dan aktifkan virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Instal dependensi
pip install -r requirements.txt

# Atur environment variables (ganti dengan nilai Anda sendiri)
$env:FLASK_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
$env:ADMIN_USERNAME = "<username_admin>"
$env:ADMIN_PASSWORD = "<password_admin_kuat>"
$env:USER_USERNAME = "<username_user>"
$env:USER_PASSWORD = "<password_user_kuat>"

# Jalankan server Flask
python app.py
```
