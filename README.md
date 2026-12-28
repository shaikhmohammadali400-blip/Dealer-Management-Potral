# Dealer Management Portal (DMP) v2.0

Upgraded full-stack localhost platform with **MySQL database**, **hardened authentication & password security**, and a **real-time AI Security Engine**.

## What Was Fixed & Upgraded

### 1. Login & Password Issue Fixed
- Removed the hardcoded client-side password reset (`Reset@Dmp2027`) that kept overriding the admin password and broke across `file://` vs `http://localhost`.
- Replaced weak browser-side SHA-256 / fallback hash with server-side **`scrypt` + unique per-user random salt + constant-time verification** (`crypto.timingSafeEqual`).
- Added **HttpOnly, SameSite=Strict** server-side sessions stored hashed in MySQL (`sessions` table) with idle timeout (30 min) and absolute expiry (8 hrs).
- Added **real Forgot Password workflow** (submits a request to MySQL for Admin approval).
- Added **Password Strength Meter**, policy enforcement, **password history** (blocks reusing last 3 passwords), and account lockout protection.
- Added emergency CLI reset tool: `npm.cmd run reset-admin`.

### 2. MySQL Database Integration
- Automatic creation of `dmp_portal` database, **11 relational tables**, and **11 SQL Views** (`v_branches`, `v_models`, `v_variants`, `v_owned_vehicles`, `v_vehicles`, `v_quotations`, `v_bookings`, `v_gate_passes`, `v_fuel_refills`, `v_leave_requests`, `v_intimations`) for easy browsing in MySQL Workbench or phpMyAdmin.
- Core security tables: `users`, `password_history`, `sessions`, `login_attempts`, `audit_logs`, `security_events`, `user_behavior_profiles`, `ip_blocklist`, `password_resets`.
- Seamless portal data storage: `dmp_records` (100% compatible with every module and field in DMP).
- Server-side PDF document storage in MySQL (`documents` table) with `%PDF-` magic-byte verification.

### 3. High-Level AI Security Engine
- **Real-time Payload Threat Classifier**: detects SQL injection, XSS, Command injection, Path traversal, Prototype pollution, Prompt injection, and high-entropy obfuscated payloads before they reach MySQL.
- **User & Entity Behavior Analytics (UEBA)**: learns each user's normal login hours and device fingerprint in MySQL; flags off-hours logins, new devices, IP changes, mass deletes, and data exfiltration spikes.
- **Brute-force & Credential Spray Defense**: auto-locks accounts and dynamically auto-blocks abusive IPs.
- **Tamper-Evident SHA-256 Hash-Chained Audit Log**: detects if any row in MySQL `audit_logs` is edited or deleted directly.
- **Admin → AI Security Center**: live security posture score (0–100 & grade), blocked attack telemetry, active sessions viewer with 1-click revoke, IP blocklist manager, audit chain verifier, live AI Threat Scanner sandbox, and optional **Gemini AI** executive briefings.
- **Hardened HTTP & API defenses**: strict CSP & security headers, CSRF token verification, server-side RBAC on every collection, rate limiting, prototype-pollution stripping, and parameterized prepared statements everywhere.

## Quick Start (Windows Localhost, Mobile & Any Platform)

1. **Always-On Background Server (Anytime Open on PC + Same Wi-Fi Mobile)**:
   Double-click **`install-autostart.bat`**.
   - Checks MySQL, starts DMP silently in the background (`dmp-server.log`), and installs `DMP_Portal_Autostart.vbs` into your Windows Startup folder so it launches automatically on every login (no admin rights required!).
   - Open **`http://localhost:4123`** on this PC, or **`http://<YOUR-PC-WIFI-IP>:4123`** on any phone/tablet on the same Wi-Fi (you can see the exact Mobile/LAN IP inside **Admin → AI Security Center**).
   - To stop anytime, run **`stop-dmp.bat`**.

2. **Open on Mobile Data / Anywhere / Any Platform via Encrypted HTTPS**:
   Double-click **`publish-online.bat`**.
   - Automatically downloads portable `cloudflared.exe` (into `tools\cloudflared.exe`, no admin required) and opens a live **`https://....trycloudflare.com`** link you can open in Google Chrome or any mobile browser from anywhere.
   - Cookies automatically upgrade to `Secure`, and CSRF + AI Security Shield protect every request.

3. **Manual Terminal Start**:
   Double-click **`start-dmp.bat`** OR run:
   ```powershell
   npm.cmd start
   ```

4. **Forgot Admin Password Later?**
   ```powershell
   npm.cmd run reset-admin
   ```

5. **Optional Gemini AI Threat Analyst**:
   Add your key to `.env`:
   ```env
   GEMINI_API_KEY=your_key_here
   ```
   Even without a key, the built-in local AI Risk & Anomaly Detection Engine works 100% offline.

## Security Note Before Publishing Outside Localhost
- Always run behind **HTTPS** (e.g., Nginx / Caddy / Cloudflare Tunnel) and set `COOKIE_SECURE=true` and `NODE_ENV=production` in `.env`.
- Keep `.env` private (never commit it to Git).
- Create a dedicated least-privilege MySQL user instead of `root` for production.
