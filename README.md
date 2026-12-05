# BU-OneStop (Version 1.0)
### Unified Student Ecosystem — Barkatullah University, Bhopal (M.P.)
> *"Connect Online · Work Offline & Online · Grow Together"*

---

## 🏛️ Executive Overview

**BU-OneStop (Version 1.0)** is a production-ready, access-controlled digital portal engineered for all faculties, university teaching departments (UTDs), and affiliated colleges of **Barkatullah University, Bhopal** (Established 1970, NAAC Accredited).

It replaces fragmented groups and unorganized notes with a secure, high-performance ecosystem featuring **Root-Controlled Access Security**, **Real Gemini AI Study & App Navigation**, **Branch-Smart Verified Notices**, **5-Year PYQ Academic Vault**, **Scoped Student Digital Vault**, **Community Feed**, and **Skill Circles**.

---

## 🔐 Security & Root Access Control Architecture

1. **Root Allowlist Authority (`root` role)**:
   - Only `root` can view, add, bulk-import (CSV), edit, revoke, or delete entries in the `access_list` table via the **Root Access Control Console**.
   - Every student (`student`) and faculty (`faculty`) account must be present and `active` in the Root Access List.
2. **Zero-Bypass Backend Enforcement**:
   - All campus APIs (`/api/notices`, `/api/resources`, `/api/vault`, `/api/feed`, `/api/chat`, `/api/ai/query`, `/api/admin/*`) enforce cryptographic session token validation (`Bearer` / `HttpOnly` cookie) AND live allowlist status checks on every request.
   - Unlisted or revoked users receive `401` / `403` responses and an **Access Denied** screen.
   - Revoking a user immediately invalidates their active sessions.
3. **Hardening**:
   - PBKDF2-HMAC-SHA256 salted password/access-code hashing.
   - Sliding-window rate limiting on login, AI queries, and write endpoints (`429 Too Many Requests`).
   - Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`).
   - Strict HTML escaping (`escapeHtml`) and delegated event listeners across the frontend.

---

## 🧠 Real Working AI (Study Guide + App Navigation)

- Backend endpoint `POST /api/ai/query` integrates with Google's **Gemini API** when `GEMINI_API_KEY` is configured in the environment.
- If `GEMINI_API_KEY` is not set, the server provides a clear setup notice and seamlessly runs the **Smart Local BU Assistant** for syllabus, ATKT/passing rules, CGPA conversion, practical viva Q&A, and **1-click tab navigation** (`suggested_actions`).

---

## ⚙️ Environment Variables & Defaults

| Variable | Description | Default (Local Dev) |
|---|---|---|
| `PORT` | HTTP server port | `8000` |
| `ROOT_USER` | Root administrator username | `root` |
| `ROOT_PASS` | Root password (or `ROOT_ACCESS_CODE`) | `BU-Root@2026` |
| `GEMINI_API_KEY` | Google Gemini API key for live generative AI | *(optional — uses Local Assistant if unset)* |
| `SESSION_TTL_HOURS` | Session token lifetime in hours | `24` |

---

## 🚀 How to Run Locally

1. Start the zero-dependency Python 3 server:
   ```bash
   python server.py
   ```
   *(Optional)* With Gemini AI and custom Root password:
   ```bash
   # PowerShell
   $env:GEMINI_API_KEY="your-gemini-api-key"
   $env:ROOT_PASS="YourStrongRootPassword"
   python server.py
   ```
2. Open your browser to:
   ```
   http://localhost:8000
   ```

---

## 🧪 How to Test Roles & Access Control

The SQLite database (`bu_onestop.db`) seeds the following accounts on first run:

| Role | Identifier | Access Code | Expected Behavior |
|---|---|---|---|
| **Root** | `root` | `BU-Root@2026` (or `ROOT_PASS`) | Full access + **Tab 9: Root Access Console** (manage allowlist, bulk import, audit logs) + notice publishing. |
| **Faculty** | `FAC-UIT-01` | `FACULTY@2026` | Full student features + **+ Post Official Notice** button. Blocked (`403`) from Root Console. |
| **Student** | `BU26MCA001` | `BU26MCA001` | Full student features + scoped personal Vault. Blocked (`403`) from Notice publishing & Root Console. |
| **Revoked** | `BLOCKED001` | `BLOCKED001` | Blocked at login (`403 Access Denied: revoked by Root Administrator`). |
| **Unlisted** | `RANDOM999` | `anything` | Blocked at login (`403 Access Denied: not in Root Access List`). |

---

## ☁️ Deploying on Free Tier (e.g. Render)

- **Build Command**: *(none required — Python standard library only)*
- **Start Command**: `python server.py`
- **Environment Variables**: Set `ROOT_USER`, `ROOT_PASS`, and `GEMINI_API_KEY` in the Render dashboard. `PORT` is injected automatically.

---

## 📂 Project Files

- `index.html` — Lightweight, GPU-composited SPA (**Midnight Velvet** & **Luminous Pearl** themes) with Auth Gate, 8 Student/Faculty Modules, and Root Access Console.
- `intro.html` — 60fps Cinematic 7-Scene Overture with kinetic typography, SVG illustrations, and smooth transition into `index.html` (accessible via **Cinematic Intro** / **Replay Intro**).
- `server.py` — Zero-dependency Python 3 `ThreadingHTTPServer` + SQLite REST API, Auth/RBAC, Rate Limiter, and Gemini AI integration.
- `sw.js` — PWA Service Worker (strictly excludes `/api/auth/`, `/api/admin/`, `/api/vault`, `/api/ai/` from caching).
- `manifest.json` — Web App Manifest for installable PWA support.
- `bu_onestop.db` — Persistent SQLite database.

© 2026 Barkatullah University Student Ecosystem · BU-OneStop (Version 1.0)
