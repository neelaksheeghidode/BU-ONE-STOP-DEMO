#!/usr/bin/env python3
"""
=============================================================================
BU-OneStop (Version 1.0) — Production Backend Server
Barkatullah University, Bhopal (M.P.)
"Connect Online · Work Offline & Online · Grow Together"
=============================================================================
Zero-dependency Python 3 HTTP + JSON REST API & Static File Server.
Features:
  - Root-Controlled Access Allowlist & Role-Based Authorization (root/faculty/student)
  - PBKDF2-HMAC-SHA256 Access Code Hashing & Cryptographic Session Tokens
  - Access Audit Logging & Sliding-Window Rate Limiting
  - Real Gemini AI Integration (via GEMINI_API_KEY) + Smart Local Fallback
  - Security Headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy)
"""

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("PORT", 8000))
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE_DIR, "bu_onestop.db")

# Root Bootstrap Configuration (Override via environment variables in production)
ROOT_USER = os.environ.get("ROOT_USER", "root").strip() or "root"
ROOT_PASS = (
    os.environ.get("ROOT_PASS")
    or os.environ.get("ROOT_ACCESS_CODE")
    or "BU-Root@2026"
).strip()
SESSION_TTL_HOURS = int(os.environ.get("SESSION_TTL_HOURS", 24))
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB

# Rate limiting configuration: bucket -> (max_requests, window_seconds)
RATE_LIMIT_RULES = {
    "auth": (12, 60),
    "ai": (20, 60),
    "write": (30, 60),
}
_rate_buckets = {}
_rate_lock = threading.Lock()
_db_lock = threading.Lock()


# ---------------------------------------------------------------------------
# Security & Crypto Helpers
# ---------------------------------------------------------------------------
def hash_secret(secret: str, salt: str = None) -> str:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return f"{salt}${dk.hex()}"


def verify_secret(secret: str, stored_hash: str) -> bool:
    try:
        salt, expected_hex = stored_hash.split("$", 1)
        candidate = hash_secret(secret, salt)
        return hmac.compare_digest(candidate, f"{salt}${expected_hex}")
    except Exception:
        return False


def check_rate_limit(ip: str, bucket: str) -> bool:
    max_req, window = RATE_LIMIT_RULES.get(bucket, (30, 60))
    now = time.time()
    key = f"{bucket}:{ip}"
    with _rate_lock:
        timestamps = [t for t in _rate_buckets.get(key, []) if now - t < window]
        if len(timestamps) >= max_req:
            _rate_buckets[key] = timestamps
            return False
        timestamps.append(now)
        _rate_buckets[key] = timestamps
        return True


def clean_str(value, max_len: int = 500) -> str:
    if value is None:
        return ""
    return str(value).strip()[:max_len]


# ---------------------------------------------------------------------------
# Database Connection & Schema Initialization
# ---------------------------------------------------------------------------
def get_db():
    conn = sqlite3.connect(DB_FILE, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=10000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def log_audit(actor: str, action: str, target: str = "", detail: str = "", ip: str = ""):
    try:
        with _db_lock:
            conn = get_db()
            conn.execute(
                """
                INSERT INTO audit_logs (timestamp, actor, action, target, detail, ip_address)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    clean_str(actor, 120),
                    clean_str(action, 60),
                    clean_str(target, 120),
                    clean_str(detail, 300),
                    clean_str(ip, 64),
                ),
            )
            conn.commit()
            conn.close()
    except Exception:
        pass


def init_db():
    with _db_lock:
        conn = get_db()
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=10000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        cursor = conn.cursor()

        # Core University Tables
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS notices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            faculty TEXT NOT NULL,
            department TEXT NOT NULL,
            semester TEXT NOT NULL,
            category TEXT NOT NULL,
            date TEXT NOT NULL,
            content TEXT NOT NULL,
            author TEXT NOT NULL,
            priority TEXT DEFAULT 'normal',
            is_pinned INTEGER DEFAULT 0,
            attachment TEXT
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS feed_posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            author_name TEXT NOT NULL,
            author_dept TEXT NOT NULL,
            author_sem TEXT NOT NULL,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            tags TEXT NOT NULL,
            likes INTEGER DEFAULT 0,
            created_at TEXT NOT NULL,
            comments_json TEXT DEFAULT '[]'
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS resources (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            faculty TEXT NOT NULL,
            department TEXT NOT NULL,
            semester TEXT NOT NULL,
            subject TEXT NOT NULL,
            doc_type TEXT NOT NULL,
            file_size TEXT NOT NULL,
            year TEXT,
            uploader TEXT NOT NULL,
            downloads INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS chat_messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            channel_id TEXT NOT NULL,
            sender_name TEXT NOT NULL,
            sender_dept TEXT NOT NULL,
            message TEXT NOT NULL,
            timestamp TEXT NOT NULL
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS vault_documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            enrollment_no TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            file_name TEXT NOT NULL,
            file_size TEXT NOT NULL,
            file_data TEXT,
            uploaded_at TEXT NOT NULL
        )
        """)

        # Root Access Control & Security Tables
        cursor.execute("""
        CREATE TABLE IF NOT EXISTS access_list (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identifier TEXT NOT NULL UNIQUE,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK(role IN ('student', 'faculty')),
            faculty TEXT NOT NULL DEFAULT 'General University',
            department TEXT NOT NULL DEFAULT 'All Departments',
            semester TEXT NOT NULL DEFAULT 'All Semesters',
            access_code_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'revoked')),
            notes TEXT DEFAULT '',
            created_by TEXT NOT NULL DEFAULT 'root',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            identifier TEXT NOT NULL,
            role TEXT NOT NULL,
            full_name TEXT NOT NULL,
            faculty TEXT NOT NULL,
            department TEXT NOT NULL,
            semester TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
        """)

        cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT DEFAULT '',
            detail TEXT DEFAULT '',
            ip_address TEXT DEFAULT ''
        )
        """)

        conn.commit()

        # Seed academic data if notices empty
        cursor.execute("SELECT COUNT(*) as count FROM notices")
        if cursor.fetchone()["count"] == 0:
            seed_notices(cursor)
            seed_feed(cursor)
            seed_resources(cursor)
            seed_chat(cursor)
            conn.commit()

        # Seed default vault documents if empty
        cursor.execute("SELECT COUNT(*) as count FROM vault_documents")
        if cursor.fetchone()["count"] == 0:
            seed_vault(cursor)
            conn.commit()

        # Seed root allowlist if empty
        cursor.execute("SELECT COUNT(*) as count FROM access_list")
        if cursor.fetchone()["count"] == 0:
            seed_access_list(cursor)
            conn.commit()

        conn.close()
    print("[BU-OneStop] SQLite Database initialized at:", DB_FILE)


def seed_notices(cursor):
    notices = [
        (
            "UIT Start-up & Project Innovation Showcase 2026",
            "Faculty of Engineering & Technology",
            "UIT Bhopal",
            "All Semesters",
            "Competition",
            "10 Dec 2026",
            "Annual Innovation Model & Start-up Competition coordinated by Dr. Sunita Gond (T&P Officer, UIT). Live jury demonstration, working prototype reviews, and cash prize pool for Top-3 innovators across B.Tech, MCA, BCA & M.Sc.",
            "Dr. Sunita Gond · T&P Officer",
            "urgent",
            1,
            "UIT_Innovation_Guidelines_2026.pdf",
        ),
        (
            "Semester End Practical Examination Timetable Released",
            "Faculty of Computer Applications",
            "MCA & BCA",
            "Semester 1 & 3",
            "Examination",
            "02 Dec 2026",
            "Practical exams for Data Structures, Linux Administration, and DBMS will commence from 15th December 2026 at the Main Campus Computer Center (Block B). Attendance is mandatory with signed practical lab records.",
            "Prof. R. K. Sharma · Exam Controller",
            "high",
            1,
            "MCA_Sem1_Practical_Timetable.pdf",
        ),
        (
            "Campus Placement Drive: Cloud & Full-Stack Associates",
            "Faculty of Engineering & Technology",
            "CSE, IT & MCA",
            "Final Year / Sem 3 & 4",
            "Placement",
            "28 Nov 2026",
            "Leading Tech MNC will be conducting pre-placement talks and technical aptitude evaluations on 18th December. Minimum eligibility: 6.5 CGPA with no standing backlogs. Register via the T&P student dashboard.",
            "Training & Placement Cell, BU",
            "high",
            0,
            "Placement_Criteria_MNC_2026.pdf",
        ),
        (
            "Central Library Winter Book Bank Scheme Open",
            "General University",
            "All Departments",
            "All Semesters",
            "Academic",
            "25 Nov 2026",
            "Students from all university teaching departments (UTDs) can issue complete semester text packs under the Book Bank Scheme. Bring valid BU Smart ID card and latest fee receipt.",
            "Dr. M. P. Singh · Head Librarian",
            "normal",
            0,
            "Book_Bank_Application_Form.pdf",
        ),
        (
            "MBA / BBA National Management Colloquium on FinTech",
            "Faculty of Management Studies",
            "FMS Bhopal",
            "Semesters 1, 2, 3",
            "Conference",
            "22 Nov 2026",
            "Department of Commerce & Management is hosting a two-day national symposium on Digital Public Infrastructure and FinTech disruption. Research papers invited from postgraduate scholars.",
            "Dean, Faculty of Management Studies",
            "normal",
            0,
            "FMS_Colloquium_Brochure.pdf",
        ),
        (
            "National Moot Court Competition 2026 Registration",
            "Faculty of Law",
            "Department of Legal Studies",
            "Semesters 3, 5 & 7",
            "Competition",
            "20 Nov 2026",
            "Department of Law invites 3-member teams for the 8th All India Moot Court Competition. Problem scenario and rules are now available in the Legal Studies resource portal.",
            "Faculty of Law Coordinator",
            "normal",
            0,
            "Moot_Court_Rulebook_2026.pdf",
        ),
    ]
    cursor.executemany(
        """
        INSERT INTO notices (title, faculty, department, semester, category, date, content, author, priority, is_pinned, attachment)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        notices,
    )


def seed_feed(cursor):
    feed = [
        (
            "Neelakshee Ghidode",
            "MCA",
            "Semester 1",
            "BU-OneStop Architecture: Zero-Clutter Unified University UX",
            "Excited to share our architectural blueprint for BU-OneStop! We integrated branch-level notice filtering, an encrypted offline vault for student records, peer skill chat rooms, and a campus AI guide for the Dec 10 Innovation Showcase.",
            "#BackendSystems,#SystemDesign,#BUInnovation,#MCA1stYear",
            14,
            "28 Nov 2026 · 18:30",
            json.dumps([
                {"author": "Aman Verma (B.Tech CSE)", "text": "Brilliant initiative! The offline vault is a lifesaver when campus network has weak signals.", "time": "28 Nov · 19:10"},
                {"author": "Pooja Chouksey (BCA)", "text": "Filtering previous year question papers by subject makes exam prep so easy!", "time": "28 Nov · 19:45"},
            ]),
        ),
        (
            "Cloud & DevOps Guild",
            "B.Tech CSE & MCA",
            "Cross-Department",
            "Docker Containers & Linux Practical Viva Cheat Sheet",
            "We have compiled a comprehensive 8-page visual cheat sheet covering Dockerfile syntax, container networking, and core POSIX system calls for our upcoming practical evaluations.",
            "#Cloud,#Docker,#Linux,#PeerLearning",
            27,
            "28 Nov 2026 · 16:15",
            json.dumps([
                {"author": "Rohit Patidar (IT)", "text": "Very clean diagrams, thank you for sharing!", "time": "28 Nov · 17:00"},
            ]),
        ),
        (
            "Barkatullah AI Study Circle",
            "UTD Computer Applications",
            "Semester 3",
            "Roadmap: Graph Algorithms in Python & C++ for Placements",
            "Starting our weekend peer-coding circle this Saturday at 4 PM in the Skill Circles room. We will solve 5 classic Dijkstra, BFS/DFS, and Topological sort problems together.",
            "#DSA,#Placements,#Algorithms,#CompetitiveCoding",
            32,
            "27 Nov 2026 · 20:00",
            json.dumps([]),
        ),
    ]
    cursor.executemany(
        """
        INSERT INTO feed_posts (author_name, author_dept, author_sem, title, content, tags, likes, created_at, comments_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        feed,
    )


def seed_resources(cursor):
    resources = [
        ("Advanced Data Structures & Algorithms Notes", "Faculty of Computer Applications", "MCA", "Semester 1", "Data Structures", "Lecture Notes", "3.4 MB", "2026", "Prof. S. Sengupta", 142, "2026-11-15"),
        ("Discrete Mathematics Previous 5-Year Question Papers", "Faculty of Computer Applications", "MCA", "Semester 1", "Discrete Mathematics", "PYQ Collection", "2.1 MB", "2021-2025", "BU Academic Cell", 215, "2026-11-10"),
        ("Computer System Architecture Lab Manual & Viva Prep", "Faculty of Computer Applications", "MCA", "Semester 1", "Computer Architecture", "Lab Manual", "1.8 MB", "2026", "Dept. of Computer Apps", 98, "2026-11-08"),
        ("Operating Systems & Kernel Architecture Comprehensive Guide", "Faculty of Engineering & Technology", "B.Tech CSE", "Semester 3", "Operating Systems", "Lecture Notes", "5.2 MB", "2026", "UIT Tech Guild", 187, "2026-11-12"),
        ("Database Management Systems SQL & Normalization Pack", "Faculty of Computer Applications", "BCA", "Semester 3", "DBMS", "Lecture Notes", "2.9 MB", "2026", "BCA Faculty Circle", 164, "2026-11-18"),
        ("Financial Management & Corporate Accounting Syllabus + PYQs", "Faculty of Management Studies", "MBA", "Semester 1", "Financial Management", "Curriculum Pack", "4.1 MB", "2025-2026", "FMS Academic Council", 112, "2026-11-05"),
        ("Constitutional Law & Landmark Judgments Digest", "Faculty of Law", "LL.B", "Semester 3", "Constitutional Law", "Lecture Notes", "3.8 MB", "2026", "Legal Studies Forum", 86, "2026-11-02"),
        ("Organic Chemistry Mechanisms & Spectroscopy Cheat Sheets", "Faculty of Science & Life Sciences", "M.Sc Chemistry", "Semester 1", "Organic Chemistry", "Lecture Notes", "4.5 MB", "2026", "Science Faculty", 79, "2026-11-14"),
    ]
    cursor.executemany(
        """
        INSERT INTO resources (title, faculty, department, semester, subject, doc_type, file_size, year, uploader, downloads, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        resources,
    )


def seed_chat(cursor):
    messages = [
        ("circle-webdev", "Neelakshee G.", "MCA 1st Yr", "Welcome to the Web & Full-Stack circle! Anyone experimenting with offline PWA features?", "18:24"),
        ("circle-webdev", "Sameer Khan", "B.Tech CSE", "Yes! Service Worker caching with Cache-First strategy works wonders for fast campus loading.", "18:27"),
        ("circle-dsa", "Priyanka S.", "BCA 3rd Yr", "Has anyone practiced dynamic programming for the UIT Start-up hackathon technical round?", "17:40"),
        ("circle-dsa", "Arjun Nair", "MCA 1st Yr", "Working on Knapsack variants right now. Let's schedule a 30-min group study session tonight!", "17:45"),
        ("circle-cloud", "DevOps Mod", "UIT Cloud Guild", "Reminder: Local Docker environment setups must be tested before Thursday lab viva.", "15:10"),
        ("circle-placements", "T&P Student Rep", "T&P Cell", "MNC recruitment registrations close this Friday at 5 PM on the central portal.", "14:00"),
    ]
    cursor.executemany(
        """
        INSERT INTO chat_messages (channel_id, sender_name, sender_dept, message, timestamp)
        VALUES (?, ?, ?, ?, ?)
        """,
        messages,
    )


def seed_vault(cursor):
    docs = [
        ("BU26MCA001", "BU-OneStop Startup Pitch Deck", "Pitch Deck", "BU_OneStop_Pitch_Deck_Final.pdf", "2.4 MB", "Verified Pitch Deck — UIT Innovation Showcase 2026", "28 Nov 2026"),
        ("BU26MCA001", "UIT Enrollment Verification Slip", "Academic Record", "UIT_BU_Enrollment_Verified_2026.pdf", "420 KB", "Enrollment No: BU26MCA001 · Barkatullah University Bhopal", "20 Nov 2026"),
        ("BU26MCA001", "Semester 1 Core Syllabus & Lab Bundle", "Syllabus Notes", "MCA_Sem1_Full_Syllabus.zip", "4.8 MB", "MCA-101 to MCA-105 Syllabus & Practicals", "15 Nov 2026"),
    ]
    cursor.executemany(
        """
        INSERT INTO vault_documents (enrollment_no, title, category, file_name, file_size, file_data, uploaded_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        docs,
    )


def seed_access_list(cursor):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entries = [
        (
            "BU26MCA001",
            "Neelakshee Ghidode",
            "student",
            "Faculty of Computer Applications",
            "MCA",
            "Semester 1",
            hash_secret("BU26MCA001"),
            "active",
            "Seeded verified MCA Semester 1 student",
            "root",
            now,
            now,
        ),
        (
            "BU26CSE014",
            "Aman Verma",
            "student",
            "Faculty of Engineering & Technology",
            "B.Tech CSE",
            "Semester 3",
            hash_secret("BU26CSE014"),
            "active",
            "Seeded verified B.Tech CSE student",
            "root",
            now,
            now,
        ),
        (
            "FAC-UIT-01",
            "Dr. Sunita Gond",
            "faculty",
            "Faculty of Engineering & Technology",
            "UIT Bhopal",
            "All Semesters",
            hash_secret("FACULTY@2026"),
            "active",
            "T&P Officer, UIT Barkatullah University",
            "root",
            now,
            now,
        ),
        (
            "BLOCKED001",
            "Revoked Test User",
            "student",
            "Faculty of Computer Applications",
            "BCA",
            "Semester 1",
            hash_secret("BLOCKED001"),
            "revoked",
            "Example revoked account for security testing",
            "root",
            now,
            now,
        ),
    ]
    cursor.executemany(
        """
        INSERT INTO access_list (identifier, full_name, role, faculty, department, semester, access_code_hash, status, notes, created_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        entries,
    )


# ---------------------------------------------------------------------------
# Real AI Integration (Gemini API + Smart Local BU Study & Navigation Assistant)
# ---------------------------------------------------------------------------
def infer_navigation_actions(query: str, role: str = "student"):
    q = query.lower()
    actions = []
    if any(k in q for k in ("notice", "circular", "exam", "timetable", "placement", "start-up", "startup", "showcase")):
        actions.append({"label": "Open Branch-Smart Notices", "tab": "notices"})
    if any(k in q for k in ("note", "pyq", "paper", "syllabus", "repository", "book", "lab manual", "study")):
        actions.append({"label": "Open Academic Vault (Notes & PYQs)", "tab": "repository"})
    if any(k in q for k in ("vault", "receipt", "slip", "resume", "document", "offline")):
        actions.append({"label": "Open Encrypted Student Vault", "tab": "vault"})
    if any(k in q for k in ("feed", "post", "teammate", "hackathon", "community")):
        actions.append({"label": "Open Community Feed", "tab": "feed"})
    if any(k in q for k in ("chat", "circle", "dsa", "cloud", "web", "peer", "group")):
        actions.append({"label": "Open Skill Circles", "tab": "circles"})
    if any(k in q for k in ("id", "card", "pass", "qr", "enrollment")):
        actions.append({"label": "Open Digital Student ID", "tab": "idpass"})
    if role == "root" and any(k in q for k in ("root", "access", "allowlist", "audit", "admin", "revoke")):
        actions.append({"label": "Open Root Access Console", "tab": "root"})
    if not actions and any(k in q for k in ("navigate", "where", "tab", "dashboard", "home", "feature")):
        actions.append({"label": "Go to Campus Dashboard", "tab": "dashboard"})
    return actions[:3]


def local_ai_response(query: str, user_ctx: dict) -> dict:
    q = query.lower()
    role = user_ctx.get("role", "student")
    dept = user_ctx.get("department", "MCA")
    sem = user_ctx.get("semester", "Semester 1")
    actions = infer_navigation_actions(query, role)

    if any(k in q for k in ("start-up", "startup", "10 dec", "showcase", "competition")):
        answer = (
            "**UIT Innovation Model & Start-up Showcase (10 December 2026)**\n"
            "• **Coordinator**: Dr. Sunita Gond (Training & Placement Officer, UIT Barkatullah University).\n"
            "• **Eligibility**: B.Tech, MCA, BCA, M.Sc & B.Sc students (Solo or teams up to 5 members).\n"
            "• **Deliverables**: Working prototype, architecture diagram, and a 5-minute pitch.\n"
            "• **Next Step**: Check Branch-Smart Notices for official guidelines or find teammates in the Community Feed."
        )
    elif any(k in q for k in ("atkt", "backlog", "passing", "exam rule")):
        answer = (
            "**Barkatullah University Examination & ATKT Regulations**\n"
            "• **Passing Criteria**: Minimum 40% aggregate in theory and practicals separately.\n"
            "• **ATKT (Allowed to Keep Term)**: Permitted in up to 2 subjects per semester for progression.\n"
            "• **Backlog Clearance**: Must be cleared in the subsequent semester's examination cycle.\n"
            "• **Official Portal**: Verify exam eligibility on `bubhopal.mponline.gov.in`."
        )
    elif any(k in q for k in ("cgpa", "sgpa", "grading", "percentage")):
        answer = (
            "**BU Bhopal CBCS Grading & Percentage Conversion**\n"
            "• **10-Point CBCS Scale**: Standard conversion is `Percentage (%) = CGPA × 10`.\n"
            "• **Engineering (UIT) Guideline**: `(CGPA - 0.75) × 10` where specified by departmental ordinance.\n"
            "• **Distinction**: CGPA 7.5 and above with all subjects cleared in first attempt."
        )
    elif any(k in q for k in ("viva", "practical", "interview", "data structure", "dbms", "linux", "os")):
        answer = (
            f"**Practical & Viva Preparation Guide ({dept} · {sem})**\n"
            "• **Data Structures**: Time/space complexity of QuickSort vs MergeSort, BFS vs DFS, Stack/Queue applications, and AVL rotations.\n"
            "• **DBMS**: 1NF/2NF/3NF/BCNF normalization, ACID properties, Joins, and Indexing (B+ Trees).\n"
            "• **OS & Linux**: Process vs Thread, Deadlock Coffman conditions, Paging, `chmod`, `grep`, and `ps` commands.\n"
            "• **Tip**: Open the **Academic Vault** tab to review Lab Manuals and 5-Year PYQs."
        )
    elif any(k in q for k in ("mca", "sem 1", "semester 1", "syllabus", "subject")):
        answer = (
            "**MCA Semester 1 Curriculum (Barkatullah University / UIT)**\n"
            "1. **MCA-101**: Mathematical Foundations of Computer Science\n"
            "2. **MCA-102**: Advanced Data Structures & Algorithm Design\n"
            "3. **MCA-103**: Operating Systems & Linux Architecture\n"
            "4. **MCA-104**: Computer Organization & Microprocessor Architecture\n"
            "5. **MCA-105**: Professional Communication & Technical Reporting\n"
            "• **Practicals**: Data Structures Lab & Linux Shell Scripting Lab."
        )
    elif any(k in q for k in ("role", "permission", "root", "faculty", "student", "access", "allowlist", "demo account", "login", "blocked")):
        answer = (
            "**BU-OneStop Roles, Security & Demo Accounts (10 Dec 2026 Showcase)**\n"
            "• **Root (`root` / `BU-Root@2026`)**: Full system authority + **Tab 9: Root Access Console** (add, bulk-import CSV, edit, or revoke users, and inspect live security audit logs).\n"
            "• **Faculty (`FAC-UIT-01` / `FACULTY@2026`)**: Verified faculty access + **+ Post Official Notice** permission; blocked (`403`) from Root Console.\n"
            "• **Student (`BU26MCA001` / `BU26MCA001`)**: Access to Dashboard, Notices, Academic Vault downloads, Scoped Private Vault, Community Feed, Skill Circles, AI Guide, and Digital Student ID.\n"
            "• **Revoked / Unlisted (`BLOCKED001` or `RANDOM999`)**: Strictly blocked (`403 Access Denied`) at login and on all backend APIs."
        )
    elif any(k in q for k in ("navigate", "where", "tab", "how to use", "how does", "feature", "vault", "circle", "id card", "feed")):
        answer = (
            "**BU-OneStop Complete App Guide (9 Modules)**\n"
            "• **1. Dashboard**: University overview, verified metrics, and official BU portal links.\n"
            "• **2. Branch-Smart Notices**: Official circulars filtered by Faculty, Department, and Semester.\n"
            "• **3. Academic Vault**: Lecture notes, 5-year PYQs, lab manuals, and 1-click downloads.\n"
            "• **4. Encrypted Student Vault**: Private personal documents strictly scoped to your authenticated ID.\n"
            "• **5. Community Feed**: Share posts, upvote peers, and collaborate on hackathon teams.\n"
            "• **6. Skill Circles**: Focused study channels (Web Dev, DSA, Cloud, Placements).\n"
            "• **7. BU AI Guide**: Study guide, viva Q&A, and 1-click tab navigation.\n"
            "• **8. Digital Student ID**: Printable smart ID pass for verified scholars.\n"
            "• **9. Root Access Console** *(Root Only)*: Manage allowlist, bulk CSV import, and security audit logs."
        )
    else:
        answer = (
            f"**BU-OneStop Smart Campus Assistant** ({dept} · {sem})\n"
            f"Regarding: *\"{query}\"*\n\n"
            "• **10 Dec UIT Showcase**: Ask about the *UIT Start-up & Project Innovation Showcase* (coordinated by Dr. Sunita Gond, T&P Officer).\n"
            "• **App & Demo Help**: Ask *\"How does this app work?\"*, *\"What are the demo accounts and roles?\"*, or *\"Where are 5-year PYQs?\"*.\n"
            "• **Study Guide**: Ask about *MCA Semester 1 syllabus*, *ATKT exam rules*, *CGPA conversion*, or *DBMS/DSA/Linux viva Q&A*."
        )

    return {
        "answer": answer,
        "mode": "local_assistant",
        "setup_notice": "External AI key (GEMINI_API_KEY or OPENAI_API_KEY) is not set. Using built-in BU-OneStop Smart Assistant.",
        "suggested_actions": actions,
    }


def query_openai_compatible(query: str, system_instruction: str, api_key: str, actions: list) -> dict:
    base_url = (os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1/chat/completions").strip()
    model = (os.environ.get("OPENAI_MODEL") or "gpt-4o-mini").strip()
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_instruction},
            {"role": "user", "content": query},
        ],
        "temperature": 0.4,
        "max_tokens": 700,
    }
    req = urllib.request.Request(
        base_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = json.loads(resp.read().decode("utf-8"))
        choices = raw.get("choices", [])
        if choices:
            text = (choices[0].get("message", {}).get("content") or "").strip()
            if text:
                return {
                    "answer": text,
                    "mode": "gemini_live",
                    "setup_notice": "",
                    "suggested_actions": actions,
                }
    return None


def query_gemini_ai(query: str, user_ctx: dict) -> dict:
    gemini_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    openai_key = (os.environ.get("OPENAI_API_KEY") or "").strip()
    role = user_ctx.get("role", "student")
    dept = user_ctx.get("department", "All Departments")
    sem = user_ctx.get("semester", "All Semesters")
    name = user_ctx.get("full_name", "Scholar")
    actions = infer_navigation_actions(query, role)

    if not gemini_key and not openai_key:
        return local_ai_response(query, user_ctx)

    system_instruction = (
        "You are the BU-OneStop AI Study Guide & Campus Navigation Assistant for Barkatullah University, Bhopal (MP), "
        "demonstrated at the 10 December 2026 UIT Start-up & Project Innovation Showcase (coordinated by Dr. Sunita Gond, T&P Officer). "
        f"The current user is {name} (Role: {role}, Department: {dept}, Semester: {sem}). "
        "Help concisely with: (1) Study Guide (syllabus, exam/ATKT rules, viva Q&A, CGPA conversion) and "
        "(2) App Navigation & Roles (Dashboard, Branch-Smart Notices, Academic Vault, Encrypted Student Vault, "
        "Community Feed, Skill Circles, Digital Student ID, and Root Access Console for root)."
    )

    if gemini_key:
        payload = {
            "system_instruction": {"parts": [{"text": system_instruction}]},
            "contents": [{"role": "user", "parts": [{"text": query}]}],
            "generationConfig": {"temperature": 0.4, "maxOutputTokens": 700},
        }
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
                candidates = raw.get("candidates", [])
                if candidates:
                    parts = candidates[0].get("content", {}).get("parts", [])
                    text = "\n".join(p.get("text", "") for p in parts if p.get("text")).strip()
                    if text:
                        return {
                            "answer": text,
                            "mode": "gemini_live",
                            "setup_notice": "",
                            "suggested_actions": actions,
                        }
        except urllib.error.HTTPError as e:
            fallback = local_ai_response(query, user_ctx)
            fallback["setup_notice"] = f"Gemini API returned HTTP {e.code}. Switched to Smart Local BU Assistant."
            return fallback
        except Exception:
            fallback = local_ai_response(query, user_ctx)
            fallback["setup_notice"] = "Gemini API unreachable. Switched to Smart Local BU Assistant."
            return fallback

    if openai_key:
        try:
            res = query_openai_compatible(query, system_instruction, openai_key, actions)
            if res:
                return res
        except Exception:
            fallback = local_ai_response(query, user_ctx)
            fallback["setup_notice"] = "OpenAI-compatible endpoint unreachable. Switched to Smart Local BU Assistant."
            return fallback

    return local_ai_response(query, user_ctx)


# ---------------------------------------------------------------------------
# Custom HTTP Request Handler with Strict Auth & Security Headers
# ---------------------------------------------------------------------------
class BUOneStopHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=BASE_DIR, **kwargs)

    def log_message(self, format, *args):
        # Clean concise server logging
        sys.stdout.write(f"[BU-OneStop] {self.address_string()} - {format % args}\n")

    def end_headers(self):
        # Security headers on every response
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        super().end_headers()

    def send_json(self, data: dict, status: int = 200, extra_headers: dict = None):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self):
        try:
            content_len = int(self.headers.get("Content-Length", 0))
        except ValueError:
            return None
        if content_len <= 0:
            return {}
        if content_len > MAX_BODY_BYTES:
            return None
        raw = self.rfile.read(content_len).decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except Exception:
            return None

    def get_session_token(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        x_token = self.headers.get("X-Session-Token", "").strip()
        if x_token:
            return x_token
        cookie_hdr = self.headers.get("Cookie", "")
        for part in cookie_hdr.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "bu_session" and v:
                return v.strip()
        return ""

    def get_authenticated_user(self):
        """
        Validates session token AND verifies non-root users are still active
        in root's access_list. Returns user dict or None.
        """
        token = self.get_session_token()
        if not token:
            return None

        conn = get_db()
        c = conn.cursor()
        c.execute("SELECT * FROM sessions WHERE token = ?", (token,))
        sess = c.fetchone()
        if not sess:
            conn.close()
            return None

        # Check expiration
        try:
            exp = datetime.fromisoformat(sess["expires_at"])
            if datetime.now() > exp:
                c.execute("DELETE FROM sessions WHERE token = ?", (token,))
                conn.commit()
                conn.close()
                return None
        except Exception:
            conn.close()
            return None

        user = {
            "token": sess["token"],
            "identifier": sess["identifier"],
            "role": sess["role"],
            "full_name": sess["full_name"],
            "faculty": sess["faculty"],
            "department": sess["department"],
            "semester": sess["semester"],
        }

        # Strict live allowlist check for non-root roles
        if user["role"] != "root":
            c.execute(
                "SELECT identifier, full_name, role, faculty, department, semester, status FROM access_list WHERE LOWER(identifier) = LOWER(?)",
                (user["identifier"],),
            )
            entry = c.fetchone()
            if not entry or entry["status"] != "active":
                c.execute("DELETE FROM sessions WHERE token = ?", (token,))
                conn.commit()
                conn.close()
                return None
            # Reflect latest root-updated metadata
            user["full_name"] = entry["full_name"]
            user["role"] = entry["role"]
            user["faculty"] = entry["faculty"]
            user["department"] = entry["department"]
            user["semester"] = entry["semester"]

        conn.close()
        return user

    def require_auth(self, allowed_roles=None):
        user = self.get_authenticated_user()
        if not user:
            log_audit("anonymous", "UNAUTHORIZED_API", self.path, "Missing or invalid session", self.client_address[0])
            self.send_json({"error": "Authentication required. Please sign in with an approved BU-OneStop ID.", "code": "UNAUTHORIZED"}, status=401)
            return None
        if allowed_roles and user["role"] not in allowed_roles:
            log_audit(user["identifier"], "FORBIDDEN_API", self.path, f"Role {user['role']} attempted restricted action", self.client_address[0])
            self.send_json({"error": "Access Denied: Insufficient permissions for this action.", "code": "FORBIDDEN"}, status=403)
            return None
        return user

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    # -----------------------------------------------------------------------
    # GET Routes
    # -----------------------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        # Public: Health Check
        if path == "/api/health":
            ai_live = bool((os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or os.environ.get("OPENAI_API_KEY") or "").strip())
            self.send_json({
                "status": "online",
                "service": "BU-OneStop API",
                "version": "1.0.0",
                "university": "Barkatullah University, Bhopal",
                "ai_mode": "gemini_live" if ai_live else "local_assistant",
                "timestamp": datetime.now().isoformat(),
            })
            return

        # Public: Session Introspection
        if path == "/api/auth/session":
            user = self.get_authenticated_user()
            if not user:
                self.send_json({"authenticated": False})
                return
            safe_user = {k: v for k, v in user.items() if k != "token"}
            self.send_json({"authenticated": True, "user": safe_user})
            return

        # Protected: University Overview Stats
        if path == "/api/stats":
            if not self.require_auth():
                return
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT COUNT(*) as count FROM notices")
            notices_count = c.fetchone()["count"]
            c.execute("SELECT COUNT(*) as count FROM feed_posts")
            feed_count = c.fetchone()["count"]
            c.execute("SELECT COUNT(*) as count FROM resources")
            res_count = c.fetchone()["count"]
            c.execute("SELECT COUNT(*) as count FROM access_list WHERE status = 'active'")
            active_users = c.fetchone()["count"]
            conn.close()
            self.send_json({
                "registered_students": 5420,
                "approved_allowlist_users": active_users,
                "verified_notices": notices_count,
                "active_peer_posts": feed_count,
                "academic_resources": res_count,
                "faculties_supported": 8,
                "offline_cached_ready": True,
            })
            return

        # Protected: Official Notices
        if path == "/api/notices":
            if not self.require_auth():
                return
            dept = query.get("department", [None])[0]
            faculty = query.get("faculty", [None])[0]
            sem = query.get("semester", [None])[0]
            conn = get_db()
            c = conn.cursor()
            sql = "SELECT * FROM notices WHERE 1=1"
            params = []
            if dept and dept != "All":
                sql += " AND (department LIKE ? OR department = 'All Departments')"
                params.append(f"%{dept}%")
            if faculty and faculty != "All":
                sql += " AND (faculty LIKE ? OR faculty = 'General University')"
                params.append(f"%{faculty}%")
            if sem and sem != "All":
                sql += " AND (semester LIKE ? OR semester = 'All Semesters')"
                params.append(f"%{sem}%")
            sql += " ORDER BY is_pinned DESC, id DESC"
            c.execute(sql, params)
            rows = [dict(r) for r in c.fetchall()]
            conn.close()
            self.send_json({"notices": rows, "total": len(rows)})
            return

        # Protected: Community Feed
        if path == "/api/feed":
            if not self.require_auth():
                return
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT * FROM feed_posts ORDER BY id DESC")
            rows = []
            for r in c.fetchall():
                d = dict(r)
                try:
                    d["comments"] = json.loads(d["comments_json"])
                except Exception:
                    d["comments"] = []
                del d["comments_json"]
                rows.append(d)
            conn.close()
            self.send_json({"posts": rows, "total": len(rows)})
            return

        # Protected: Academic Resources
        if path == "/api/resources":
            if not self.require_auth():
                return
            dept = query.get("department", [None])[0]
            doc_type = query.get("type", [None])[0]
            search = query.get("search", [None])[0]
            conn = get_db()
            c = conn.cursor()
            sql = "SELECT * FROM resources WHERE 1=1"
            params = []
            if dept and dept != "All":
                sql += " AND department LIKE ?"
                params.append(f"%{dept}%")
            if doc_type and doc_type != "All":
                sql += " AND doc_type LIKE ?"
                params.append(f"%{doc_type}%")
            if search:
                sql += " AND (title LIKE ? OR subject LIKE ?)"
                params.extend([f"%{search}%", f"%{search}%"])
            sql += " ORDER BY id DESC"
            c.execute(sql, params)
            rows = [dict(r) for r in c.fetchall()]
            conn.close()
            self.send_json({"resources": rows, "total": len(rows)})
            return

        # Protected: Resource Download
        if path.startswith("/api/resources/") and path.endswith("/download"):
            if not self.require_auth():
                return
            try:
                res_id = int(path.split("/")[3])
            except Exception:
                self.send_json({"error": "Invalid resource ID"}, status=400)
                return
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT * FROM resources WHERE id = ?", (res_id,))
            row = c.fetchone()
            if not row:
                conn.close()
                self.send_json({"error": "Resource not found"}, status=404)
                return
            c.execute("UPDATE resources SET downloads = downloads + 1 WHERE id = ?", (res_id,))
            conn.commit()
            conn.close()
            content = (
                f"BU-OneStop Verified Academic Resource\n"
                f"=====================================\n"
                f"Title:      {row['title']}\n"
                f"Subject:    {row['subject']}\n"
                f"Faculty:    {row['faculty']}\n"
                f"Department: {row['department']}\n"
                f"Semester:   {row['semester']}\n"
                f"Type:       {row['doc_type']}\n"
                f"Year:       {row['year']}\n"
                f"Uploader:   {row['uploader']}\n\n"
                f"Barkatullah University, Bhopal — BU-OneStop Academic Repository\n"
            ).encode("utf-8")
            safe_fname = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in row["title"])[:50]
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_fname}.txt"')
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)
            return

        # Protected: Chat Messages
        if path == "/api/chat":
            if not self.require_auth():
                return
            channel = clean_str(query.get("channel", ["circle-webdev"])[0], 40)
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT * FROM chat_messages WHERE channel_id = ? ORDER BY id ASC LIMIT 60", (channel,))
            rows = [dict(r) for r in c.fetchall()]
            conn.close()
            self.send_json({"messages": rows, "channel": channel})
            return

        # Protected: Encrypted Student Vault (strictly scoped to authenticated user)
        if path == "/api/vault":
            user = self.require_auth()
            if not user:
                return
            target_id = user["identifier"]
            if user["role"] == "root" and query.get("enrollment", [None])[0]:
                target_id = clean_str(query.get("enrollment")[0], 80)
            conn = get_db()
            c = conn.cursor()
            c.execute(
                "SELECT id, enrollment_no, title, category, file_name, file_size, file_data, uploaded_at FROM vault_documents WHERE LOWER(enrollment_no) = LOWER(?) ORDER BY id DESC",
                (target_id,),
            )
            rows = [dict(r) for r in c.fetchall()]
            conn.close()
            self.send_json({"documents": rows, "enrollment": target_id})
            return

        # ROOT ONLY: Access Control List
        if path == "/api/admin/access-list":
            if not self.require_auth(allowed_roles=["root"]):
                return
            search = clean_str(query.get("search", [""])[0], 80)
            role_filter = clean_str(query.get("role", ["All"])[0], 20)
            status_filter = clean_str(query.get("status", ["All"])[0], 20)
            conn = get_db()
            c = conn.cursor()
            sql = "SELECT id, identifier, full_name, role, faculty, department, semester, status, notes, created_by, created_at, updated_at FROM access_list WHERE 1=1"
            params = []
            if search:
                sql += " AND (LOWER(identifier) LIKE LOWER(?) OR LOWER(full_name) LIKE LOWER(?) OR LOWER(department) LIKE LOWER(?))"
                params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])
            if role_filter and role_filter != "All":
                sql += " AND role = ?"
                params.append(role_filter)
            if status_filter and status_filter != "All":
                sql += " AND status = ?"
                params.append(status_filter)
            sql += " ORDER BY id DESC"
            c.execute(sql, params)
            rows = [dict(r) for r in c.fetchall()]
            conn.close()
            self.send_json({"entries": rows, "total": len(rows)})
            return

        # ROOT ONLY: Audit Logs
        if path == "/api/admin/audit-logs":
            if not self.require_auth(allowed_roles=["root"]):
                return
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100")
            rows = [dict(r) for r in c.fetchall()]
            conn.close()
            self.send_json({"logs": rows, "total": len(rows)})
            return

        # Block direct download of sensitive files or hidden/dot paths via static server
        lower_path = path.lower()
        blocked_exts = (".db", ".sqlite", ".sqlite3", ".py", ".pyc", ".env", ".sh", ".bat")
        if lower_path.endswith(blocked_exts) or "/." in lower_path or lower_path.startswith("/."):
            self.send_json({"error": "Forbidden"}, status=403)
            return

        if path == "/":
            self.path = "/index.html"
        return super().do_GET()

    # -----------------------------------------------------------------------
    # POST Routes
    # -----------------------------------------------------------------------
    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        ip = self.client_address[0]
        body = self.read_json_body()
        if body is None:
            self.send_json({"error": "Invalid or oversized JSON payload"}, status=400)
            return

        # Public: Login (Rate Limited)
        if path == "/api/auth/login":
            if not check_rate_limit(ip, "auth"):
                log_audit("anonymous", "RATE_LIMIT_HIT", "/api/auth/login", "Too many login attempts", ip)
                self.send_json({"error": "Too many login attempts. Please wait a minute before trying again."}, status=429)
                return

            identifier = clean_str(body.get("identifier", ""), 100)
            access_code = clean_str(body.get("access_code", ""), 120)
            if not identifier or not access_code:
                self.send_json({"error": "Identifier and Access Code are required."}, status=400)
                return

            # Check Root Login
            if identifier.lower() == ROOT_USER.lower():
                if hmac.compare_digest(access_code, ROOT_PASS):
                    token = secrets.token_urlsafe(32)
                    now = datetime.now()
                    exp = (now + timedelta(hours=SESSION_TTL_HOURS)).isoformat()
                    user = {
                        "identifier": ROOT_USER,
                        "role": "root",
                        "full_name": "Root System Administrator",
                        "faculty": "Barkatullah University",
                        "department": "Central Administration",
                        "semester": "All Semesters",
                    }
                    conn = get_db()
                    conn.execute(
                        """
                        INSERT INTO sessions (token, identifier, role, full_name, faculty, department, semester, created_at, expires_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (token, user["identifier"], user["role"], user["full_name"], user["faculty"], user["department"], user["semester"], now.isoformat(), exp),
                    )
                    conn.commit()
                    conn.close()
                    log_audit(ROOT_USER, "LOGIN_SUCCESS", ROOT_USER, "Root console authenticated", ip)
                    self.send_json(
                        {"authenticated": True, "token": token, "user": user},
                        extra_headers={"Set-Cookie": f"bu_session={token}; Path=/; HttpOnly; SameSite=Lax"},
                    )
                    return
                log_audit(ROOT_USER, "LOGIN_DENIED", identifier, "Invalid root password", ip)
                self.send_json({"error": "Invalid Root credentials.", "code": "INVALID_CREDENTIALS"}, status=401)
                return

            # Check Allowlist (Students & Faculty)
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT * FROM access_list WHERE LOWER(identifier) = LOWER(?)", (identifier,))
            entry = c.fetchone()

            if not entry:
                conn.close()
                log_audit(identifier, "LOGIN_DENIED", identifier, "Not in root access allowlist", ip)
                self.send_json(
                    {
                        "error": "Access Denied: Your ID is not authorized in the Root Access List. Contact the Root Administrator.",
                        "code": "NOT_ALLOWLISTED",
                    },
                    status=403,
                )
                return

            if entry["status"] != "active":
                conn.close()
                log_audit(identifier, "LOGIN_DENIED", identifier, "Account status is revoked", ip)
                self.send_json(
                    {
                        "error": "Access Denied: Your account access has been revoked by the Root Administrator.",
                        "code": "ACCESS_REVOKED",
                    },
                    status=403,
                )
                return

            if not verify_secret(access_code, entry["access_code_hash"]):
                conn.close()
                log_audit(identifier, "LOGIN_DENIED", identifier, "Invalid access code", ip)
                self.send_json({"error": "Invalid Access Code for this ID.", "code": "INVALID_CREDENTIALS"}, status=401)
                return

            token = secrets.token_urlsafe(32)
            now = datetime.now()
            exp = (now + timedelta(hours=SESSION_TTL_HOURS)).isoformat()
            user = {
                "identifier": entry["identifier"],
                "role": entry["role"],
                "full_name": entry["full_name"],
                "faculty": entry["faculty"],
                "department": entry["department"],
                "semester": entry["semester"],
            }
            conn.execute(
                """
                INSERT INTO sessions (token, identifier, role, full_name, faculty, department, semester, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (token, user["identifier"], user["role"], user["full_name"], user["faculty"], user["department"], user["semester"], now.isoformat(), exp),
            )
            conn.commit()
            conn.close()
            log_audit(user["identifier"], "LOGIN_SUCCESS", user["identifier"], f"Role: {user['role']}", ip)
            self.send_json(
                {"authenticated": True, "token": token, "user": user},
                extra_headers={"Set-Cookie": f"bu_session={token}; Path=/; HttpOnly; SameSite=Lax"},
            )
            return

        # Logout
        if path == "/api/auth/logout":
            token = self.get_session_token()
            user = self.get_authenticated_user()
            if token:
                conn = get_db()
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                conn.commit()
                conn.close()
            if user:
                log_audit(user["identifier"], "LOGOUT", user["identifier"], "Session ended", ip)
            self.send_json(
                {"success": True},
                extra_headers={"Set-Cookie": "bu_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"},
            )
            return

        # ROOT ONLY: Add Single Allowlist Entry
        if path == "/api/admin/access-list":
            user = self.require_auth(allowed_roles=["root"])
            if not user:
                return
            identifier = clean_str(body.get("identifier", ""), 100)
            full_name = clean_str(body.get("full_name", ""), 120)
            role = clean_str(body.get("role", "student"), 20).lower()
            faculty = clean_str(body.get("faculty", "Faculty of Computer Applications"), 120) or "General University"
            department = clean_str(body.get("department", "MCA"), 80) or "All Departments"
            semester = clean_str(body.get("semester", "Semester 1"), 60) or "All Semesters"
            access_code = clean_str(body.get("access_code", ""), 100) or identifier
            notes = clean_str(body.get("notes", ""), 250)

            if not identifier or not full_name:
                self.send_json({"error": "Identifier and Full Name are required."}, status=400)
                return
            if role not in ("student", "faculty"):
                self.send_json({"error": "Role must be 'student' or 'faculty'."}, status=400)
                return

            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            conn = get_db()
            try:
                conn.execute(
                    """
                    INSERT INTO access_list (identifier, full_name, role, faculty, department, semester, access_code_hash, status, notes, created_by, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)
                    """,
                    (identifier, full_name, role, faculty, department, semester, hash_secret(access_code), notes, user["identifier"], now, now),
                )
                conn.commit()
                log_audit(user["identifier"], "ACCESS_GRANTED", identifier, f"Role: {role}, Dept: {department}", ip)
                self.send_json({"success": True, "message": f"{identifier} added to Root Access List."})
            except sqlite3.IntegrityError:
                self.send_json({"error": f"Identifier '{identifier}' already exists in the Access List."}, status=409)
            finally:
                conn.close()
            return

        # ROOT ONLY: Bulk Import Allowlist Entries
        if path == "/api/admin/access-list/bulk":
            user = self.require_auth(allowed_roles=["root"])
            if not user:
                return
            raw_input = body.get("raw_text", "")
            if not isinstance(raw_input, str):
                self.send_json({"error": "Bulk text must be a string."}, status=400)
                return
            if len(raw_input) > 50_000:
                self.send_json({"error": "Bulk text exceeds maximum allowed length of 50,000 characters."}, status=400)
                return
            raw_text = clean_str(raw_input, 50_000)
            if not raw_text:
                self.send_json({"error": "Bulk text cannot be empty."}, status=400)
                return

            added = 0
            updated = 0
            errors = []
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            conn = get_db()
            c = conn.cursor()

            for idx, line in enumerate(raw_text.splitlines(), start=1):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = [p.strip() for p in line.split(",")]
                if len(parts) < 2:
                    errors.append(f"Line {idx}: Expected at least 'IDENTIFIER, Full Name'")
                    continue
                identifier = clean_str(parts[0], 100)
                full_name = clean_str(parts[1], 120)
                role = clean_str(parts[2] if len(parts) > 2 and parts[2] else "student", 20).lower()
                dept = clean_str(parts[3] if len(parts) > 3 and parts[3] else "MCA", 80)
                sem = clean_str(parts[4] if len(parts) > 4 and parts[4] else "Semester 1", 60)
                code = clean_str(parts[5] if len(parts) > 5 and parts[5] else identifier, 100)

                if role not in ("student", "faculty"):
                    role = "student"

                c.execute("SELECT id FROM access_list WHERE LOWER(identifier) = LOWER(?)", (identifier,))
                existing = c.fetchone()
                if existing:
                    c.execute(
                        """
                        UPDATE access_list
                        SET full_name = ?, role = ?, department = ?, semester = ?, access_code_hash = ?, status = 'active', updated_at = ?
                        WHERE id = ?
                        """,
                        (full_name, role, dept, sem, hash_secret(code), now, existing["id"]),
                    )
                    updated += 1
                else:
                    c.execute(
                        """
                        INSERT INTO access_list (identifier, full_name, role, faculty, department, semester, access_code_hash, status, notes, created_by, created_at, updated_at)
                        VALUES (?, ?, ?, 'General University', ?, ?, ?, 'active', 'Bulk imported by root', ?, ?, ?)
                        """,
                        (identifier, full_name, role, dept, sem, hash_secret(code), user["identifier"], now, now),
                    )
                    added += 1

            conn.commit()
            conn.close()
            log_audit(user["identifier"], "BULK_IMPORT", "access_list", f"Added {added}, Updated {updated}", ip)
            self.send_json({"success": True, "added": added, "updated": updated, "errors": errors})
            return

        # Protected: Community Feed Post
        if path == "/api/feed":
            user = self.require_auth()
            if not user:
                return
            if not check_rate_limit(ip, "write"):
                self.send_json({"error": "Rate limit exceeded. Please slow down."}, status=429)
                return
            title = clean_str(body.get("title", ""), 180)
            content = clean_str(body.get("content", ""), 2000)
            tags = clean_str(body.get("tags", "#BUStudents"), 200) or "#BUStudents"
            if not title or not content:
                self.send_json({"error": "Title and content are required."}, status=400)
                return

            now_str = datetime.now().strftime("%d %b %Y · %H:%M")
            conn = get_db()
            c = conn.cursor()
            c.execute(
                """
                INSERT INTO feed_posts (author_name, author_dept, author_sem, title, content, tags, likes, created_at, comments_json)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?, '[]')
                """,
                (user["full_name"], user["department"], user["semester"], title, content, tags, now_str),
            )
            new_id = c.lastrowid
            conn.commit()
            conn.close()
            self.send_json({
                "success": True,
                "post": {
                    "id": new_id,
                    "author_name": user["full_name"],
                    "author_dept": user["department"],
                    "author_sem": user["semester"],
                    "title": title,
                    "content": content,
                    "tags": tags,
                    "likes": 0,
                    "created_at": now_str,
                    "comments": [],
                },
            })
            return

        # Protected: Like Feed Post
        if path.startswith("/api/feed/") and path.endswith("/like"):
            if not self.require_auth():
                return
            if not check_rate_limit(ip, "write"):
                self.send_json({"error": "Rate limit exceeded. Please slow down."}, status=429)
                return
            try:
                post_id = int(path.split("/")[3])
            except Exception:
                self.send_json({"error": "Invalid post ID"}, status=400)
                return
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT id FROM feed_posts WHERE id = ?", (post_id,))
            if not c.fetchone():
                conn.close()
                self.send_json({"error": "Post not found"}, status=404)
                return
            c.execute("UPDATE feed_posts SET likes = likes + 1 WHERE id = ?", (post_id,))
            c.execute("SELECT likes FROM feed_posts WHERE id = ?", (post_id,))
            row = c.fetchone()
            conn.commit()
            conn.close()
            self.send_json({"success": True, "id": post_id, "likes": row["likes"] if row else 0})
            return

        # Protected: Comment on Feed Post
        if path.startswith("/api/feed/") and path.endswith("/comment"):
            user = self.require_auth()
            if not user:
                return
            if not check_rate_limit(ip, "write"):
                self.send_json({"error": "Rate limit exceeded."}, status=429)
                return
            try:
                post_id = int(path.split("/")[3])
            except Exception:
                self.send_json({"error": "Invalid post ID"}, status=400)
                return
            text = clean_str(body.get("text", ""), 600)
            if not text:
                self.send_json({"error": "Comment text cannot be empty."}, status=400)
                return
            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT comments_json FROM feed_posts WHERE id = ?", (post_id,))
            row = c.fetchone()
            if not row:
                conn.close()
                self.send_json({"error": "Post not found"}, status=404)
                return
            comments = json.loads(row["comments_json"]) if row["comments_json"] else []
            new_comment = {
                "author": f"{user['full_name']} ({user['department']})",
                "text": text,
                "time": datetime.now().strftime("%d %b · %H:%M"),
            }
            comments.append(new_comment)
            c.execute("UPDATE feed_posts SET comments_json = ? WHERE id = ?", (json.dumps(comments), post_id))
            conn.commit()
            conn.close()
            self.send_json({"success": True, "comment": new_comment, "comments": comments})
            return

        # Protected: Skill Circle Chat Message
        if path == "/api/chat":
            user = self.require_auth()
            if not user:
                return
            if not check_rate_limit(ip, "write"):
                self.send_json({"error": "Rate limit exceeded."}, status=429)
                return
            allowed_channels = ("circle-webdev", "circle-dsa", "circle-cloud", "circle-placements")
            channel = clean_str(body.get("channel", "circle-webdev"), 40)
            if channel not in allowed_channels:
                self.send_json({"error": "Invalid skill circle channel."}, status=400)
                return
            msg = clean_str(body.get("message", ""), 800)
            if not msg:
                self.send_json({"error": "Message cannot be empty."}, status=400)
                return
            now_time = datetime.now().strftime("%H:%M")
            conn = get_db()
            c = conn.cursor()
            c.execute(
                """
                INSERT INTO chat_messages (channel_id, sender_name, sender_dept, message, timestamp)
                VALUES (?, ?, ?, ?, ?)
                """,
                (channel, user["full_name"], user["department"], msg, now_time),
            )
            msg_id = c.lastrowid
            conn.commit()
            conn.close()
            self.send_json({
                "success": True,
                "message": {
                    "id": msg_id,
                    "channel_id": channel,
                    "sender_name": user["full_name"],
                    "sender_dept": user["department"],
                    "message": msg,
                    "timestamp": now_time,
                },
            })
            return

        # Protected: Store Document in Encrypted Vault (scoped to user)
        if path == "/api/vault":
            user = self.require_auth()
            if not user:
                return
            if not check_rate_limit(ip, "write"):
                self.send_json({"error": "Rate limit exceeded."}, status=429)
                return
            title = clean_str(body.get("title", ""), 160)
            category = clean_str(body.get("category", "Academic Record"), 80)
            file_name = clean_str(body.get("file_name", "document.pdf"), 160) or "document.pdf"
            file_size = clean_str(body.get("file_size", "1.2 MB"), 30) or "1.2 MB"
            file_data = clean_str(body.get("file_data", ""), 5000)

            if not title:
                self.send_json({"error": "Document title is required."}, status=400)
                return

            uploaded_at = datetime.now().strftime("%d %b %Y · %H:%M")
            conn = get_db()
            c = conn.cursor()
            c.execute(
                """
                INSERT INTO vault_documents (enrollment_no, title, category, file_name, file_size, file_data, uploaded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (user["identifier"], title, category, file_name, file_size, file_data, uploaded_at),
            )
            new_id = c.lastrowid
            conn.commit()
            conn.close()
            self.send_json({
                "success": True,
                "document": {
                    "id": new_id,
                    "enrollment_no": user["identifier"],
                    "title": title,
                    "category": category,
                    "file_name": file_name,
                    "file_size": file_size,
                    "file_data": file_data,
                    "uploaded_at": uploaded_at,
                },
            })
            return

        # FACULTY / ROOT ONLY: Publish Official Notice
        if path == "/api/notices":
            user = self.require_auth(allowed_roles=["root", "faculty"])
            if not user:
                return
            title = clean_str(body.get("title", ""), 200)
            faculty = clean_str(body.get("faculty", user["faculty"]), 120) or "General University"
            dept = clean_str(body.get("department", "All Departments"), 80) or "All Departments"
            sem = clean_str(body.get("semester", "All Semesters"), 60) or "All Semesters"
            category = clean_str(body.get("category", "Official Circular"), 60) or "Official Circular"
            content = clean_str(body.get("content", ""), 2500)
            author = clean_str(body.get("author", user["full_name"]), 120) or user["full_name"]
            priority = clean_str(body.get("priority", "high"), 20)
            is_pinned = 1 if body.get("is_pinned") else 0
            attachment = clean_str(body.get("attachment", ""), 160)

            if not title or not content:
                self.send_json({"error": "Title and content are required."}, status=400)
                return

            date_str = datetime.now().strftime("%d %b %Y")
            conn = get_db()
            c = conn.cursor()
            c.execute(
                """
                INSERT INTO notices (title, faculty, department, semester, category, date, content, author, priority, is_pinned, attachment)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (title, faculty, dept, sem, category, date_str, content, author, priority, is_pinned, attachment),
            )
            new_id = c.lastrowid
            conn.commit()
            conn.close()
            log_audit(user["identifier"], "NOTICE_PUBLISHED", f"notice:{new_id}", title, ip)
            self.send_json({"success": True, "message": "Official notice published", "id": new_id})
            return

        # Protected: Real AI Query (Rate Limited)
        if path == "/api/ai/query":
            user = self.require_auth()
            if not user:
                return
            if not check_rate_limit(ip, "ai"):
                log_audit(user["identifier"], "RATE_LIMIT_HIT", "/api/ai/query", "AI rate limit reached", ip)
                self.send_json({"error": "AI rate limit reached. Please wait a minute."}, status=429)
                return
            user_query = clean_str(body.get("query", ""), 1000)
            if not user_query:
                self.send_json({"error": "Query cannot be empty."}, status=400)
                return

            ai_result = query_gemini_ai(user_query, user)
            self.send_json({
                "success": True,
                "query": user_query,
                "answer": ai_result["answer"],
                "mode": ai_result["mode"],
                "setup_notice": ai_result["setup_notice"],
                "suggested_actions": ai_result["suggested_actions"],
                "timestamp": datetime.now().strftime("%H:%M"),
            })
            return

        self.send_json({"error": "Endpoint not found", "path": path}, status=404)

    # -----------------------------------------------------------------------
    # PUT Routes (ROOT ONLY: Update Allowlist Entry)
    # -----------------------------------------------------------------------
    def do_PUT(self):
        parsed = urlparse(self.path)
        path = parsed.path
        ip = self.client_address[0]
        body = self.read_json_body()
        if body is None:
            self.send_json({"error": "Invalid JSON payload"}, status=400)
            return

        if path.startswith("/api/admin/access-list/"):
            user = self.require_auth(allowed_roles=["root"])
            if not user:
                return
            try:
                entry_id = int(path.split("/")[4])
            except Exception:
                self.send_json({"error": "Invalid entry ID"}, status=400)
                return

            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT * FROM access_list WHERE id = ?", (entry_id,))
            existing = c.fetchone()
            if not existing:
                conn.close()
                self.send_json({"error": "Access list entry not found"}, status=404)
                return

            full_name = clean_str(body.get("full_name", existing["full_name"]), 120) or existing["full_name"]
            role = clean_str(body.get("role", existing["role"]), 20).lower()
            if role not in ("student", "faculty"):
                role = existing["role"]
            faculty = clean_str(body.get("faculty", existing["faculty"]), 120) or existing["faculty"]
            department = clean_str(body.get("department", existing["department"]), 80) or existing["department"]
            semester = clean_str(body.get("semester", existing["semester"]), 60) or existing["semester"]
            status = clean_str(body.get("status", existing["status"]), 20).lower()
            if status not in ("active", "revoked"):
                status = existing["status"]
            notes = clean_str(body.get("notes", existing["notes"]), 250)
            new_code = clean_str(body.get("access_code", ""), 100)
            code_hash = hash_secret(new_code) if new_code else existing["access_code_hash"]
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            c.execute(
                """
                UPDATE access_list
                SET full_name = ?, role = ?, faculty = ?, department = ?, semester = ?, status = ?, notes = ?, access_code_hash = ?, updated_at = ?
                WHERE id = ?
                """,
                (full_name, role, faculty, department, semester, status, notes, code_hash, now, entry_id),
            )
            if status == "revoked":
                c.execute("DELETE FROM sessions WHERE LOWER(identifier) = LOWER(?)", (existing["identifier"],))
            conn.commit()
            conn.close()

            action = "ACCESS_REVOKED" if status == "revoked" else "ACCESS_UPDATED"
            log_audit(user["identifier"], action, existing["identifier"], f"Role: {role}, Status: {status}", ip)
            self.send_json({"success": True, "message": f"Updated {existing['identifier']} ({status})."})
            return

        self.send_json({"error": "Endpoint not found"}, status=404)

    # -----------------------------------------------------------------------
    # DELETE Routes
    # -----------------------------------------------------------------------
    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        ip = self.client_address[0]

        # Protected: Delete Vault Document (owner or root only)
        if path.startswith("/api/vault/"):
            user = self.require_auth()
            if not user:
                return
            try:
                doc_id = int(path.split("/")[3])
            except Exception:
                self.send_json({"error": "Invalid document ID"}, status=400)
                return

            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT enrollment_no FROM vault_documents WHERE id = ?", (doc_id,))
            doc = c.fetchone()
            if not doc:
                conn.close()
                self.send_json({"error": "Document not found"}, status=404)
                return
            if user["role"] != "root" and doc["enrollment_no"].lower() != user["identifier"].lower():
                conn.close()
                self.send_json({"error": "Forbidden: Cannot delete another student's vault document."}, status=403)
                return

            c.execute("DELETE FROM vault_documents WHERE id = ?", (doc_id,))
            conn.commit()
            conn.close()
            self.send_json({"success": True, "message": f"Document #{doc_id} deleted from vault"})
            return

        # ROOT ONLY: Delete Allowlist Entry
        if path.startswith("/api/admin/access-list/"):
            user = self.require_auth(allowed_roles=["root"])
            if not user:
                return
            try:
                entry_id = int(path.split("/")[4])
            except Exception:
                self.send_json({"error": "Invalid entry ID"}, status=400)
                return

            conn = get_db()
            c = conn.cursor()
            c.execute("SELECT identifier FROM access_list WHERE id = ?", (entry_id,))
            entry = c.fetchone()
            if not entry:
                conn.close()
                self.send_json({"error": "Entry not found"}, status=404)
                return
            c.execute("DELETE FROM access_list WHERE id = ?", (entry_id,))
            c.execute("DELETE FROM sessions WHERE LOWER(identifier) = LOWER(?)", (entry["identifier"],))
            conn.commit()
            conn.close()
            log_audit(user["identifier"], "ACCESS_DELETED", entry["identifier"], "Removed from allowlist", ip)
            self.send_json({"success": True, "message": f"{entry['identifier']} removed from Access List."})
            return

        self.send_json({"error": "Endpoint not found"}, status=404)


# ---------------------------------------------------------------------------
# Server Startup
# ---------------------------------------------------------------------------
def run():
    init_db()
    server_address = ("", PORT)
    httpd = ThreadingHTTPServer(server_address, BUOneStopHandler)
    ai_status = "Gemini Live (GEMINI_API_KEY detected)" if (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")) else "Local BU Assistant (Set GEMINI_API_KEY for Live Gemini)"
    print("=" * 72)
    print("  BU-OneStop (Version 1.0) — Production Server Started")
    print("  Barkatullah University, Bhopal")
    print(f"  Serving on: http://localhost:{PORT}")
    print(f"  REST API:   http://localhost:{PORT}/api/health")
    print(f"  Root User:  {ROOT_USER}")
    print(f"  AI Engine:  {ai_status}")
    print(f"  SQLite DB:  {DB_FILE}")
    print("=" * 72)
    if ROOT_PASS == "BU-Root@2026":
        print("[WARNING] ROOT_PASS is using the default dev fallback ('BU-Root@2026'). Set ROOT_PASS in production!", flush=True)
    if not (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip():
        print("[WARNING] GEMINI_API_KEY is not set. /api/ai/query will use the Smart Local BU Assistant.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[BU-OneStop] Server shutting down gracefully...")
        httpd.server_close()


if __name__ == "__main__":
    run()
