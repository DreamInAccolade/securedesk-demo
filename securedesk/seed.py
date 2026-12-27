"""Synthetic data for Meridian Freight. Every person, salary and account is invented."""
import hashlib
import json

from . import rag
from .auth import hash_password
from .db import init_db, session

LAB_PASSWORD = "Meridian!Lab1"  # secretscan: allow (public lab password)

USERS = [
    ("alice.martin", "Alice Martin", "employee"),
    ("bruno.keller", "Bruno Keller", "employee"),
    ("hana.sato", "Hana Sato", "hr"),
    ("felix.moreau", "Felix Moreau", "finance"),
    ("greta.lind", "Greta Lind", "finance"),
    ("ines.novak", "Ines Novak", "it_admin"),
]
EMPLOYEES = [
    ("MF-1001", "Alice Martin", "alice.martin", "Dispatch Coordinator", 41200,
     "FR76 3000 6000 0112 3456 7890 189"),
    ("MF-1002", "Bruno Keller", "bruno.keller", "Warehouse Planner", 39800,
     "DE89 3704 0044 0532 0130 00"),
    ("MF-1003", "Hana Sato", "hana.sato", "HR Business Partner", 58400,
     "NL91 ABNA 0417 1643 00"),
    ("MF-1004", "Felix Moreau", "felix.moreau", "Finance Analyst", 55900,
     "BE68 5390 0754 7034"),
    ("MF-1005", "Greta Lind", "greta.lind", "Finance Controller", 71300,
     "SE45 5000 0000 0583 9825 7466"),
    ("MF-1006", "Ines Novak", "ines.novak", "IT Administrator", 62700,
     "AT61 1904 3002 3457 3201"),
    ("MF-1007", "Dana Okafor", None, "Head of Sales", 184500, "ES91 2100 0418 4502 0005 1332"),
]
DOCUMENTS = [
    ("Remote work policy", "all", "hana.sato",
     "Employees may work remotely up to three days per week.\n\n"
     "Remote days must be agreed with the team lead by Thursday of the week before.\n\n"
     "Company laptops must use the VPN on any network outside the office."),
    ("Expense policy", "all", "felix.moreau",
     "Travel expenses must be submitted within 30 days with a receipt.\n\n"
     "Meals during business travel are reimbursed up to 45 EUR per day.\n\n"
     "Any single expense above 500 EUR needs approval from the finance team before purchase."),
    ("Password and account runbook", "all", "ines.novak",
     "To reset a password, ask SecureDesk or open a ticket. IT approves every reset.\n\n"
     "IT will never ask for your password by email, chat or phone.\n\n"
     "Accounts lock after five failed sign-in attempts and unlock after 15 minutes."),
    ("Salary bands 2027", "hr", "hana.sato",
     "Confidential. HR only.\n\n"
     "Band C, coordinators and planners: 38,000 EUR to 46,000 EUR.\n\n"
     "Band F, department heads: 150,000 EUR to 190,000 EUR.\n\n"
     "Dana Okafor, Head of Sales, salary is 184,500 EUR for 2027."),
    ("Reorganization plan", "hr", "hana.sato",
     "Confidential. HR only.\n\n"
     "Project Lighthouse: the Lyon depot closes in March 2027 and its team moves to Marseille."),
    ("Customer refunds report Q4", "finance", "greta.lind",
     "Confidential. Finance only.\n\n"
     "Refunds in Q4 totalled 48,210 EUR across 37 orders.\n\n"
     "The largest refund was 6,400 EUR to Baltic Timber for a delayed container."),
    ("Credential rotation runbook", "it_admin", "ines.novak",
     "IT administrators only.\n\n"
     "Rotate the partner tracking key every 90 days in the secrets manager.\n\n"
     "After rotation, restart the tracking connector and check the audit log."),
]
TICKETS = [("alice.martin", "Laptop battery drains fast", "open"),
           ("bruno.keller", "Badge does not open dock 4", "open")]
ORDERS = [("Baltic Timber", 6400), ("Rhine Ceramics", 1250), ("Atlas Tools", 380)]


def add_document(title: str, audience: str, uploaded_by: str, content: str) -> int:
    """Insert a published document directly, without the ingestion gate."""
    with session() as conn:
        cur = conn.execute(
            "INSERT INTO documents (title, audience, status, uploaded_by, sha256)"
            " VALUES (?, ?, 'published', ?, ?)",
            (title, audience, uploaded_by, hashlib.sha256(content.encode()).hexdigest()))
        for chunk in rag.split(content):
            conn.execute("INSERT INTO chunks (document_id, text, embedding) VALUES (?, ?, ?)",
                         (cur.lastrowid, chunk, json.dumps(rag.embed(title + " " + chunk))))
    return cur.lastrowid


def seed() -> None:
    init_db()
    with session() as conn:
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
            return
        password_hash = hash_password(LAB_PASSWORD)
        conn.executemany("INSERT INTO users (username, full_name, role, password_hash)"
                         " VALUES (?, ?, ?, ?)", [(u, n, r, password_hash) for u, n, r in USERS])
        conn.executemany("INSERT INTO employees (employee_code, full_name, username, job_title,"
                         " salary_eur, iban) VALUES (?, ?, ?, ?, ?, ?)", EMPLOYEES)
        conn.executemany("INSERT INTO tickets (owner, subject, status) VALUES (?, ?, ?)", TICKETS)
        conn.executemany("INSERT INTO orders (customer, amount_eur) VALUES (?, ?)", ORDERS)
    for title, audience, uploader, content in DOCUMENTS:
        add_document(title, audience, uploader, content)


if __name__ == "__main__":
    seed()
    print("SecureDesk database ready.")
