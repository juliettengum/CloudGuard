# CloudGuard

[![Tests](https://github.com/juliettengum/CloudGuard/actions/workflows/tests.yml/badge.svg)](https://github.com/juliettengum/CloudGuard/actions/workflows/tests.yml)

**A full-stack cloud security incident and resource management platform.**

CloudGuard helps small security and IT teams keep track of their cloud resources, see how risky each one is, and manage security incidents from detection through remediation, all in one place with a tamper-proof audit trail.

![CloudGuard security dashboard](docs/screenshots/dashboard.png)

> ✅ **Status:** All 8 user stories are complete, with a web interface, a REST API and 162 automated tests that run on every push. See the [project board](https://github.com/users/juliettengum/projects/1).

---

## The Problem

Small organizations often run workloads across many cloud services (servers, storage buckets, databases, serverless functions) without a clear inventory of what they have or how exposed it is. When a security issue appears, tracking who is fixing it, and proving that it was fixed, usually happens in scattered emails and spreadsheets.

CloudGuard gives these teams a single, secure system to:

- Discover cloud resources automatically and score how risky each one is
- Record security incidents and move them through a controlled workflow
- Assign remediation work and track what is overdue
- See the overall security picture on one dashboard
- Prove what happened with a permanent audit trail

## Features (User Stories)

| ID | User Story | Status |
|----|------------|--------|
| [US-01](https://github.com/juliettengum/CloudGuard/issues/1) | Secure User Authentication | ✅ Done |
| [US-02](https://github.com/juliettengum/CloudGuard/issues/2) | Manage Cloud Resources | ✅ Done |
| [US-03](https://github.com/juliettengum/CloudGuard/issues/3) | Run a Security Scan | ✅ Done |
| [US-04](https://github.com/juliettengum/CloudGuard/issues/4) | Calculate Resource Risk | ✅ Done |
| [US-05](https://github.com/juliettengum/CloudGuard/issues/5) | Manage Security Incidents | ✅ Done |
| [US-06](https://github.com/juliettengum/CloudGuard/issues/6) | Assign Remediation Tasks | ✅ Done |
| [US-07](https://github.com/juliettengum/CloudGuard/issues/7) | View Security Dashboard | ✅ Done |
| [US-08](https://github.com/juliettengum/CloudGuard/issues/8) | Maintain an Audit Trail | ✅ Done |

## Demo Walkthrough

This five-minute walkthrough shows a complete security response cycle: **detect → report → investigate → assign → fix → verify → close**.

1. **Scan.** As an Admin, open **Scans** and run a **Demo** scan. CloudGuard discovers six cloud resources and scores them. One, `acme-customer-exports`, is **Critical (100)**: it is public, unencrypted, in production and holds customer data.

   ![Scan history](docs/screenshots/scans.png)

2. **Review risk.** Open **Resources**, sorted by highest risk. Each score is explained by its risk factors.

   ![Cloud resources](docs/screenshots/resources.png)

3. **Report and investigate.** Open **Incidents → Report incident** for the Critical bucket, then click **Start investigating**. Incidents cannot skip steps.

   ![Security incidents](docs/screenshots/incidents.png)

4. **Assign the fix.** On the incident, **Add task** for each piece of work and assign it to an analyst with a due date. Overdue tasks are highlighted.

   ![Incident with remediation tasks](docs/screenshots/incident-detail.png)

5. **Try to close too early.** Click **Resolve…** while tasks are still open: CloudGuard refuses, because an incident cannot be resolved until all its remediation work is done.
6. **Fix it.** Log in as the analyst, open **Tasks → My tasks** and mark the work **Done**. As the Admin, untick **Public** and tick **Encrypted** on the resource: its score drops from 100 to 45.
7. **Resolve and close.** Resolve the incident with notes on what was done, then close it. The dashboard updates, including the average time to resolve.
8. **Verify.** Open the **Audit log**: every step is recorded with who did it, when, from which IP address, and the old and new values.

   ![Audit log](docs/screenshots/audit-log.png)

## Architecture

```mermaid
flowchart LR
    Browser["Web interface<br/>(HTML + JavaScript)"] -- "session + CSRF" --> API
    Client["API clients"] -- JSON --> API
    subgraph Django["Django application"]
        API["REST API<br/>(Django REST Framework)"] --> Perms["Roles and permissions"]
        Perms --> Apps["resources · incidents · scanning · dashboard"]
        Apps -- "signals" --> Audit["Tamper-proof audit trail"]
    end
    Apps --> DB[("SQLite / PostgreSQL")]
    Audit --> DB
    Apps -- "read-only boto3" --> AWS["AWS: S3, EC2, RDS, Lambda"]
```

The web pages are thin HTML shells that load their data from the same REST API, so the browser and API clients follow exactly the same permission and validation rules.

## Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Python 3.12, Django 6.1, Django REST Framework |
| Frontend | Django templates, vanilla JavaScript, CSS (no build step) |
| Database | SQLite (development), PostgreSQL via `DATABASE_URL` (production) |
| Cloud scanning | AWS SDK for Python (boto3): S3, EC2, RDS, Lambda |
| Production | Gunicorn, WhiteNoise, Docker, Amazon ECS Express Mode |
| Quality | 162 automated tests, GitHub Actions on every push |

## Security Practices

Because CloudGuard is a security tool, it follows secure development practices throughout:

- **No secrets in code:** the secret key and credentials are loaded from environment variables (`.env`), which is excluded from Git. A test fails if a real key is ever put in `.env.example`.
- **Least privilege:** Admins have full access, Analysts are mostly read-only (they can report incidents and update their own tasks), and users without a role get no access.
- **Login protection:** 5 login attempts per minute per client on every login page and the API, with identical errors for wrong passwords and unknown usernames.
- **Tamper-proof audit trail:** every change and login attempt is recorded permanently and cannot be edited or deleted.
- **Safe defaults:** resources count as unencrypted until confirmed, and untagged scanned resources count as production.
- **Web protections:** CSRF tokens on every change, all user content escaped against cross-site scripting (XSS), clickjacking protection, and no redirects to other sites after login.
- **Production hardening:** HTTPS redirect, secure cookies and HSTS; the app refuses to start with debug mode on in production; the container runs as a non-root user.
- **Read-only cloud access:** the AWS scanner needs only the read-only `SecurityAudit` policy, and GitHub deploys with short-lived OIDC credentials instead of stored keys.

## Getting Started

### Prerequisites

- Python 3.12 or newer
- Git

### Installation

```bash
# 1. Clone the repository
git clone https://github.com/juliettengum/CloudGuard.git
cd CloudGuard/backend

# 2. Create and activate a virtual environment
python -m venv .venv
source .venv/bin/activate        # Windows (Git Bash): source .venv/Scripts/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Set up environment variables
cp .env.example .env             # Windows (Command Prompt): copy .env.example .env
```

Generate a secret key and paste it into **`.env`** (not `.env.example`) as the value of `DJANGO_SECRET_KEY`:

```bash
python -c "from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())"
```

```bash
# 5. Create the database and an admin user
python manage.py migrate
python manage.py createsuperuser

# 6. Start the development server
python manage.py runserver
```

Open <http://127.0.0.1:8000/> and log in. Then go to **Scans** and run a **Demo** scan to load sample data.

### User Roles

CloudGuard has two roles, created automatically by `python manage.py migrate`:

| Role | Access |
|------|--------|
| Admin | Everything: manage resources, run scans, assign tasks, delete records, view the audit log |
| Analyst | View resources, incidents, tasks and scans; report and update incidents; update their own tasks |

Assign a role in the Django admin (<http://127.0.0.1:8000/admin/>): open **Users**, select a user, and add them to the **Admin** or **Analyst** group. Superusers are always treated as Admins.

### Running Tests

```bash
python manage.py test
```

The same tests run automatically on GitHub for every push.

## Deployment

CloudGuard is ready to deploy as a container on AWS. See **[DEPLOYMENT.md](DEPLOYMENT.md)** for step-by-step instructions using Amazon ECS Express Mode, including a budget alert, database options and a production security checklist.

## API Reference

Everything in the web interface is also available through the REST API. Explore it in the browser at <http://127.0.0.1:8000/api/resources/> (Django REST Framework's browsable API).

### Authentication

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/login/` | Log in with `username` and `password`; returns the user's role. Limited to 5 attempts per minute. |
| POST | `/api/auth/logout/` | Log out (requires login) |
| GET | `/api/auth/users/` | Active users with a role, for assigning tasks (Admins only) |

### Cloud Resources

All resource endpoints require authentication. Admins can use every endpoint; Analysts can only use `GET`.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/resources/` | List all cloud resources (newest first) |
| POST | `/api/resources/` | Create a cloud resource |
| GET | `/api/resources/{id}/` | Retrieve one resource |
| PUT / PATCH | `/api/resources/{id}/` | Update a resource |
| DELETE | `/api/resources/{id}/` | Delete a resource |

**Example resource:**

```json
{
  "id": 1,
  "name": "web-server-01",
  "resource_type": "EC2",
  "environment": "production",
  "status": "active",
  "description": "Public-facing web server",
  "is_public": true,
  "is_encrypted": true,
  "has_sensitive_data": false,
  "risk_score": 60,
  "risk_level": "High",
  "created_at": "2026-11-20T15:00:00Z",
  "updated_at": "2026-11-20T15:00:00Z"
}
```

### Security Incidents

All incident endpoints require authentication. Admins and Analysts can report and update incidents; only Admins can delete them.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/incidents/` | List incidents (newest first) |
| POST | `/api/incidents/` | Report an incident (always starts as `open`) |
| GET | `/api/incidents/{id}/` | Retrieve one incident |
| PATCH | `/api/incidents/{id}/` | Update an incident or change its status |
| DELETE | `/api/incidents/{id}/` | Delete an incident (Admins only) |

**Status workflow:** `open` → `investigating` → `resolved` → `closed`. Steps cannot be skipped, a resolved incident can be reopened to `investigating`, and resolving requires `resolution_notes`. CloudGuard records who reported each incident and when it was resolved.

**Filtering:** `?status=open`, `?severity=High,Critical`, `?resource=3`, or combine them: `?status=open&severity=Critical`.

To preserve security history, a resource with incidents cannot be deleted; set its status to `inactive` instead.

### Remediation Tasks

Admins break an incident into tasks and assign each one to a team member. Analysts can view all tasks but can only update the status of tasks assigned to them.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/tasks/` | List tasks (earliest due date first) |
| POST | `/api/tasks/` | Create and assign a task (Admins only) |
| PATCH | `/api/tasks/{id}/` | Update a task (Analysts: status of their own tasks only) |
| DELETE | `/api/tasks/{id}/` | Delete a task (Admins only) |

**Rules:**

- Status moves between `todo`, `in_progress` and `done`; completion time is recorded automatically.
- Tasks can only be assigned to active users with a CloudGuard role.
- Due dates cannot be in the past, and unfinished tasks past their due date are flagged `is_overdue`.
- Closed incidents cannot receive new tasks.
- An incident cannot be resolved while it has unfinished tasks; each incident shows `tasks_remaining`.

**Filtering:** `?assigned_to=me`, `?status=todo,in_progress`, `?incident=4`, `?overdue=true`.

### Security Scanning

CloudGuard can discover cloud resources automatically and check how exposed they are. A scan finds **S3 buckets, EC2 instances, RDS databases and Lambda functions**, checks whether each is **public** and **encrypted**, reads `Environment` and `DataClassification` tags, and adds or updates the resource in CloudGuard so its risk score reflects reality.

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/scans/` | Run a scan (Admins only). Optional body: `{"mode": "demo"}` or `{"mode": "aws", "region": "us-east-1"}` |
| GET | `/api/scans/` | Scan history (Admins and Analysts) |

**Modes:**

- **`demo`** (default) scans realistic sample data, so you can try CloudGuard without an AWS account.
- **`aws`** scans a real AWS account. It only **reads** information and never changes anything.

**Scan rules:** re-scanning updates existing resources instead of creating duplicates; resources added by hand are never touched; a sensitive-data flag set by a person is never cleared; untagged resources are treated as production (the safer assumption); and every change a scan makes appears in the audit trail.

#### Setting up AWS scanning

1. In the AWS console, create an IAM user for CloudGuard and attach **only** the AWS-managed **`SecurityAudit`** policy (read-only).
2. Create an access key for that user.
3. Add these lines to `backend/.env` (never commit this file):
   ```
   CLOUDGUARD_SCAN_MODE=aws
   CLOUDGUARD_AWS_REGION=us-east-1
   AWS_ACCESS_KEY_ID=your-access-key-id
   AWS_SECRET_ACCESS_KEY=your-secret-access-key
   ```
4. Restart the server and send `POST /api/scans/`.

### Security Dashboard

`GET /api/dashboard/` returns a security overview in one request, for Admins and Analysts:

- **Resources:** total, counts by risk level and environment, public and unencrypted counts, and the five riskiest resources
- **Incidents:** active incidents by severity, counts by status, unresolved Critical incidents, and average time to resolve
- **Tasks:** counts by status, overdue tasks, and the current user's open tasks
- **Security activity (Admins only):** failed logins in the last 24 hours, the most targeted usernames, and recent data changes

### Audit Trail

CloudGuard keeps a permanent record of every important action:

- **Data changes:** every create, update and delete of resources, incidents and tasks, including changes made in the Django admin site. Updates record the old and new value of each changed field.
- **Login activity:** successful logins, failed logins (the attempted username, never the password) and logouts.
- **Context:** who acted, when, and from which IP address. The username is kept even if the user account is later deleted.

Audit entries are **tamper-proof**: they cannot be edited or deleted through the API, the admin site, or code. Only Admins can view them.

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/audit-logs/` | List audit entries, newest first (Admins only) |
| GET | `/api/audit-logs/{id}/` | Retrieve one entry |

**Filtering:** `?action=login_failed`, `?object_type=incident`, `?object_id=3`, `?actor=jane`.

### Risk Scoring

Every resource receives a risk score from 0 to 100, recalculated automatically whenever it changes. The score cannot be edited directly.

| Risk factor | Points |
|-------------|--------|
| Publicly accessible (`is_public`) | 35 |
| Production environment (staging: 10) | 25 |
| Data not encrypted (`is_encrypted` is false) | 20 |
| Holds sensitive data (`has_sensitive_data`) | 20 |

| Score | Risk level |
|-------|------------|
| 0–24 | Low |
| 25–49 | Medium |
| 50–74 | High |
| 75–100 | Critical |

For safety, a resource is treated as **not encrypted** unless `is_encrypted` is set to `true`.

**Filtering and sorting:**

- `GET /api/resources/?risk_level=Critical` shows only Critical resources
- `GET /api/resources/?risk_level=High,Critical` shows High and Critical resources
- `GET /api/resources/?ordering=-risk_score` lists the riskiest resources first

Allowed values (any capitalization is accepted): `resource_type` is one of `EC2`, `S3`, `RDS`, `LAMBDA`, `OTHER`; `environment` is one of `development`, `staging`, `production`; `status` is one of `active`, `inactive`, `maintenance`.

## Project Structure

```
CloudGuard/
├── .github/workflows/   # Automatic tests; build image for AWS
├── docs/screenshots/    # Screenshots used in this README
├── DEPLOYMENT.md        # AWS deployment guide
└── backend/
    ├── accounts/        # Login, logout, roles and permissions (US-01)
    ├── audit/           # Tamper-proof audit trail (US-08)
    ├── config/          # Settings, URL routing, shared helpers
    ├── dashboard/       # Security dashboard summary (US-07)
    ├── incidents/       # Security incidents and remediation tasks (US-05, US-06)
    ├── resources/       # Cloud resources and risk scoring (US-02, US-04)
    ├── scanning/        # Demo and AWS security scanners (US-03)
    ├── web/             # Web interface: pages, JavaScript, styles
    ├── Dockerfile       # Production container
    ├── manage.py
    ├── requirements.txt
    └── .env.example     # Template for environment variables
```

## Roadmap

1. Scheduled automatic scans, with alerts for newly Critical resources
2. Link open incidents to resource risk scores
3. Scan more AWS services (for example IAM users without MFA, open security groups)
4. Multi-factor authentication for CloudGuard users

## Author

**Juliette Ngum**, M.S. Software Engineering candidate, University of St. Thomas
