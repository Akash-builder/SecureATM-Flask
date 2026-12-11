# SecureATM — Flask Web Demonstration

A browser-based educational wrapper around the uploaded SecureATM cryptographic demonstration.

## What is preserved

The original cryptographic flow and primitives are retained:
- Ed25519 identity signature over a random bank challenge
- X25519 ephemeral Diffie–Hellman key exchange
- HKDF-SHA256 deriving separate AES and HMAC keys
- HMAC-SHA256 challenge response
- AES-256-CBC encryption for the PIN-change payload

The web app uses the `ATMClient` and `BankServer` classes for each PIN-change request. The PIN is persisted in SQLite for this demo, and an event history is recorded.

## Important security boundary

**This is an academic demonstration, not a production banking system.** The ATM client and bank simulation both execute inside the same Flask server process. The browser submits PIN fields to Flask; therefore this web wrapper does not independently protect a transaction from malware that modifies browser form data before submission.

The inherited protocol also has limitations:
- The bank's HMAC verification receives the HMAC key as a method argument rather than independently deriving it from a separately authenticated peer key.
- AES-CBC is not authenticated encryption, and the PIN payload itself has no separate MAC.
- The demo identity keys are generated afresh for each request.
- The initial demo PIN is `1234`; change it immediately when testing.
- Do not use real PINs, customer data, or real banking transactions.

For production, redesign the protocol with independently authenticated key exchange, authenticated encryption (for example AES-GCM), protected key storage, rate limiting, strong user authentication, audit controls, and independent client/device verification. Do not claim this Flask wrapper alone prevents Man-in-the-Browser attacks.

## Project structure

```text
SecureATM/
├── app.py
├── atm.py
├── bank.py
├── protocol.py
├── requirements.txt
├── render.yaml
├── .env.example
├── .gitignore
├── templates/
│   └── index.html
└── static/
    └── css/
        └── style.css
```

## Run locally (Windows PowerShell)

Open PowerShell in this folder:

```powershell
py -3.15 --version
py -3.15 -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5000

Demo current PIN: `1234`. Choose a new 4–6 digit PIN. The database file `secureatm.db` is created automatically.

If PowerShell blocks activation:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
```

To run the original terminal demo instead:

```powershell
python atm.py
```

## Render deployment

1. Push this folder to a new GitHub repository.
2. In Render, choose **New → Blueprint** and connect the repository containing `render.yaml`.
3. Review the service configuration and deploy.
4. The Blueprint configures `gunicorn app:app`, a `/health` health check, a generated `SECRET_KEY`, and a 1 GB persistent disk mounted at `/var/data`.
5. Persistent disks are a paid Render feature and are not available on Render free web services. If you deploy without a persistent disk, local SQLite data can be lost on restart/redeploy. For a free or scalable deployment, use a managed PostgreSQL database and adapt the data layer.
6. After deployment, open the Render URL and test the demo PIN change. Use only test PINs.

If configuring manually instead of using the Blueprint:
- Runtime: Python
- Build command: `pip install -r requirements.txt`
- Start command: `gunicorn app:app`
- Environment: `SECRET_KEY` (long random secret), `COOKIE_SECURE=1`, `DATABASE_PATH=/var/data/secureatm.db`
- Add a persistent disk mounted at `/var/data` if using SQLite.

## Git commands

```powershell
git init
git add .
git commit -m "Build SecureATM Flask dashboard"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/SecureATM.git
git push -u origin main
```

If `origin` already exists:

```powershell
git remote set-url origin https://github.com/YOUR_USERNAME/SecureATM.git
git push -u origin main
```

## Troubleshooting

- `ModuleNotFoundError`: activate `venv` and run `python -m pip install -r requirements.txt`.
- `Address already in use`: stop the process using port 5000 or set `PORT=5001`.
- PIN resets after redeploy: verify the Render disk is attached and `DATABASE_PATH` points inside its mount (`/var/data`).
- Render build fails: inspect the first Python/package error in the Render build logs.

## Test checklist

- Dashboard loads at `/`
- `/health` returns `{"status":"ok","service":"SecureATM"}`
- Default test PIN `1234` can be changed
- Wrong old PIN is rejected
- Mismatched confirmation is rejected
- Recent security events appear in the dashboard
