# URLShield – URL Threat Scanner

Stack: Python · FastAPI · scikit-learn · Pandas/NumPy · MySQL (Workbench) / SQLite · HTML/CSS/JS + Chart.js · VirusTotal / Google Safe Browsing

## Setup
1. `pip install -r requirements.txt`
2. In MySQL Workbench run `schema.sql` (creates the `urlshield` database).
3. Copy `.env.example` to `.env`, set your MySQL password (and optional VirusTotal / Safe Browsing keys).
   Leave `DATABASE_URL` empty to use local SQLite instead.
4. Train the model (one time, ~2-5 min): `python backend/train_model.py`
5. Run: `cd backend && uvicorn main:app --reload`  → open http://127.0.0.1:8000
