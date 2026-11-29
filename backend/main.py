import os, json, secrets, hashlib, csv, io
from collections import Counter
from fastapi import FastAPI, Depends, HTTPException, Header
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel, EmailStr, Field
from sqlalchemy.orm import Session as DB
import db as D
import analyzer

app = FastAPI(title="URLShield")
FRONT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend")
D.init_db()


def get_db():
    s = D.SessionLocal()
    try:
        yield s
    finally:
        s.close()


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return f"{salt}${hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), 200_000).hex()}"


def check_pw(pw, stored):
    return secrets.compare_digest(hash_pw(pw, stored.split("$")[0]), stored)


def current_user(authorization: str = Header(None), s: DB = Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    sess = s.get(D.Session, authorization[7:])
    if not sess:
        raise HTTPException(401, "Session expired")
    return s.get(D.User, sess.user_id)


class SignUp(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=6, max_length=100)


class Login(BaseModel):
    email: EmailStr
    password: str


class ScanReq(BaseModel):
    url: str = Field(min_length=3, max_length=2000)


def issue(s: DB, user):
    t = secrets.token_hex(32)
    s.add(D.Session(token=t, user_id=user.id))
    s.commit()
    return {"token": t, "user": {"name": user.name, "email": user.email}}


@app.post("/api/signup")
def signup(b: SignUp, s: DB = Depends(get_db)):
    email = b.email.lower()
    if s.query(D.User).filter_by(email=email).first():
        raise HTTPException(400, "Email already registered")
    u = D.User(name=b.name.strip(), email=email, password_hash=hash_pw(b.password))
    s.add(u); s.commit()
    return issue(s, u)


@app.post("/api/login")
def login(b: Login, s: DB = Depends(get_db)):
    u = s.query(D.User).filter_by(email=b.email.lower()).first()
    if not u or not check_pw(b.password, u.password_hash):
        raise HTTPException(401, "Invalid email or password")
    return issue(s, u)


@app.post("/api/logout")
def logout(authorization: str = Header(None), s: DB = Depends(get_db)):
    if authorization:
        sess = s.get(D.Session, authorization[7:])
        if sess:
            s.delete(sess); s.commit()
    return {"ok": True}


@app.get("/api/me")
def me(u=Depends(current_user)):
    return {"name": u.name, "email": u.email}


@app.post("/api/scan")
def scan(b: ScanReq, u=Depends(current_user), s: DB = Depends(get_db)):
    report = analyzer.scan(b.url)
    row = D.Scan(user_id=u.id, url=report["url"][:2048], verdict=report["verdict"], category=report["category"],
                 safety_score=report["safety_score"], report=json.dumps(report))
    s.add(row); s.commit()
    report["id"] = row.id
    report["scanned_at"] = row.created_at.isoformat() + "Z"
    return report


@app.get("/api/scans/{sid}")
def get_scan(sid: int, u=Depends(current_user), s: DB = Depends(get_db)):
    r = s.query(D.Scan).filter_by(id=sid, user_id=u.id).first()
    if not r:
        raise HTTPException(404, "Not found")
    rep = json.loads(r.report); rep["id"] = r.id; rep["scanned_at"] = r.created_at.isoformat() + "Z"
    return rep


@app.get("/api/history")
def history(u=Depends(current_user), s: DB = Depends(get_db)):
    rows = s.query(D.Scan).filter_by(user_id=u.id).order_by(D.Scan.created_at.desc()).limit(500).all()
    return [{"id": r.id, "url": r.url, "verdict": r.verdict, "category": r.category,
             "safety_score": r.safety_score, "created_at": r.created_at.isoformat() + "Z"} for r in rows]


@app.get("/api/history.csv")
def history_csv(token: str, s: DB = Depends(get_db)):
    sess = s.get(D.Session, token)
    if not sess:
        raise HTTPException(401)
    rows = s.query(D.Scan).filter_by(user_id=sess.user_id).order_by(D.Scan.created_at.desc()).all()
    buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["id", "url", "verdict", "category", "safety_score", "scanned_at"])
    for r in rows:
        w.writerow([r.id, r.url, r.verdict, r.category, r.safety_score, r.created_at])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": "attachment; filename=scan_history.csv"})


@app.get("/api/stats")
def stats(u=Depends(current_user), s: DB = Depends(get_db)):
    rows = s.query(D.Scan).filter_by(user_id=u.id).order_by(D.Scan.created_at).all()
    verdicts = Counter(r.verdict for r in rows)
    daily = {}
    for r in rows:
        daily.setdefault(r.created_at.strftime("%Y-%m-%d"), []).append(r.safety_score)
    return {
        "total": len(rows),
        "avg_score": round(sum(r.safety_score for r in rows) / len(rows), 1) if rows else 0,
        "verdicts": {k: verdicts.get(k, 0) for k in ("Safe", "Suspicious", "Dangerous")},
        "categories": dict(Counter(r.category for r in rows)),
        "trend": [{"date": d, "avg": round(sum(v) / len(v), 1), "count": len(v)} for d, v in daily.items()],
        "recent_scores": [{"id": r.id, "score": r.safety_score} for r in rows[-20:]],
        "model_ready": analyzer.load_model() is not None,
    }


app.mount("/static", StaticFiles(directory=os.path.join(FRONT, "static")), name="static")


@app.get("/")
def home():
    return FileResponse(os.path.join(FRONT, "index.html"))


@app.get("/app")
def dashboard():
    return FileResponse(os.path.join(FRONT, "app.html"))
