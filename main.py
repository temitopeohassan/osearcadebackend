"""Ose Games backend — FastAPI + SQLite.

Stores each wallet's highest score per game and serves per-game leaderboards.

Run:
    pip install -r requirements.txt
    uvicorn main:app --reload --port 8000
"""

import os
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB_PATH = Path(__file__).parent / "ose_games.db"

VALID_GAMES = {"starswarm", "vectordrift", "girderpanic", "munchmaze", "asteroids"}
ADDRESS_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
MAX_SCORE = 10_000_000  # sanity cap against junk submissions
SIGNATURE_MAX_AGE = 300  # seconds a signed submission stays valid

# Browser origins allowed to call this API. The mini app runs in an iframe
# inside the Farcaster client but keeps its own origin, so the deployed
# frontend domain is the only one production needs.
#
# Note this is a browser-enforced control only — it does not stop direct
# requests from curl or a script. The signature check in POST /api/scores is
# what actually protects the leaderboard.
FRONTEND_ORIGIN = "https://osegames.stablehosts.site"

# Vite's dev server, so `npm run dev` can still reach a local API. Drop these
# by setting ALLOWED_ORIGINS explicitly.
DEV_ORIGINS = ["http://localhost:5173", "http://127.0.0.1:5173"]

# ALLOWED_ORIGINS overrides the list entirely — comma-separated, useful for
# adding an ngrok/cloudflared tunnel while testing inside Farcaster.
_origins_env = os.getenv("ALLOWED_ORIGINS", "").strip()
ALLOWED_ORIGINS = (
    [o.strip() for o in _origins_env.split(",") if o.strip()]
    if _origins_env
    else [FRONTEND_ORIGIN, *DEV_ORIGINS]
)


def score_message(game: str, address: str, score: int, ts: int) -> str:
    """Canonical message the wallet signs. Must match the frontend exactly."""
    return (
        "Ose Games score verification\n"
        f"game: {game}\n"
        f"address: {address}\n"
        f"score: {score}\n"
        f"ts: {ts}"
    )

app = FastAPI(title="Ose Games API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scores (
                game TEXT NOT NULL,
                address TEXT NOT NULL,
                score INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (game, address)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scores_game_score ON scores (game, score DESC)"
        )


init_db()


class ScoreIn(BaseModel):
    game: str
    address: str
    score: int = Field(ge=0, le=MAX_SCORE)
    ts: int
    signature: str


def validate(game: str, address: str | None = None) -> str:
    game = game.lower()
    if game not in VALID_GAMES:
        raise HTTPException(status_code=404, detail="Unknown game")
    if address is not None and not ADDRESS_RE.match(address):
        raise HTTPException(status_code=400, detail="Invalid wallet address")
    return game


def verify_signature(game: str, address: str, score: int, ts: int, signature: str) -> None:
    now = int(time.time())
    if abs(now - ts) > SIGNATURE_MAX_AGE:
        raise HTTPException(status_code=400, detail="Signature expired")
    message = encode_defunct(text=score_message(game, address, score, ts))
    try:
        recovered = Account.recover_message(message, signature=signature)
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid signature")
    if recovered.lower() != address:
        raise HTTPException(status_code=401, detail="Signature does not match wallet")


@app.post("/api/scores")
def submit_score(body: ScoreIn):
    game = validate(body.game, body.address)
    address = body.address.lower()
    verify_signature(game, address, body.score, body.ts, body.signature)
    with db() as conn:
        row = conn.execute(
            "SELECT score FROM scores WHERE game = ? AND address = ?",
            (game, address),
        ).fetchone()
        best = row["score"] if row else None
        is_new_best = best is None or body.score > best
        if is_new_best:
            conn.execute(
                """
                INSERT INTO scores (game, address, score, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (game, address)
                DO UPDATE SET score = excluded.score, updated_at = excluded.updated_at
                """,
                (game, address, body.score, int(time.time())),
            )
        best_now = body.score if is_new_best else best
        rank = conn.execute(
            "SELECT COUNT(*) + 1 AS r FROM scores WHERE game = ? AND score > ?",
            (game, best_now),
        ).fetchone()["r"]
    return {"best": best_now, "newBest": is_new_best, "rank": rank}


@app.get("/api/leaderboard/{game}")
def leaderboard(game: str, limit: int = 10):
    game = validate(game)
    limit = max(1, min(limit, 100))
    with db() as conn:
        rows = conn.execute(
            """
            SELECT address, score, updated_at
            FROM scores WHERE game = ?
            ORDER BY score DESC, updated_at ASC
            LIMIT ?
            """,
            (game, limit),
        ).fetchall()
    return {
        "game": game,
        "entries": [
            {"rank": i + 1, "address": r["address"], "score": r["score"]}
            for i, r in enumerate(rows)
        ],
    }


@app.get("/api/scores/{game}/{address}")
def player_best(game: str, address: str):
    game = validate(game, address)
    with db() as conn:
        row = conn.execute(
            "SELECT score FROM scores WHERE game = ? AND address = ?",
            (game, address.lower()),
        ).fetchone()
        if not row:
            return {"best": None, "rank": None}
        rank = conn.execute(
            "SELECT COUNT(*) + 1 AS r FROM scores WHERE game = ? AND score > ?",
            (game, row["score"]),
        ).fetchone()["r"]
    return {"best": row["score"], "rank": rank}


@app.get("/api/health")
def health():
    return {"ok": True}
