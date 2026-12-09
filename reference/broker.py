"""Small transactional reference for authority/effect semantics.

This is an executable oracle, not the Rust/Wasmtime product. It uses SQLite
DELETE journaling to avoid implying validation of an old system SQLite WAL.
Do not expose it to untrusted clients. The host and caller are trusted.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator, Mapping

MAX_OBJECT = 1_048_576
ID = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")


class Denied(ValueError):
    """A stable reference-model failure code (no private data)."""


class ReplyLost(RuntimeError):
    """Injected reply loss after a committed reference operation."""


def ident(value: str) -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise Denied("INVALID")
    return value


def natural(value: int) -> int:
    if type(value) is not int or value < 0 or value > (1 << 63) - 1:
        raise Denied("INVALID")
    return value


def canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


class Broker:
    def __init__(self, database: Path, clock: Callable[[], int] | None = None):
        self.clock = clock or (lambda: time.time_ns() // 1_000_000)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(database, isolation_level=None, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA busy_timeout=250")
        if not self.db.execute("SELECT 1 FROM sqlite_master WHERE name='objects'").fetchone():
            schema = Path(__file__).resolve().parents[1] / "migrations/001_initial.sql"
            self.db.executescript(schema.read_text())

    def close(self) -> None:
        with self.lock:
            self.db.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                yield self.db
                self.db.execute("COMMIT")
            except BaseException:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def put_object(self, oid: str, data: bytes, mutable: bool = False) -> None:
        ident(oid)
        if type(data) is not bytes or len(data) > MAX_OBJECT or type(mutable) is not bool:
            raise Denied("INVALID")
        with self.transaction() as db:
            db.execute("INSERT INTO objects VALUES(?,?,?,?)", (oid, data, digest(data), int(mutable)))

    def _chain(self, gid: str) -> list[sqlite3.Row]:
        chain: list[sqlite3.Row] = []
        seen: set[str] = set()
        while gid:
            if gid in seen or len(chain) >= 8:
                raise Denied("DENIED")
            seen.add(gid)
            row = self.db.execute("SELECT * FROM grants WHERE id=?", (gid,)).fetchone()
            if row is None or not row["active"]:
                raise Denied("REVOKED")
            if self.clock() >= row["expires_ms"]:
                raise Denied("EXPIRED")
            chain.append(row)
            gid = row["parent_id"]
        if len({r["subject"] for r in chain}) != 1:
            raise Denied("DENIED")
        return chain

    def issue(self, gid: str, subject: str, rights: Mapping[str, set[str]],
              *, max_calls: int = 128, max_bytes: int = 4_194_304,
              expires: int = 9_000_000_000_000, parent: str | None = None) -> None:
        ident(gid); ident(subject); natural(max_calls); natural(max_bytes); natural(expires)
        if expires <= self.clock():
            raise Denied("EXPIRED")
        normalized: set[tuple[str, str]] = set()
        for oid, ops in rights.items():
            ident(oid)
            if not isinstance(ops, set) or not ops or not ops <= {"read", "write"}:
                raise Denied("INVALID")
            normalized.update((oid, op) for op in ops)
        with self.transaction() as db:
            if parent is not None:
                chain = self._chain(ident(parent))
                root = chain[0]
                allowed = {(r[0], r[1]) for r in db.execute(
                    "SELECT object_id,operation FROM grant_objects WHERE grant_id=?", (parent,))}
                if (len(chain) >= 8 or root["subject"] != subject or
                    not normalized <= allowed or expires > root["expires_ms"] or
                    max_calls > root["max_calls"] or max_bytes > root["max_bytes"]):
                    raise Denied("DENIED")
            for oid, _ in normalized:
                if db.execute("SELECT 1 FROM objects WHERE id=?", (oid,)).fetchone() is None:
                    raise Denied("NOT_FOUND")
            db.execute("INSERT INTO grants(id,subject,parent_id,expires_ms,active,max_calls,max_bytes) VALUES(?,?,?,?,1,?,?)",
                       (gid, subject, parent, expires, max_calls, max_bytes))
            db.executemany("INSERT INTO grant_objects VALUES(?,?,?)", [(gid, o, p) for o, p in sorted(normalized)])

    def start(self, run: str, grant: str, handles: Mapping[int, str], key: str | None = None) -> str:
        ident(run); ident(grant)
        for h, o in handles.items():
            natural(h); ident(o)
        key = ident(key or run)
        if 0 not in handles:
            raise Denied("INVALID")
        request_hash = digest(canonical([grant, sorted(handles.items())]))
        with self.transaction() as db:
            chain = self._chain(grant)
            subject = chain[0]["subject"]
            old = db.execute("SELECT id,request_digest FROM runs WHERE subject=? AND idempotency_key=?", (subject, key)).fetchone()
            if old:
                if old["request_digest"] != request_hash:
                    raise Denied("CONFLICT")
                return str(old["id"])
            inp = db.execute("SELECT * FROM objects WHERE id=?", (handles[0],)).fetchone()
            if inp is None or inp["mutable"]:
                raise Denied("INVALID")
            db.execute("""INSERT INTO runs(id,subject,module_digest,input_digest,engine_fingerprint,
                grant_id,idempotency_key,request_digest,state,created_ms)
                VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (run, subject, "reference-no-wasm", inp["digest"], "python-reference", grant, key,
                 request_hash, "running", self.clock()))
            db.executemany("INSERT INTO handles VALUES(?,?,?)", [(run, h, o) for h, o in handles.items()])
        return run

    def call(self, run: str, generation: int, seq: int, operation: str, handle: int,
             *, payload: bytes = b"", offset: int = 0, length: int = MAX_OBJECT,
             fault: str | None = None) -> bytes:
        ident(run); natural(generation); natural(seq); natural(handle); natural(offset); natural(length)
        if operation not in {"read", "write", "emit"} or type(payload) is not bytes:
            raise Denied("INVALID")
        if length > MAX_OBJECT or len(payload) > MAX_OBJECT or (operation == "read" and payload):
            raise Denied("INVALID")
        arg = digest(canonical([operation, handle, offset, length, payload.hex()]))
        with self.transaction() as db:
            r = db.execute("SELECT * FROM runs WHERE id=?", (run,)).fetchone()
            if r is None:
                raise Denied("NOT_FOUND")
            if r["generation"] != generation:
                raise Denied("STALE_GENERATION")
            if r["state"] != "running":
                raise Denied("DENIED")
            chain = self._chain(r["grant_id"])
            h = db.execute("SELECT object_id FROM handles WHERE run_id=? AND handle=?", (run, handle)).fetchone()
            if h is None:
                raise Denied("DENIED")
            oid = h["object_id"]
            required = "read" if operation == "read" else "write"
            for g in chain:
                if db.execute("SELECT 1 FROM grant_objects WHERE grant_id=? AND object_id=? AND operation=?",
                              (g["id"], oid, required)).fetchone() is None:
                    raise Denied("DENIED")
            old = db.execute("SELECT * FROM calls WHERE run_id=? AND ordinal=?", (run, seq)).fetchone()
            if old:
                if old["argument_digest"] != arg:
                    raise Denied("CONFLICT")
                return bytes(old["response"])
            if seq != r["next_ordinal"]:
                raise Denied("CONFLICT")
            obj = db.execute("SELECT * FROM objects WHERE id=?", (oid,)).fetchone()
            if operation == "read":
                result = bytes(obj["data"])[offset:offset + length]
                cost = len(result)
            else:
                if not obj["mutable"]:
                    raise Denied("DENIED")
                value = payload if operation == "write" else bytes(obj["data"]) + payload
                if len(value) > MAX_OBJECT:
                    raise Denied("LIMIT")
                result = canonical({"written": len(payload)})
                cost = len(payload)
            for g in chain:
                if g["used_calls"] + 1 > g["max_calls"] or g["used_bytes"] + cost > g["max_bytes"]:
                    raise Denied("LIMIT")
            if operation != "read":
                db.execute("UPDATE objects SET data=?,digest=? WHERE id=?", (value, digest(value), oid))
            for g in chain:
                db.execute("UPDATE grants SET used_calls=used_calls+1,used_bytes=used_bytes+? WHERE id=?", (cost, g["id"]))
            prior = db.execute("SELECT event_hash FROM calls WHERE run_id=? AND ordinal=?", (run, seq - 1)).fetchone()
            prev = prior[0] if prior else "0" * 64
            event_hash = digest(canonical([prev, run, seq, arg, result.hex()]))
            db.execute("INSERT INTO calls VALUES(?,?,?,?,?,?,?,?)", (run, seq, arg, result, "committed", generation, prev, event_hash))
            db.execute("UPDATE runs SET next_ordinal=next_ordinal+1 WHERE id=?", (run,))
            if fault == "rollback":
                raise RuntimeError("injected-before-commit")
            if fault == "crash_before_commit":
                os._exit(87)
        if fault == "crash_after_commit":
            os._exit(87)
        if fault == "reply_loss":
            raise ReplyLost("injected-after-commit")
        return result

    def revoke(self, grant: str) -> int:
        ident(grant)
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM grants WHERE id=?", (grant,)).fetchone() is None:
                raise Denied("NOT_FOUND")
            db.execute("UPDATE grants SET active=0 WHERE id=?", (grant,))
            cur = db.execute("INSERT INTO transitions(grant_id,kind,committed_ms) VALUES(?,?,?)", (grant, "revoke", self.clock()))
            return int(cur.lastrowid)

    def transition(self, run: str, kind: str) -> int:
        ident(run)
        if kind not in {"cancel", "interrupt", "recover"}:
            raise Denied("INVALID")
        with self.transaction() as db:
            r = db.execute("SELECT * FROM runs WHERE id=?", (run,)).fetchone()
            if r is None:
                raise Denied("NOT_FOUND")
            if kind == "recover":
                if r["state"] != "interrupted" or r["attempts"] >= 2:
                    raise Denied("DENIED")
                self._chain(r["grant_id"])
                state, attempts = "running", r["attempts"] + 1
            elif kind == "cancel":
                if r["state"] in {"cancelled", "succeeded", "failed"}:
                    return int(r["generation"])
                state, attempts = "cancelled", r["attempts"]
            else:
                if r["state"] != "running":
                    raise Denied("DENIED")
                state, attempts = "interrupted", r["attempts"]
            generation = r["generation"] + 1
            db.execute("UPDATE runs SET state=?,generation=?,attempts=? WHERE id=?", (state, generation, attempts, run))
            db.execute("INSERT INTO transitions(run_id,kind,generation,committed_ms) VALUES(?,?,?,?)", (run, kind, generation, self.clock()))
            return generation

    def snapshot(self, run: str) -> dict:
        ident(run)
        with self.lock:
            entries = [dict(r) for r in self.db.execute("SELECT * FROM calls WHERE run_id=? ORDER BY ordinal", (run,))]
        for entry in entries:
            entry["response"] = bytes(entry["response"]).hex()
        return {"scope": "reference-only", "run": run, "entries": entries,
                "head": entries[-1]["event_hash"] if entries else "0" * 64}

    @staticmethod
    def verify_transcript(bundle: dict, trusted_head: str) -> bool:
        prev = "0" * 64
        try:
            for seq, row in enumerate(bundle["entries"]):
                if row["ordinal"] != seq or row["run_id"] != bundle["run"] or row["previous_hash"] != prev:
                    return False
                value = digest(canonical([prev, row["run_id"], seq, row["argument_digest"], row["response"]]))
                if value != row["event_hash"]:
                    return False
                prev = value
            return prev == trusted_head == bundle["head"]
        except (KeyError, TypeError, ValueError):
            return False
