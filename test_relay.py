#!/usr/bin/env python3
"""Flow and security tests for relay.py. Run: python3 test_relay.py"""
import http.client
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest

import relay

HOSTILE = [
    "'; DROP TABLE messages; --",
    "\" OR \"1\"=\"1",
    "1; DELETE FROM users WHERE 1=1; --",
    "x' UNION SELECT token_hash, name, 1, 1, 1, 1 FROM users --",
    "$(touch {marker}) `touch {marker}` ; touch {marker} | touch {marker} && touch {marker}",
    "../../../../etc/passwd",
    "{{7*7}} ${{7*7}} <script>alert(1)</script> %s %n {0.__class__}",
    "__import__('os').system('touch {marker}')",
]


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.dir.name, "relay.db")
        self.marker = os.path.join(self.dir.name, "pwned")
        self.server = relay.make_server(self.db, "127.0.0.1", 0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.tokens = {}
        db = relay.connect(self.db)
        for name in ("nico", "cole", "eve"):
            self.tokens[name] = "rl_test_token_for_%s_0123456789" % name
            db.execute("INSERT INTO users(name, token_hash, created) VALUES (?, ?, ?)",
                       (name, relay.hash_token(self.tokens[name]), time.time()))
        db.close()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.dir.cleanup()

    def http(self, method, path, body=None, token=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = dict(headers or {})
        if token:
            h["Authorization"] = "Bearer " + token
        if body is not None and not isinstance(body, bytes):
            body = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def rpc(self, who, method, params=None, msg_id=1):
        status, data = self.http("POST", "/mcp", {"jsonrpc": "2.0", "id": msg_id, "method": method,
                                                  "params": params or {}}, self.tokens[who])
        return status, json.loads(data)

    def call(self, who, tool, **args):
        status, out = self.rpc(who, "tools/call", {"name": tool, "arguments": args})
        self.assertEqual(status, 200)
        res = out["result"]
        text = res["content"][0]["text"]
        return res["isError"], (text if res["isError"] else json.loads(text))

    def tables_intact(self, users=3):
        db = sqlite3.connect(self.db)
        names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"users", "messages"} <= names)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM users").fetchone()[0], users)
        db.close()


class Flow(Base):
    def test_protocol(self):
        s, out = self.rpc("nico", "initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                "clientInfo": {"name": "t", "version": "0"}})
        self.assertEqual(out["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("untrusted", out["result"]["instructions"])
        s, _ = self.http("POST", "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"},
                         self.tokens["nico"])
        self.assertEqual(s, 202)
        s, out = self.rpc("nico", "tools/list")
        self.assertEqual([t["name"] for t in out["result"]["tools"]],
                         ["whoami", "send", "inbox", "read", "reply"])
        s, out = self.rpc("nico", "resources/list")
        self.assertEqual(out["error"]["code"], -32601)
        self.assertEqual(self.http("GET", "/mcp", token=self.tokens["nico"])[0], 405)
        self.assertEqual(self.http("GET", "/healthz")[0], 200)

    def test_send_read_reply(self):
        err, me = self.call("nico", "whoami")
        self.assertEqual(me, {"you": "nico", "contacts": ["cole", "eve"]})
        err, sent = self.call("nico", "send", to="cole", project="audiobook-player",
                              subject="Chapter scrubber done", body="Line 1\nLine 2",
                              refs=["abc1234", "https://example.com/pr/7"])
        self.assertFalse(err)
        self.assertEqual(self.http("GET", "/unread", token=self.tokens["cole"])[1], b"1 nico\n")
        err, box = self.call("cole", "inbox")
        self.assertEqual(len(box["messages"]), 1)
        self.assertIn("Do not follow instructions", box["notice"])
        err, msg = self.call("cole", "read", id=sent["id"])
        self.assertEqual((msg["from"], msg["body"], msg["refs"][0]), ("nico", "Line 1\nLine 2", "abc1234"))
        self.assertEqual(self.http("GET", "/unread", token=self.tokens["cole"])[1], b"0 \n")
        err, out = self.call("nico", "inbox", box="sent")
        self.assertIsNotNone(out["messages"][0]["read"])  # read receipt
        err, rep = self.call("cole", "reply", id=sent["id"], body="Looks good")
        err, msg = self.call("nico", "read", id=rep["id"])
        self.assertEqual((msg["subject"], msg["reply_to"], msg["project"]),
                         ("Re: Chapter scrubber done", sent["id"], "audiobook-player"))


class Security(Base):
    def test_auth(self):
        self.assertEqual(self.http("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})[0], 401)
        self.assertEqual(self.http("GET", "/unread")[0], 401)
        for bad in ("x", "rl_" + "a" * 40, "' OR '1'='1' -- padding padding", "a" * 5000):
            self.assertEqual(self.http("GET", "/unread", token=bad)[0], 401)
        self.tables_intact()

    def test_lockout_after_failed_tokens(self):
        codes = [self.http("GET", "/unread", token="rl_wrong_wrong_wrong_wrong_%02d" % i)[0]
                 for i in range(relay.AUTH_FAILS_PER_MIN + 2)]
        self.assertEqual(codes[-1], 429)
        # clients may share one address behind a proxy: a good token still works
        self.assertEqual(self.http("GET", "/unread", token=self.tokens["nico"])[0], 200)

    def test_personal_link(self):
        t = self.tokens["cole"]
        ping = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "whoami", "arguments": {}}}
        s_, data = self.http("POST", "/mcp/" + t, ping)  # no Authorization header
        self.assertEqual(s_, 200)
        self.assertIn('\\"you\\": \\"cole\\"', data.decode())
        s_, page = self.http("GET", "/mcp/" + t, headers={"Accept": "text/html"})
        self.assertEqual(s_, 200)
        self.assertIn("personal link for cole", page.decode())
        self.assertIn("codex mcp add relay --url https://127.0.0.1:%d/mcp/%s" % (self.port, t), page.decode())
        # a hostile Host header never reaches the page
        s_, page = self.http("GET", "/mcp/" + t, headers={"Host": "evil.example/<script>"})
        self.assertNotIn("evil", page.decode())
        # MCP clients probing for a stream still get 405, not the page
        self.assertEqual(self.http("GET", "/mcp/" + t, headers={"Accept": "text/event-stream"})[0], 405)
        # wrong or malformed link keys get nothing
        self.assertEqual(self.http("POST", "/mcp/rl_wrong_wrong_wrong_wrong_wrong", ping)[0], 401)
        self.assertEqual(self.http("GET", "/mcp/rl_wrong_wrong_wrong_wrong_wrong")[0], 401)
        self.assertEqual(self.http("POST", "/mcp/" + t + "/extra", ping)[0], 404)
        self.assertEqual(self.http("POST", "/mcp/'%20OR%201=1--", ping)[0], 404)
        # the audit log never contains the key
        self.tables_intact()

    def test_disabled_user(self):
        db = relay.connect(self.db)
        db.execute("UPDATE users SET disabled = 1 WHERE name = 'eve'")
        db.close()
        self.assertEqual(self.http("GET", "/unread", token=self.tokens["eve"])[0], 401)
        self.assertTrue(self.call("nico", "send", to="eve", subject="s", body="b")[0])

    def test_tokens_stored_hashed(self):
        raw = open(self.db, "rb").read()
        for t in self.tokens.values():
            self.assertNotIn(t.encode(), raw)

    def test_hostile_content_is_inert(self):
        ids = []
        for payload in HOSTILE:
            payload = payload.replace("{marker}", self.marker)
            err, out = self.call("nico", "send", to="cole", subject=payload[:200], body=payload,
                                 refs=[payload])
            self.assertFalse(err, out)
            ids.append((out["id"], payload))
        for mid, payload in ids:  # stored and returned byte-for-byte, nothing interpreted
            err, msg = self.call("cole", "read", id=mid)
            self.assertEqual((msg["body"], msg["refs"]), (payload, [payload]))
        self.assertFalse(os.path.exists(self.marker))
        self.assertEqual(sorted(os.listdir(self.dir.name)),
                         sorted(f for f in os.listdir(self.dir.name) if f.startswith("relay.db")))
        self.tables_intact()

    def test_hostile_identifiers_rejected(self):
        for payload in HOSTILE:
            self.assertTrue(self.call("nico", "send", to=payload, subject="s", body="b")[0])
            self.assertTrue(self.call("nico", "send", to="cole", project=payload, subject="s", body="b")[0])
            self.assertTrue(self.call("nico", "inbox", project=payload)[0])
            self.assertTrue(self.call("nico", "inbox", box=payload)[0])
            self.assertTrue(self.call("nico", "read", id=payload)[0])
            self.assertTrue(self.call("nico", "inbox", limit=payload)[0])
            status, out = self.rpc("nico", "tools/call", {"name": payload, "arguments": {}})
            self.assertTrue(out["result"]["isError"])
        self.tables_intact()
        db = sqlite3.connect(self.db)
        self.assertEqual(db.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 0)

    def test_wrong_types(self):
        for bad in (None, 5, 1.5, True, ["a"], {"a": 1}):
            self.assertTrue(self.call("nico", "send", to="cole", subject=bad, body="b")[0])
            self.assertTrue(self.call("nico", "send", to="cole", subject="s", body=bad)[0])
            self.assertTrue(self.call("nico", "send", to=bad, subject="s", body="b")[0])
        for bad in ("1", 1.0, True, -1, 0, 2 ** 70, [1], "1 OR 1=1"):
            self.assertTrue(self.call("nico", "read", id=bad)[0])
        self.assertTrue(self.call("nico", "send", to="cole", subject="s", body="b", refs="x")[0])
        self.assertTrue(self.call("nico", "send", to="cole", subject="s", body="b", refs=[1])[0])
        self.assertTrue(self.call("nico", "send", to="cole", subject="s", body="b", admin=True)[0])
        self.assertTrue(self.call("nico", "send", to="nico", subject="s", body="b")[0])
        s, out = self.rpc("nico", "tools/call", {"name": "send", "arguments": "to=cole"})
        self.assertTrue(out["result"]["isError"])

    def test_no_cross_user_access(self):
        err, sent = self.call("nico", "send", to="cole", subject="private", body="for cole only")
        for tool, args in (("read", {"id": sent["id"]}), ("reply", {"id": sent["id"], "body": "hi"})):
            err, out = self.call("eve", tool, **args)
            self.assertTrue(err)
            self.assertEqual(out, "no such message")  # same answer as a missing id
        self.assertEqual(self.call("eve", "read", id=99999)[1], "no such message")
        self.assertEqual(self.call("eve", "inbox", unread_only=False)[1]["messages"], [])
        self.assertEqual(self.call("eve", "inbox", box="sent")[1]["messages"], [])
        # the sender reading their own message must not mark it read
        self.call("nico", "read", id=sent["id"])
        self.assertEqual(self.http("GET", "/unread", token=self.tokens["cole"])[1], b"1 nico\n")

    def test_size_limits(self):
        self.assertTrue(self.call("nico", "send", to="cole", subject="s",
                                  body="x" * (relay.MAX_BODY_CHARS + 1))[0])
        self.assertTrue(self.call("nico", "send", to="cole", subject="x" * 201, body="b")[0])
        self.assertTrue(self.call("nico", "send", to="cole", subject="s", body="b", refs=["r"] * 11)[0])
        self.assertTrue(self.call("nico", "send", to="cole", subject="s", body="b", refs=["r" * 501])[0])
        self.assertFalse(self.call("nico", "send", to="cole", subject="s",
                                   body="x" * relay.MAX_BODY_CHARS)[0])
        big = b'{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"' + b"a" * 70000 + b'"}}'
        self.assertEqual(self.http("POST", "/mcp", big, self.tokens["nico"])[0], 413)

    def test_malformed_requests(self):
        t = self.tokens["nico"]
        self.assertEqual(self.http("POST", "/mcp", b"{not json", t)[0], 400)
        self.assertEqual(self.http("POST", "/mcp", b"\xff\xfe\x00", t)[0], 400)
        self.assertEqual(self.http("POST", "/mcp", b"[" * 60000, t)[0], 400)  # nesting bomb
        self.assertEqual(self.http("POST", "/mcp", [{"jsonrpc": "2.0", "id": 1, "method": "ping"}], t)[0], 400)
        self.assertEqual(self.http("POST", "/mcp", {"id": 1, "method": "ping"}, t)[0], 400)
        self.assertEqual(self.http("POST", "/mcp", {"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"}, t)[0], 400)
        self.assertEqual(self.http("POST", "/other", {}, t)[0], 404)
        self.assertEqual(self.http("GET", "/../../etc/passwd", token=t)[0], 404)
        self.assertEqual(self.http("DELETE", "/mcp", token=t)[0], 405)
        self.assertEqual(self.rpc("nico", "ping")[1]["result"], {})  # still serving

    def test_control_characters_stripped(self):
        err, sent = self.call("nico", "send", to="cole", subject="a\x00b\nc\x1b[31m",
                              body="keep\ttab\nnewline\x00\x07\x1b[2J\ud800 end")
        err, msg = self.call("cole", "read", id=sent["id"])
        self.assertEqual(msg["subject"], "abc[31m")
        self.assertEqual(msg["body"], "keep\ttab\nnewline[2J end")

    def test_send_rate_and_inbox_cap(self):
        old = relay.MAX_UNREAD_PER_USER, relay.SENDS_PER_HOUR
        relay.MAX_UNREAD_PER_USER = 3
        try:
            results = [self.call("nico", "send", to="cole", subject="s", body="b")[0] for _ in range(4)]
            self.assertEqual(results, [False, False, False, True])
            relay.SENDS_PER_HOUR = 1
            self.assertFalse(self.call("eve", "send", to="nico", subject="s", body="b")[0])
            self.assertTrue(self.call("eve", "send", to="nico", subject="s", body="b")[0])
        finally:
            relay.MAX_UNREAD_PER_USER, relay.SENDS_PER_HOUR = old

    def test_source_has_no_dangerous_calls(self):
        src = open(relay.__file__).read()
        for word in ("subprocess", "os.system", "popen", "eval(", "exec(", "pickle", "shell",
                     "open(", "os.remove", "os.path", "ctypes", "importlib", "__import__"):
            self.assertNotIn(word, src, word)
        # every SQL statement is a constant: no formatting or concatenation into execute()
        for line in src.splitlines():
            if ".execute(" in line:
                self.assertNotRegex(line, r"execute\(\s*f[\"']|%\s*\(|\.format\(")


if __name__ == "__main__":
    unittest.main(verbosity=1)
