from contextlib import closing
from importlib import import_module
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase
from unittest.mock import AsyncMock, patch

import httpx

class WatchOwnershipTests(IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        database = str(Path(scratch.name) / "registrylens.db")
        with patch.dict(os.environ, {"RL_DB_PATH": database}):
            self.gateway = import_module("main")
        self.enterContext(patch.object(self.gateway, "DB_PATH", database))
        self.gateway.migrate()
        self.keys = [self.gateway.issue_key("free", email="shared@example.test") for _ in range(2)]
        self.rdap = self.enterContext(patch.object(self.gateway, "cached", AsyncMock(return_value={"days_until_expiry": 12})))
        self.client = await self.enterAsyncContext(httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.gateway.app), base_url="http://fixture"))

    def headers(self, index):
        return {"Authorization": "Bearer " + self.keys[index]}

    async def test_isolation_with_same_signup_and_untrusted_email_inputs(self):
        with closing(self.gateway._conn()) as db, db:
            db.execute("INSERT INTO expiry_watches(email, domain) VALUES (?, ?)",
                       ("shared@example.test", "legacy.example.net"))
        self.gateway.migrate()
        email = "third-party@example.test"
        for days in (30, "15"):
            created = await self.client.post("/v1/watches", headers=self.headers(0), json={
                "domain": "EXAMPLE.COM", "notify_days": days, "email": email,
                "owner_key_hash": self.gateway._h(self.keys[1]),
            })
            self.assertEqual(created.status_code, 200)
            self.assertNotIn(email, created.text)
        checks = "/v1/watches/check"
        own = await self.client.get(checks, headers=self.headers(0))
        other = await self.client.get(checks, headers=self.headers(1), params={"email": "shared@example.test"})
        self.assertEqual(own.headers["cache-control"], "private, no-store")
        self.assertEqual(other.headers["cache-control"], "private, no-store")
        self.assertEqual([row["domain"] for row in own.json()["data"]["all"]], ["example.com"])
        self.assertEqual(other.json()["data"], {"checked": 0, "due": [], "all": []})
        self.assertEqual(self.rdap.await_count, 1)
        created = await self.client.post("/v1/watches", headers=self.headers(1), json={
            "domain": "example.com", "notify_days": 2,
        })
        self.assertEqual(created.status_code, 200)
        same_domain = await self.client.get(checks, headers=self.headers(1))
        self.assertEqual(same_domain.json()["data"]["due"], [])
        with closing(self.gateway._conn()) as db:
            self.assertEqual({tuple(row) for row in db.execute(
                "SELECT owner_key_hash, domain, notify_days FROM owned_expiry_watches")},
                {(self.gateway._h(key), "example.com", days) for key, days in zip(self.keys, (15, 2))})
            self.assertEqual(db.execute("SELECT COUNT(*) FROM expiry_watches").fetchone()[0], 1)

    async def test_invalid_input_and_denied_keys(self):
        for value in (None, {"domain": "third-party@example.test"}, {"domain": "example.net", "notify_days": True},
                      {"domain": "example.net", "notify_days": 2**63}):
            with self.subTest(value=value):
                response = await self.client.post("/v1/watches", headers=self.headers(0), json=value)
                self.assertEqual(response.status_code, 400)
        self.assertEqual((await self.client.get("/v1/watches/check")).status_code, 401)
        with closing(self.gateway._conn()) as db, db:
            db.execute("UPDATE api_keys SET active=0 WHERE key_hash=?", (self.gateway._h(self.keys[0]),))
        response = await self.client.get("/v1/watches/check", headers=self.headers(0))
        self.assertEqual(response.status_code, 403)
        self.rdap.assert_not_awaited()
