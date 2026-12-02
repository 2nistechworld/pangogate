"""Live smoke test against a real Pangolin instance.

Uses only TEST-NET-1 addresses (192.0.2.0/24) that never appear on the internet,
and deletes everything it created. Needs PANGOLIN_API_URL, PANGOLIN_API_KEY,
PANGOLIN_RESOURCE_ID in the environment.

    python -I tests/live_check.py   (run from the project root)
"""
import asyncio
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())

from app.main import AccessManager, Pangolin, Store  # noqa: E402


async def main() -> None:
    pg = Pangolin(os.environ["PANGOLIN_API_URL"], os.environ["PANGOLIN_API_KEY"],
                  int(os.environ["PANGOLIN_RESOURCE_ID"]))
    before = {r["ruleId"] for r in await pg.list_rules()}
    store = Store(Path(tempfile.mkdtemp()) / "t.db")
    sent = []

    async def notify(title, msg, **kw):
        sent.append(msg)

    mgr = AccessManager(store, pg, max_ips=3, prio_min=100, prio_max=899, notify=notify)

    async def ours():
        return {r["value"]: r for r in await pg.list_rules() if r["ruleId"] not in before}

    try:
        # alice registers 3 IPs
        for i in (1, 2, 3):
            await mgr.register("alice", "alice", f"192.0.2.{i}")
            await asyncio.sleep(1.1)  # distinct last_seen
        r = await ours()
        assert set(r) == {"192.0.2.1", "192.0.2.2", "192.0.2.3"}, r
        assert all(x["action"] == "ACCEPT" and x["match"] == "IP" and 100 <= x["priority"] <= 899
                   for x in r.values()), r
        assert len({x["priority"] for x in r.values()}) == 3, "priorities must be unique"
        print("ok  3 IPs -> 3 rules", sorted((v, x["priority"]) for v, x in r.items()))

        # re-registering an existing IP is a no-op
        res = await mgr.register("alice", "alice", "192.0.2.2")
        assert res == {"added": False, "removed": []} and len(await ours()) == 3
        print("ok  re-register is a no-op (and refreshes last use)")

        # bob shares 192.0.2.3 with alice
        await mgr.register("bob", "bob", "192.0.2.3")
        assert len(await ours()) == 3
        print("ok  shared IP -> still one rule")

        # alice adds a 4th -> least recently used (192.0.2.1) is replaced
        res = await mgr.register("alice", "alice", "192.0.2.4")
        assert res["removed"] == ["192.0.2.1"], res
        assert set(await ours()) == {"192.0.2.2", "192.0.2.3", "192.0.2.4"}
        print("ok  4th IP replaces least recently used:", res["removed"])

        # alice removes the shared IP -> rule stays for bob
        await mgr.remove("alice", "192.0.2.3")
        assert "192.0.2.3" in await ours()
        print("ok  removing a shared IP keeps the rule for the other user")

        # rule deleted by an admin in Pangolin -> the IP is removed, not recreated
        await pg.delete_rule(store.rule_for(pg.rid, "192.0.2.4"))
        await mgr.reconcile()
        assert "192.0.2.4" not in await ours() and store.entry("alice", "192.0.2.4") is None
        print("ok  a rule deleted in Pangolin removes the IP from the app")

        print("\nconfig warnings for the live resource:")
        for w in mgr.warnings:
            print("  -", w)
        print(f"\nntfy messages that would be sent: {len(sent)}")
    finally:
        for e in store.all_entries():
            store.del_entry(e["user_id"], e["ip"])
        for row in store.all_rules():
            await pg.delete_rule(row["rule_id"])
        leftover = await ours()
        for x in leftover.values():  # belt and braces
            await pg.delete_rule(x["ruleId"])
        after = {r["ruleId"] for r in await pg.list_rules()}
        assert after == before, f"rules changed: {before} -> {after}"
        print("ok  cleanup: Pangolin rules are back to the original set")
        await pg.close()


asyncio.run(main())
