"""Bootstrap CLI, run inside the eg-api container (it needs the DB and the KEK).

    python -m eg_api.admin add-operator dustin@godesk.io
    python -m eg_api.admin issue-principal portkyl --prefix portkyl/
    python -m eg_api.admin list-principals
    python -m eg_api.admin disable-principal <id>
    python -m eg_api.admin create-key portkyl/seal --tenant portkyl --purpose seal [--rotation-days 365]
    python -m eg_api.admin rotate-due          # server timer, e.g. daily
    python -m eg_api.admin shred-version portkyl/seal 1
    python -m eg_api.admin rewrap-kek          # after rotating the OpenBao transit key
    python -m eg_api.admin audit-export > audit.jsonl   # then: python -m eg_api.audit verify audit.jsonl
    python -m eg_api.admin health

``issue-principal`` prints the service token once, on stdout only. Pipe it straight into
the app's secret store; it is never written anywhere else.
"""

from __future__ import annotations

import argparse
import json
import sys

from .services import services_from_env


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="eg_api.admin")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("add-operator")
    p.add_argument("email")
    p = sub.add_parser("issue-principal")
    p.add_argument("name")
    p.add_argument("--prefix", action="append", required=True)
    p.add_argument("--op", action="append")
    sub.add_parser("list-principals")
    p = sub.add_parser("disable-principal")
    p.add_argument("id")
    p = sub.add_parser("create-key")
    p.add_argument("key_id")
    p.add_argument("--tenant", required=True)
    p.add_argument("--purpose", required=True)
    p.add_argument("--rotation-days", type=int)
    sub.add_parser("rotate-due")
    sub.add_parser("rewrap-kek")
    p = sub.add_parser("shred-version")
    p.add_argument("key_id")
    p.add_argument("version", type=int)
    sub.add_parser("audit-export")
    sub.add_parser("health")
    args = parser.parse_args(argv)

    services = services_from_env()
    if services is None:
        print("EG_DATABASE_URL / EG_DATABASE_URL_FILE is not set", file=sys.stderr)
        return 2
    if args.cmd == "add-operator":
        services.operators.add(args.email)
        print(json.dumps({"operator": args.email.strip().lower()}))
    elif args.cmd == "issue-principal":
        token, record = services.principals.issue(args.name, args.prefix, args.op)
        services.audit("cli", "principal-issue", None, record.name)
        print(json.dumps({**record.public(), "token": token}))
    elif args.cmd == "list-principals":
        print(json.dumps(services.principals.list(), indent=2))
    elif args.cmd == "disable-principal":
        print(json.dumps(services.principals.disable(args.id).public()))
    elif args.cmd == "create-key":
        info = services.keys.create(
            args.key_id, tenant=args.tenant, purpose=args.purpose, rotation_days=args.rotation_days
        )
        services.audit("cli", "key-create", args.key_id, "ok")
        print(json.dumps(info.public()))
    elif args.cmd == "rotate-due":
        rotated = services.keys.rotate_due()
        for r in rotated:
            services.audit("cli", "keys:rotate", str(r["key_id"]), "scheduled")
        print(json.dumps({"rotated": rotated}))
    elif args.cmd == "rewrap-kek":
        moved = services.keys.rewrap_kek()
        services.audit("cli", "kek:rewrap", None, str(moved))
        print(json.dumps({"rewrapped_versions": moved}))
    elif args.cmd == "shred-version":
        receipt = services.keys.shred_version(args.key_id, args.version)
        services.audit("cli", "keys:shred", args.key_id, f"v{args.version}")
        print(json.dumps(receipt))
    elif args.cmd == "audit-export":
        after = 0
        while rows := services.chain.rows(after, 5000):
            for r in rows:
                print(json.dumps(r, sort_keys=True))
            after = rows[-1]["seq"]
    elif args.cmd == "health":
        print(json.dumps({"db": services.db.ping(), "kek": services.kek.health()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
