#!/usr/bin/env python3
"""Read-only 3x-ui 3.x master and node audit. Exit 0 clean, 1 findings, 2 incomplete."""
import argparse
import re
import json
import os
from pathlib import Path, PurePosixPath
import sqlite3
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone


class AuditError(Exception):
    pass


def run(cmd):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=35, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        raise AuditError("command timed out")
    except OSError:
        raise AuditError("cannot execute Docker or Xray, check path and permissions")
    if p.returncode:
        # Never echo CLI output. User records can contain passwords and UUIDs.
        for term in ("connection refused", "deadline exceeded", "not a UserManager",
                     "failed to get handler", "unknown command", "permission denied",
                     "larger than max", "no such container", "not found"):
            if term.lower().encode() in (p.stderr + p.stdout).lower():
                raise AuditError(term)
        raise AuditError("command failed (exit %d)" % p.returncode)
    return p.stdout


def discover_mount(a):
    mounts = json.loads(run(["docker", "inspect", "--format", "{{json .Mounts}}", a.docker]))
    for m in mounts:
        if m["Destination"] == "/etc/x-ui":
            a.db = str(Path(m["Source"]) / "x-ui.db")
        elif m["Destination"] == "/etc/x-ui/x-ui.db":
            a.db = m["Source"]
    if not a.db:
        raise AuditError("cannot find database mount, specify --db with the host path")


def setup(a):
    prefix = []
    folder = (PurePosixPath if a.docker else Path)(a.bin_dir or ("/app/bin" if a.docker else "/usr/local/x-ui/bin"))
    if a.docker:
        if a.docker.startswith("-"):
            raise AuditError("invalid container name")
        prefix = ["docker", "exec", a.docker]
        if not a.db and not a.postgres:
            discover_mount(a)
    if not a.port:
        path = str(folder / "config.json")
        raw = run(prefix + ["cat", path]) if prefix else Path(path).read_bytes()
        ports = [i.get("port") for i in json.loads(raw)["inbounds"] if i.get("tag") == "api"]
        if len(ports) != 1 or not ports[0]:
            raise AuditError("cannot identify API port, use --port")
        a.port = int(ports[0])
    if not 0 < a.port < 65536:
        raise AuditError("invalid API port")
    if not a.xray:
        names = (run(prefix + ["ls", "-1", str(folder)]).decode().splitlines()
                 if prefix else os.listdir(folder))
        choices = [str(folder / n) for n in names if n in
                   ("xray", "xray-linux-amd64", "xray-linux-arm64", "xray-linux-386",
                    "xray-linux-arm32", "xray-linux-armv7", "xray-linux-arm64-v8a", "xray-linux-riscv64")]
        if len(choices) != 1:
            raise AuditError("specify the installed executable with --xray /absolute/path")
        a.xray = choices[0]
    return prefix + [a.xray, "api"]


def read_db(a, now, mode="local"):
    if a.postgres:
        try:
            import psycopg
            db = psycopg.connect("", connect_timeout=8)
        except ImportError:
            raise AuditError("--postgres requires psycopg 3 and standard PG environment variables")
        except Exception:
            raise AuditError("PostgreSQL connection failed, check PG environment variables")
    else:
        path = Path(a.db or "/etc/x-ui/x-ui.db").resolve(strict=True)
        db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        if a.postgres:
            db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            db.execute("SET LOCAL statement_timeout = '30s'")
            tables = db.execute("SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()")
        else:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            tables = db.execute("SELECT name FROM sqlite_master WHERE type='table'")
        names = {r[0] for r in tables}
        if not {"clients", "client_inbounds", "inbounds", "client_traffics"} <= names:
            raise AuditError("expected 3x-ui 3.x tables missing, check database and version")
        usage = {}
        if "client_global_traffics" in names:
            for email, up, down in db.execute(
                    "SELECT email,up,down FROM client_global_traffics WHERE updated_at >= " +
                    str(now - 86400000)):
                usage[email] = max(usage.get(email, 0), (up or 0) + (down or 0))
        if mode == "snapshot":
            clients = [r[0] for r in db.execute("SELECT email FROM clients")]
            records = list(db.execute("""
                SELECT tag,protocol,port,enable,expiry_time,total,up,down
                FROM inbounds WHERE node_id IS NULL"""))
            links = list(db.execute("""
                SELECT i.tag,c.email,c.enable,c.expiry_time,c.total_gb,
                       t.enable,t.expiry_time,t.total,t.up,t.down
                FROM inbounds i JOIN client_inbounds ci ON ci.inbound_id=i.id
                JOIN clients c ON c.id=ci.client_id
                LEFT JOIN client_traffics t ON t.email=c.email WHERE i.node_id IS NULL"""))
            return clients, records, links, usage
        if mode == "master":
            nodes = {k: (n, addr) for k,n,addr in db.execute(
                "SELECT id,name,address FROM nodes WHERE enable")}
            rows = list(db.execute("""
                SELECT i.node_id,i.tag,i.protocol,i.port,i.expiry_time,i.total,i.up,i.down,
                       c.email,c.expiry_time,c.total_gb,t.enable,t.expiry_time,t.total,t.up,t.down
                FROM inbounds i JOIN client_inbounds ci ON ci.inbound_id=i.id
                JOIN clients c ON c.id=ci.client_id
                LEFT JOIN client_traffics t ON t.email=c.email
                WHERE i.enable AND c.enable AND i.node_id IS NOT NULL
                ORDER BY i.node_id,i.tag,c.email"""))
            return nodes, rows, usage
        rows = list(db.execute("""
            SELECT i.tag,i.protocol,i.port,i.expiry_time,i.total,i.up,i.down,
                   c.email,c.expiry_time,c.total_gb,t.enable,t.expiry_time,t.total,t.up,t.down
            FROM inbounds i JOIN client_inbounds ci ON ci.inbound_id=i.id
            JOIN clients c ON c.id=ci.client_id
            LEFT JOIN client_traffics t ON t.email=c.email
            WHERE i.enable AND c.enable AND i.node_id IS NULL
            ORDER BY i.tag,c.email
        """))
        return rows, usage
    except sqlite3.Error:
        raise
    except AuditError:
        raise
    except Exception:
        raise AuditError("database query failed, check schema and read permissions")
    finally:
        db.close()


def expected(a, now):
    rows, usage = read_db(a, now)
    groups = defaultdict(dict)
    skipped = 0
    for tag, proto, port, ie, cap, up, down, email, ce, ct, enabled, te, tt, tu, td in rows:
        if a.tag and tag != a.tag:
            continue
        if not tag or not email:
            raise AuditError("blank tag or email in database")
        def expired(value):
            return 0 < (value or 0) <= now
        def spent(limit, used):
            return 0 < (limit or 0) <= used
        used = max((tu or 0) + (td or 0), usage.get(email, 0))
        if (expired(ie) or spent(cap, (up or 0) + (down or 0)) or
                expired(ce) or spent(ct, used)):
            skipped += 1
            continue
        reason = ""
        if expired(te) or spent(tt, used):
            reason = "traffic record expired or over quota"
        elif enabled is not None and not enabled:
            reason = "traffic record disabled"
        group = groups[(tag, proto, port)]
        if email in group:
            raise AuditError("duplicate membership or traffic row, cannot determine status")
        group[email] = reason
    print("Excluded expired or over-quota assignments:", skipped)
    return groups


def live(cmd, port, tag):
    def query(method):
        raw = run(cmd + [method, "--server=127.0.0.1:%d" % port, "-timeout=25", "-tag=" + tag])
        try:
            data = json.loads(raw)
        except ValueError:
            raise AuditError("invalid Xray JSON response")
        if not isinstance(data, dict):
            raise AuditError("unexpected Xray response")
        return data
    data = query("inbounduser")
    # Protobuf JSON may omit zero-valued fields, including an empty user list.
    if data == {} or data.get("users") == []:
        count = query("inboundusercount")
        if count == {} or str(count.get("count")) == "0":
            return set()
        raise AuditError("could not confirm empty roster")
    users = data.get("users")
    if not isinstance(users, list) or not all(isinstance(u, dict) and
            isinstance(u.get("email"), str) and u["email"] for u in users):
        raise AuditError("unrecognized or unnamed Xray users")
    return {u["email"] for u in users}


def audit(a):
    cmd = setup(a)
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), "API 127.0.0.1:%d" % a.port)
    groups = expected(a, int(time.time() * 1000))
    if not groups:
        raise AuditError("no eligible local assignments found, check database, tag and node")
    missing = checked = review = errors = 0
    affected = set()
    for (tag, proto, port), targets in groups.items():
        print("\n%s  %s  port %s" % (json.dumps(tag), proto, port))
        try:
            roster = live(cmd, a.port, tag)
        except AuditError as exc:
            print("  UNKNOWN -", exc, "(%d assignments unchecked)" % len(targets))
            errors += 1
            continue
        active = {e for e, reason in targets.items() if not reason}
        absent = active - roster
        print("  active=%d  present=%d  missing=%d" %
              (len(active), len(active) - len(absent), len(absent)))
        checked += len(active)
        missing += len(absent)
        affected.update(absent)
        for email in sorted(absent):
            print("  MISSING", json.dumps(email))
        for email, reason in targets.items():
            if reason:
                review += 1
                print("  REVIEW", json.dumps(email), "-", reason,
                      "(in Xray)" if email in roster else "(absent from Xray)")
    print("\nActive assignments checked: %d | Missing: %d | Distinct affected users: %d"
          " | Review: %d | Unchecked inbounds: %d" %
          (checked, missing, len(affected), review, errors))
    return 2 if errors else int(bool(missing or review))


def snapshot(a):
    now = int(time.time() * 1000)
    # Keep database findings even if Xray is down.
    try:
        cmd = setup(a)
        problem = None
    except (OSError, ValueError, AuditError, KeyError) as err:
        if a.docker and not (a.db or a.postgres):
            raise AuditError("could not locate Docker database")
        problem = str(err) if isinstance(err, AuditError) else "check Xray bin folder and config"
    clients, records, links, usage = read_db(a, now, "snapshot")
    inbounds = {}
    for tag, proto, port, enabled, expiry, cap, up, down in records:
        good = enabled and not blocked(expiry, cap, (up or 0)+(down or 0), now)
        item = dict(protocol=proto, port=port, active=bool(good), links={}, error=problem)
        inbounds[tag] = item
        if good and not problem:
            try:
                item["live"] = sorted(live(cmd, a.port, tag))
            except AuditError as exc:
                item["error"] = str(exc)
    for tag, email, enabled, expiry, cap, te, tx, tc, up, down in links:
        used = max((up or 0)+(down or 0), usage.get(email, 0))
        reason = ""
        if not enabled:
            reason = "CLIENT_DISABLED"
        elif blocked(expiry, cap, used, now) or blocked(tx, tc, used, now):
            reason = "NODE_LIMIT"
        elif te is not None and not te:
            reason = "TRAFFIC_DISABLED"
        inbounds[tag]["links"][email] = reason
    return dict(clients=clients, inbounds=inbounds)


def blocked(expiry, cap, used, now):
    return 0 < (expiry or 0) <= now or 0 < (cap or 0) <= used


def remote(host, opts, timeout):
    if not re.fullmatch(r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?[a-zA-Z0-9_:][a-zA-Z0-9_.:-]*", host):
        raise AuditError("invalid SSH host, set an SSH alias with --ssh ID=alias")
    ssh = ["ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
           "-oForwardAgent=no", "-oClearAllForwardings=yes", "-oConnectTimeout=10",
           "--", host, "python3 -"]
    code = Path(__file__).read_text(encoding="utf-8").split('\nif __name__ == "__main__":')[0]
    code += """
try:
    result = snapshot(argparse.Namespace(**%r))
    print(json.dumps(result))
except (AuditError, sqlite3.Error, OSError) as exc:
    print(json.dumps({"failure": str(exc)}))
""" % opts
    try:
        p = subprocess.run(ssh, input=code.encode(), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise AuditError("SSH or node scan timed out")
    except OSError:
        raise AuditError("cannot launch ssh")
    if p.returncode:
        for msg in ("permission denied", "host key verification failed", "connection refused",
                    "could not resolve hostname", "connection timed out", "python3: not found"):
            if msg.encode() in p.stderr.lower():
                raise AuditError(msg)
        raise AuditError("SSH or remote Python failed, check SSH login and python3")
    result = json.loads(p.stdout)
    if "failure" in result:
        raise AuditError(result["failure"])
    return result


def compare(groups, data):
    clients = set(data["clients"])
    inbounds = data["inbounds"]
    claimed = set()
    findings = unknown = total = 0
    for (tag, proto, port), targets in groups.items():
        total += len(targets)
        candidates = [k for k, v in inbounds.items()
                      if v["protocol"] == proto and v["port"] == port]
        label = "%s %s/%s" % (json.dumps(tag), proto, port)
        if tag in candidates:
            key = tag
        elif tag not in inbounds and len(candidates) == 1:
            key = candidates[0]
            label += " -> " + json.dumps(key) + " (matched by protocol and port)"
        else:
            key = None
        print(" ", label, "expected=%d" % len(targets))
        if key is None or key in claimed:
            print("    UNKNOWN inbound missing, conflicting or ambiguous")
            unknown += 1
            for email in sorted(set(targets) - clients):
                print("    DB_MISSING", json.dumps(email))
                findings += 1
            continue
        claimed.add(key)
        info = inbounds[key]
        live_users = set(info.get("live", []))
        if not info["active"]:
            print("    INBOUND_DISABLED_OR_DEPLETED")
            findings += 1
        elif info["error"] or "live" not in info:
            print("    UNKNOWN Xray:", json.dumps(info["error"]))
            unknown += 1
        for email, reason in targets.items():
            issues = []
            if reason:
                issues.append("MASTER_REVIEW")
            if email not in clients:
                issues.append("DB_MISSING")
            elif email not in info["links"]:
                issues.append("LINK_MISSING")
            elif info["links"][email]:
                issues.append(info["links"][email])
            if "live" in info and email not in live_users:
                issues.append("XRAY_MISSING")
            if issues:
                print("   ", " + ".join(issues), json.dumps(email), reason)
                findings += 1
    print("  Assignments: %d | Findings: %d | Unresolved inbounds: %d" %
          (total, findings, unknown))
    return 2 if unknown else int(bool(findings))


def master(a):
    now = int(time.time()*1000)
    if a.docker and not (a.db or a.postgres):
        discover_mount(a)
    nodes, rows, usage = read_db(a, now, "master")
    if not nodes:
        raise AuditError("no enabled nodes found")
    hosts = {}
    for spec in a.ssh:
        key, sep, host = spec.partition("=")
        if not sep or not key.isdigit() or not host or int(key) not in nodes:
            raise AuditError("use --ssh ID=alias with an enabled node ID")
        hosts[int(key)] = host
    groups = defaultdict(lambda: defaultdict(dict))
    for nid, tag, proto, port, ie, cap, up, down, email, ce, ct, te, tx, tc, tu, td in rows:
        if nid not in nodes or (a.tag and tag != a.tag):
            continue
        used = max((tu or 0)+(td or 0), usage.get(email, 0))
        if blocked(ie, cap, (up or 0)+(down or 0), now) or blocked(ce, ct, used, now):
            continue
        reason = ""
        if blocked(tx, tc, used, now):
            reason = "master traffic expired or over quota"
        elif te is not None and not te:
            reason = "master traffic disabled"
        groups[nid][(tag, proto, port)][email] = reason
    opts = dict(docker=a.node_docker, postgres=a.node_postgres, db=a.node_db,
                bin_dir=a.node_bin_dir, xray=None, port=a.node_port)
    print(datetime.now(timezone.utc).isoformat(timespec="seconds"), "Enabled nodes:", len(nodes))
    status = 0
    scanned = 0
    for nid, (name, addr) in sorted(nodes.items()):
        host = hosts.get(nid, addr.strip("[]"))
        if nid not in hosts and a.ssh_user:
            host = a.ssh_user + "@" + host
        print("\nNode", nid, json.dumps(name), "SSH", json.dumps(host), flush=True)
        if a.list_nodes:
            continue
        if not groups.get(nid):
            print("  No eligible master assignments for this selection")
            continue
        try:
            result = remote(host, opts, a.timeout)
            status = max(status, compare(groups[nid], result))
            scanned += 1
        except (AuditError, KeyError, TypeError, ValueError, AttributeError) as err:
            print("  UNKNOWN:", json.dumps(str(err) if isinstance(err, AuditError)
                                            else "invalid node response"))
            status = 2
    if not a.list_nodes:
        print("\nNodes responding: %d/%d eligible | %s" % (scanned, len(groups),
              "INCOMPLETE" if status == 2 or not scanned else "FINDINGS" if status else "CLEAN"))
        if not scanned:
            return 2
    return status


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    source = p.add_mutually_exclusive_group()
    source.add_argument("--db", help="host SQLite path (default /etc/x-ui/x-ui.db)")
    source.add_argument("--postgres", action="store_true", help="use psycopg 3 with PGHOST, PGDATABASE, PGUSER and .pgpass")
    p.add_argument("--docker", metavar="CONTAINER", help="run on Docker host, query Xray in this container")
    p.add_argument("--bin-dir", help="3x-ui bin folder inside the installation or container")
    p.add_argument("--xray", help="explicit Xray executable path")
    p.add_argument("--port", type=int, help="override local Xray API port")
    p.add_argument("--tag", help="only check one inbound tag")
    p.add_argument("--master", action="store_true", help="audit all enabled direct nodes via SSH")
    p.add_argument("--list-nodes", action="store_true", help="list enabled master nodes without SSH")
    p.add_argument("--ssh", action="append", default=[], help="override node destination ID=user@host or ID=alias, repeatable")
    p.add_argument("--ssh-user", help="SSH username for discovered destinations")
    p.add_argument("--node-docker", help="container name on nodes")
    p.add_argument("--node-db", help="SQLite path on node hosts")
    p.add_argument("--node-bin-dir", help="Xray bin folder on nodes")
    p.add_argument("--node-port", type=int, help="override node Xray API port")
    p.add_argument("--node-postgres", action="store_true", help="use remote PostgreSQL environment")
    p.add_argument("--timeout", type=int, default=180, help="seconds allowed per node")
    try:
        args = p.parse_args()
        sys.exit(master(args) if args.master or args.list_nodes else audit(args))
    except (AuditError, OSError, sqlite3.Error) as e:
        print("INCOMPLETE:", e, file=sys.stderr)
        sys.exit(2)
    except (ValueError, KeyError, TypeError, AttributeError):
        print("INCOMPLETE: unexpected config or database format", file=sys.stderr)
        sys.exit(2)
