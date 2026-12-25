# check-xray

Run one read-only audit from a 3x-ui master to compare expected assignments with every enabled direct node. The report distinguishes absent client records, missing inbound links, disabled clients, traffic restrictions and users missing from the running Xray process. It never reattaches clients or restarts services.

## Quick start on the main Linux host

Download to a trusted directory. Inspect the script before running it with privileges. Save it as a file because master mode reads its own source to run the collector through SSH.

```bash
curl -fsSL https://raw.githubusercontent.com/bjerfan/check-xray/main/check_xray.py -o check_xray.py
python3 check_xray.py --list-nodes
python3 check_xray.py --master
```

Defaults use SQLite at `/etc/x-ui/x-ui.db`, Xray in `/usr/local/x-ui/bin`, and the local API port from the inbound tagged `api`. Run as an account that can read the database and Xray configuration and execute the installed Xray binary. Requires Python 3.8+ on each host and OpenSSH on the master. No pip dependencies for SQLite.

The master reads enabled node addresses from its database. It uses the current SSH account and SSH configuration. The panel connection alone does not grant SSH access. Before running, verify the addresses and SSH fingerprints independently and set up key-based login to each trusted node. The SSH account needs the same local read and execute permissions on each node. A simple test is `ssh -o BatchMode=yes mynode python3 --version`. No Xray API port needs to be exposed. Nothing needs to be installed on nodes beyond those prerequisites.

For a common SSH user add `--ssh-user audit`. For different SSH addresses, ports or keys, define host aliases in your SSH config and map the IDs from `--list-nodes` as follows.

```bash
python3 check_xray.py --master --ssh 1=node-a --ssh 2=node-b --ssh 3=node-c
```

Use the actual IDs. IDs without overrides use their stored address. The script runs Python over standard input on each node. SSH uses batch mode and strict host key checking. Agent and port forwarding are disabled. Node snapshots contain client email identifiers and status data. Treat terminal output and saved reports as private.

## Options

- For Docker run on the host. Use `--docker 3x-ui` for the master container and `--node-docker 3x-ui` for the node containers, replacing names as needed. This assumes local Docker, matching node container names, /app/bin and a database mount under /etc/x-ui. Docker access is privileged.
- Specify host SQLite paths with `--db` and `--node-db`. For PostgreSQL use `--postgres` or `--node-postgres` with psycopg 3 and a read-only account configured locally through libpq defaults, PG environment variables and .pgpass. Remote settings must work in non-interactive SSH sessions.
- `--tag TAG` limits the scan to a master inbound tag. `--timeout 300` increases the per-node SSH timeout in seconds.
- Run without `--master` for a standalone local audit. Run `python3 check_xray.py --help` for other options.

## Reading the report

| Flag | Meaning |
| --- | --- |
| DB_MISSING | The email is absent from the node clients table. |
| LINK_MISSING | Client exists but has no membership on this inbound. |
| XRAY_MISSING | The live inbound user list does not contain this email. |
| CLIENT_DISABLED / TRAFFIC_DISABLED | Node client or traffic switch is off. |
| NODE_LIMIT | Node sees an expired or depleted account. |
| MASTER_REVIEW | Master traffic status conflicts with the enabled client record. Verify limits before interpreting absence. |
| INBOUND_DISABLED_OR_DEPLETED | The node inbound is inactive. Runtime membership was not checked. |
| UNKNOWN | Check SSH, permissions, API availability, protocol support or inbound matching. The audit is incomplete. |

Multiple flags can apply to one assignment. Exit codes are 0 for clean, 1 for findings, 2 for incomplete, including partial findings. Rerun after synchronization before treating a difference as persistent.

## Scope and testing

Targets the normalized 3x-ui v3.13.0 schema. Checks enabled client memberships on enabled direct remote inbounds with time and quota left, including delayed-start clients. Local master inbounds are outside master mode. Disabled master clients and memberships already missing on the master cannot be inferred. Recent global usage is considered. Reports include master traffic conflicts separately. Only protocols supporting Xray inbounduser with named users can be checked at runtime. Unsupported calls are reported as unknown.

Inbound matching uses tag, protocol and port. If the tag differs, a unique protocol and port match is labeled in the output. Verify those mappings, particularly after port reuse. Ambiguous matches are left unresolved. Comparisons use exact emails and do not verify credentials, UUIDs, routing or connectivity. Snapshots are sequential and can change during a scan.

Run `python3 test_fleet.py` for a synthetic three-node SQLite test with simulated SSH and Xray. Actual deployments, PostgreSQL and Docker should be verified in your environment.
