#!/usr/bin/env python3
from __future__ import annotations

import argparse
import csv
import gzip
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import requests
from requests.auth import HTTPDigestAuth


ATLAS_BASE_URL_DEFAULT = "https://cloud.mongodb.com/api/atlas/v2"
ACCEPT_JSON_DEFAULT = "application/vnd.atlas.2023-01-01+json"
ACCEPT_GZIP_DEFAULT = "application/vnd.atlas.2023-01-01+gzip"


AUDIT_LOGNAMES = (
    "mongodb-audit-log",
    "mongos-audit-log",
)


@dataclass(frozen=True)
class AtlasCreds:
    public_key: str
    private_key: str


def _die(msg: str, code: int = 2) -> None:
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(code)


def _env(name: str) -> Optional[str]:
    v = os.environ.get(name)
    return v.strip() if v else None


def _load_dotenv(path: str = ".env") -> None:
    """
    Minimal .env loader (KEY=VALUE, ignores blanks/#comments).
    Does not override already-set environment variables.
    """
    p = Path(path)
    if not p.exists() or not p.is_file():
        return
    for raw_line in p.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if not k:
            continue
        os.environ.setdefault(k, v)


def _env_int(name: str) -> Optional[int]:
    v = _env(name)
    if v is None:
        return None
    try:
        return int(v)
    except ValueError:
        _die(f"env {name} must be an integer, got {v!r}")
        return None


def _parse_creds(args: argparse.Namespace) -> AtlasCreds:
    public_key = args.public_key or _env("ATLAS_PUBLIC_KEY")
    private_key = args.private_key or _env("ATLAS_PRIVATE_KEY")
    if not public_key or not private_key:
        _die(
            "missing Atlas API credentials. Provide --public-key/--private-key or set "
            "ATLAS_PUBLIC_KEY/ATLAS_PRIVATE_KEY."
        )
    return AtlasCreds(public_key=public_key, private_key=private_key)


def _parse_group_id(args: argparse.Namespace) -> str:
    group_id = args.group_id or _env("ATLAS_GROUP_ID")
    if not group_id:
        _die("missing group id. Provide --group-id or set ATLAS_GROUP_ID (or in .env).")
    return group_id


def _parse_base_url(args: argparse.Namespace) -> str:
    return args.base_url or _env("ATLAS_BASE_URL") or ATLAS_BASE_URL_DEFAULT


def _parse_accept_json(args: argparse.Namespace) -> str:
    return args.accept_json or _env("ATLAS_ACCEPT_JSON") or ACCEPT_JSON_DEFAULT


def _parse_accept_gzip(args: argparse.Namespace) -> str:
    return args.accept_gzip or _env("ATLAS_ACCEPT_GZIP") or ACCEPT_GZIP_DEFAULT


def _parse_out_dir(args: argparse.Namespace) -> str:
    return args.out_dir or _env("ATLAS_OUT_DIR") or "."


def _parse_window_seconds(args: argparse.Namespace) -> int:
    return int(args.window_seconds or _env_int("ATLAS_WINDOW_SECONDS") or 300)


def _session(creds: AtlasCreds, accept_gzip: str) -> requests.Session:
    s = requests.Session()
    s.auth = HTTPDigestAuth(creds.public_key, creds.private_key)
    # Don't set a global Accept header: Atlas endpoints vary (many require JSON).
    s.headers.update({"User-Agent": "atlas-auditlog-downloader/1.0"})
    return s


def _atlas_get_json(
    s: requests.Session, url: str, *, accept_json: str, params: dict | None = None
) -> dict:
    # Some Atlas endpoints support "envelope=true" to wrap responses, but many don't.
    # We don't force it; we just parse whatever JSON we get back.
    r = s.get(url, params=params, headers={"Accept": accept_json}, timeout=60)
    if r.status_code >= 400:
        _die(f"GET {url} failed: {r.status_code} {r.text[:500]}")
    try:
        return r.json()
    except Exception as e:
        _die(f"GET {url} did not return JSON: {e}. First bytes: {r.content[:200]!r}")
        raise


def _http_error_detail(resp_text: str) -> str:
    # Atlas often returns: {"detail": "...", "errorCode": "...", ...}
    try:
        obj = json.loads(resp_text)  # type: ignore[name-defined]
        if isinstance(obj, dict):
            detail = obj.get("detail")
            code = obj.get("errorCode")
            if detail and code:
                return f"{code}: {detail}"
            if detail:
                return str(detail)
            if code:
                return str(code)
    except Exception:
        pass
    return resp_text[:500]


def _atlas_get_gzip_bytes(
    s: requests.Session, url: str, *, accept_gzip: str, params: dict | None = None
) -> bytes:
    r = s.get(url, params=params, headers={"Accept": accept_gzip}, timeout=120)
    if r.status_code >= 400:
        _die(f"GET {url} failed: {r.status_code} {_http_error_detail(r.text)}")
    return r.content


def _extract_hosts_from_processes(payload: dict) -> list[str]:
    """
    Atlas has used different shapes over time. We try a few.
    Typical: { "results": [ { "hostname": "...", ... }, ... ] }
    """
    results = payload.get("results")
    if not isinstance(results, list):
        return []

    hosts: list[str] = []
    for item in results:
        if not isinstance(item, dict):
            continue
        for key in ("hostname", "hostName", "id", "processId"):
            v = item.get(key)
            if isinstance(v, str) and v.strip():
                # "id" / "processId" can be "host:port"
                host = v.strip()
                if ":" in host:
                    host = host.split(":", 1)[0]
                hosts.append(host)
                break

    # de-dupe while preserving order
    out: list[str] = []
    seen: set[str] = set()
    for h in hosts:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def _list_hosts(
    s: requests.Session, base_url: str, group_id: str, *, accept_json: str
) -> list[str]:
    # Monitoring & logs endpoints commonly expose /groups/{groupId}/processes
    url = f"{base_url}/groups/{group_id}/processes"
    payload = _atlas_get_json(s, url, accept_json=accept_json)
    hosts = _extract_hosts_from_processes(payload)
    if not hosts:
        _die(
            f"could not discover any hosts from {url}. "
            "If your project is serverless/flex/free tier, host logs/audit logs download may be unavailable."
        )
    return hosts


def _sanitize_filename(s: str) -> str:
    s = s.strip().replace(" ", "_")
    s = re.sub(r"[^A-Za-z0-9._-]+", "-", s)
    return s or "atlas"


def _write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _write_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True) + "\n", encoding="utf-8")  # type: ignore[name-defined]


def _list_clusters(s: requests.Session, base_url: str, group_id: str, *, accept_json: str) -> list[str]:
    url = f"{base_url}/groups/{group_id}/clusters"
    payload = _atlas_get_json(s, url, accept_json=accept_json)
    results = payload.get("results")
    if not isinstance(results, list):
        return []
    names: list[str] = []
    for item in results:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            names.append(item["name"])
    out: list[str] = []
    seen: set[str] = set()
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def cmd_list(args: argparse.Namespace) -> int:
    _load_dotenv()
    creds = _parse_creds(args)
    group_id = _parse_group_id(args)
    base_url = _parse_base_url(args)
    accept_json = _parse_accept_json(args)
    accept_gzip = _parse_accept_gzip(args)
    s = _session(creds, accept_gzip)
    hosts = _list_hosts(s, base_url, group_id, accept_json=accept_json)

    print("Discovered hosts:")
    for h in hosts:
        print(f"- {h}")
    print()
    print("Audit logName options (download endpoint uses one of these):")
    for n in AUDIT_LOGNAMES:
        print(f"- {n}")
    return 0


def cmd_download_last(args: argparse.Namespace) -> int:
    _load_dotenv()
    creds = _parse_creds(args)
    group_id = _parse_group_id(args)
    base_url = _parse_base_url(args)
    accept_json = _parse_accept_json(args)
    accept_gzip = _parse_accept_gzip(args)
    window_seconds = _parse_window_seconds(args)
    out_dir_s = _parse_out_dir(args)

    s = _session(creds, accept_gzip)
    hosts = _list_hosts(s, base_url, group_id, accept_json=accept_json)

    host = args.host or _env("ATLAS_HOST") or hosts[0]
    log_name = args.log_name or _env("ATLAS_LOG_NAME") or "mongodb-audit-log"
    if log_name not in AUDIT_LOGNAMES and log_name not in ("mongodb", "mongos"):
        _die(f"unsupported --log-name {log_name!r}. Use one of: {', '.join(AUDIT_LOGNAMES)}")

    now = int(time.time())
    start = now - int(window_seconds)
    end = now

    url = f"{base_url}/groups/{group_id}/clusters/{host}/logs/{log_name}.gz"
    params = {"startDate": start, "endDate": end}

    try:
        gz_bytes = _atlas_get_gzip_bytes(s, url, accept_gzip=accept_gzip, params=params)
    except SystemExit as e:
        # If this is a tenant/shared tier project, host log download is blocked.
        # Provide a targeted next step instead of a generic failure.
        raise SystemExit(
            "Host log download isn't supported for this Atlas project tier. "
            "Try `access-history-last` to fetch DB access history (JSON) instead."
        ) from e

    out_dir = Path(out_dir_s).expanduser()
    ts = time.strftime("%Y%m%d_%H%M%S", time.gmtime(now))
    filename = f"{_sanitize_filename(group_id)}_{_sanitize_filename(host)}_{_sanitize_filename(log_name)}_{ts}.gz"
    out_path = out_dir / filename
    _write_bytes(out_path, gz_bytes)

    print(f"Downloaded {len(gz_bytes)} bytes")
    print(f"Saved: {out_path}")
    return 0


def cmd_download_last_all(args: argparse.Namespace) -> int:
    _load_dotenv()
    creds = _parse_creds(args)
    group_id = _parse_group_id(args)
    base_url = _parse_base_url(args)
    accept_json = _parse_accept_json(args)
    accept_gzip = _parse_accept_gzip(args)
    window_seconds = _parse_window_seconds(args)
    out_dir_s = _parse_out_dir(args)

    s = _session(creds, accept_gzip)
    hosts = _list_hosts(s, base_url, group_id, accept_json=accept_json)

    log_name = args.log_name or _env("ATLAS_LOG_NAME") or "mongodb-audit-log"
    if log_name not in AUDIT_LOGNAMES and log_name not in ("mongodb", "mongos"):
        _die(f"unsupported --log-name {log_name!r}. Use one of: {', '.join(AUDIT_LOGNAMES)}")

    now = int(time.time())
    start = now - int(window_seconds)
    end = now
    params = {"startDate": start, "endDate": end}

    out_dir = Path(out_dir_s).expanduser()
    ts = time.strftime("%Y%m%d_%H%M%S", time.gmtime(now))

    ok = 0
    failed = 0

    for host in hosts:
        url = f"{base_url}/groups/{group_id}/clusters/{host}/logs/{log_name}.gz"
        try:
            gz_bytes = _atlas_get_gzip_bytes(s, url, accept_gzip=accept_gzip, params=params)
        except SystemExit as e:
            failed += 1
            print(f"Failed for host {host}: {e}", file=sys.stderr)
            continue

        filename = (
            f"{_sanitize_filename(group_id)}_{_sanitize_filename(host)}_"
            f"{_sanitize_filename(log_name)}_{ts}.gz"
        )
        out_path = out_dir / filename
        _write_bytes(out_path, gz_bytes)
        ok += 1
        print(f"Saved: {out_path} ({len(gz_bytes)} bytes)")

    if ok == 0:
        _die(
            f"download failed for all {len(hosts)} hosts. "
            "If this is a tenant/shared tier project, per-host log downloads are not supported."
        )

    if failed:
        print(f"Completed with partial failures: {ok} ok, {failed} failed", file=sys.stderr)
    else:
        print(f"Completed: {ok} ok")
    return 0


def _download_last_all_files(
    *,
    creds: AtlasCreds,
    group_id: str,
    base_url: str,
    accept_json: str,
    accept_gzip: str,
    window_seconds: int,
    out_dir_s: str,
    log_name: str,
) -> tuple[str, list[Path], int, int]:
    s = _session(creds, accept_gzip)
    hosts = _list_hosts(s, base_url, group_id, accept_json=accept_json)

    if log_name not in AUDIT_LOGNAMES and log_name not in ("mongodb", "mongos"):
        _die(f"unsupported log_name {log_name!r}. Use one of: {', '.join(AUDIT_LOGNAMES)}")

    now = int(time.time())
    start = now - int(window_seconds)
    end = now
    params = {"startDate": start, "endDate": end}

    out_dir = Path(out_dir_s).expanduser()
    ts = time.strftime("%Y%m%d_%H%M%S", time.gmtime(now))

    ok = 0
    failed = 0
    saved: list[Path] = []

    for host in hosts:
        url = f"{base_url}/groups/{group_id}/clusters/{host}/logs/{log_name}.gz"
        try:
            gz_bytes = _atlas_get_gzip_bytes(s, url, accept_gzip=accept_gzip, params=params)
        except SystemExit as e:
            failed += 1
            print(f"Failed for host {host}: {e}", file=sys.stderr)
            continue

        filename = (
            f"{_sanitize_filename(group_id)}_{_sanitize_filename(host)}_"
            f"{_sanitize_filename(log_name)}_{ts}.gz"
        )
        out_path = out_dir / filename
        _write_bytes(out_path, gz_bytes)
        saved.append(out_path)
        ok += 1
        print(f"Saved: {out_path} ({len(gz_bytes)} bytes)")

    if ok == 0:
        _die(
            f"download failed for all {len(hosts)} hosts. "
            "If this is a tenant/shared tier project, per-host log downloads are not supported."
        )

    if failed:
        print(f"Completed with partial failures: {ok} ok, {failed} failed", file=sys.stderr)
    else:
        print(f"Completed: {ok} ok")

    return ts, saved, ok, failed


def cmd_access_history_last(args: argparse.Namespace) -> int:
    _load_dotenv()
    creds = _parse_creds(args)
    group_id = _parse_group_id(args)
    base_url = _parse_base_url(args)
    accept_json = _parse_accept_json(args)
    accept_gzip = _parse_accept_gzip(args)
    window_seconds = _parse_window_seconds(args)
    out_dir_s = _parse_out_dir(args)

    s = _session(creds, accept_gzip)

    clusters = _list_clusters(s, base_url, group_id, accept_json=accept_json)
    if not clusters:
        _die("could not discover any clusters in this project (GET /clusters returned no results)")

    cluster = args.cluster or _env("ATLAS_CLUSTER") or clusters[0]
    now = int(time.time())
    start = now - int(window_seconds)
    end = now

    # This endpoint returns DB access/auth history (not the auditing feature's audit log).
    url = f"{base_url}/groups/{group_id}/dbAccessHistory/clusters/{cluster}"
    params = {"startDate": start, "endDate": end}
    payload = _atlas_get_json(s, url, accept_json=accept_json, params=params)

    out_dir = Path(out_dir_s).expanduser()
    ts = time.strftime("%Y%m%d_%H%M%S", time.gmtime(now))
    filename = f"{_sanitize_filename(group_id)}_{_sanitize_filename(cluster)}_dbAccessHistory_{ts}.json"
    out_path = out_dir / filename
    _write_json(out_path, payload)

    print(f"Saved: {out_path}")
    return 0


def _extract_scram_auth_rows_from_gz(path: Path, *, exclude_user: str) -> list[dict]:
    rows: list[dict] = []
    if not path.exists() or not path.is_file():
        return rows
    if path.stat().st_size == 0:
        return rows

    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                evt = json.loads(line)
            except Exception:
                continue

            if not isinstance(evt, dict) or evt.get("atype") != "authenticate":
                continue

            param = evt.get("param") if isinstance(evt.get("param"), dict) else {}
            mech = param.get("mechanism")
            if not (isinstance(mech, str) and mech.upper().startswith("SCRAM-SHA-")):
                continue

            user = None
            db = None
            users = evt.get("users")
            if isinstance(users, list) and users and isinstance(users[0], dict):
                user = users[0].get("user")
                db = users[0].get("db")
            user = user or param.get("user")
            db = db or param.get("db")
            if not user or user == exclude_user:
                continue

            ts = evt.get("ts")
            if isinstance(ts, dict) and "$date" in ts:
                ts = ts.get("$date")

            rows.append(
                {
                    "user": user,
                    "timestamp": ts,
                    "auth_mechanism": mech,
                    # keep db/filename for potential future use, but don't write to CSV unless requested
                    "_db": db,
                    "_file": str(path),
                }
            )
    return rows


def cmd_export_scram_logins_csv(args: argparse.Namespace) -> int:
    _load_dotenv()

    exclude_user = args.exclude_user or _env("ATLAS_EXCLUDE_USER") or "mms-automation"
    in_dir = Path(args.in_dir or _env("ATLAS_IN_DIR") or ".").expanduser()
    pattern = args.glob or _env("ATLAS_GZ_GLOB") or "*.gz"
    out_path = Path(args.out_csv or _env("ATLAS_OUT_CSV") or "scram_logins.csv").expanduser()

    if not in_dir.exists() or not in_dir.is_dir():
        _die(f"--in-dir {str(in_dir)!r} is not a directory")

    files = sorted(in_dir.glob(pattern))
    if not files:
        _die(f"no files matched: {in_dir}/{pattern}")

    all_rows: list[dict] = []
    for p in files:
        all_rows.extend(_extract_scram_auth_rows_from_gz(p, exclude_user=exclude_user))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["user", "timestamp", "auth_mechanism"])
        w.writeheader()
        for r in all_rows:
            w.writerow({k: r.get(k) for k in ("user", "timestamp", "auth_mechanism")})

    print(f"Wrote {len(all_rows)} rows to {out_path}")
    return 0


def cmd_fetch_last_hour_and_export_scram_csv(args: argparse.Namespace) -> int:
    """
    One-shot workflow:
    - fetch audit logs from last 1 hour (all available hosts)
    - export SCRAM-SHA authenticate events (excluding mms-automation) to CSV
    """
    _load_dotenv()

    creds = _parse_creds(args)
    group_id = _parse_group_id(args)
    base_url = _parse_base_url(args)
    accept_json = _parse_accept_json(args)
    accept_gzip = _parse_accept_gzip(args)

    # As requested: last 1 hour by default. Only override via explicit flag.
    window_seconds = int(args.window_seconds or 3600)
    out_dir_s = _parse_out_dir(args)

    log_name = args.log_name or _env("ATLAS_LOG_NAME") or "mongodb-audit-log"
    exclude_user = args.exclude_user or _env("ATLAS_EXCLUDE_USER") or "mms-automation"

    csv_path = Path(args.out_csv or _env("ATLAS_OUT_CSV") or "scram_logins.csv").expanduser()

    ts, saved_files, ok, failed = _download_last_all_files(
        creds=creds,
        group_id=group_id,
        base_url=base_url,
        accept_json=accept_json,
        accept_gzip=accept_gzip,
        window_seconds=window_seconds,
        out_dir_s=out_dir_s,
        log_name=log_name,
    )

    all_rows: list[dict] = []
    for p in saved_files:
        all_rows.extend(_extract_scram_auth_rows_from_gz(p, exclude_user=exclude_user))

    csv_path.parent.mkdir(parents=True, exist_ok=True)
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["user", "timestamp", "auth_mechanism"])
        w.writeheader()
        for r in all_rows:
            w.writerow({k: r.get(k) for k in ("user", "timestamp", "auth_mechanism")})

    print(f"Wrote {len(all_rows)} rows to {csv_path} (download_ts={ts}, hosts_ok={ok}, hosts_failed={failed})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="List Atlas host log audit log options and download the most recent audit-log slice."
    )
    p.add_argument("--group-id", help="Atlas project/group id (or env ATLAS_GROUP_ID / .env)")
    p.add_argument("--base-url", help="Atlas API base URL (or env ATLAS_BASE_URL / .env)")
    p.add_argument(
        "--accept-json",
        help='Accept header for JSON endpoints (or env ATLAS_ACCEPT_JSON / .env)',
    )
    p.add_argument(
        "--accept-gzip",
        help='Accept header for gzip log downloads (or env ATLAS_ACCEPT_GZIP / .env)',
    )
    p.add_argument("--public-key", help="Atlas API public key (or env ATLAS_PUBLIC_KEY)")
    p.add_argument("--private-key", help="Atlas API private key (or env ATLAS_PRIVATE_KEY)")

    sub = p.add_subparsers(dest="cmd", required=True)

    p_list = sub.add_parser("list", help="List discovered hosts and audit logName choices")
    p_list.set_defaults(func=cmd_list)

    p_dl = sub.add_parser("download-last", help="Download last N seconds of audit log from a host")
    p_dl.add_argument(
        "--log-name",
        help="Which audit log to download (or env ATLAS_LOG_NAME / .env)",
    )
    p_dl.add_argument("--host", help="Host to download from (or env ATLAS_HOST / .env)")
    p_dl.add_argument("--window-seconds", type=int, help="How far back to fetch (or env ATLAS_WINDOW_SECONDS / .env)")
    p_dl.add_argument("--out-dir", help="Output directory (or env ATLAS_OUT_DIR / .env)")
    p_dl.set_defaults(func=cmd_download_last)

    p_dl_all = sub.add_parser(
        "download-last-all",
        help="Download last N seconds of audit log from all discovered hosts",
    )
    p_dl_all.add_argument(
        "--log-name",
        help="Which audit log to download (or env ATLAS_LOG_NAME / .env)",
    )
    p_dl_all.add_argument("--window-seconds", type=int, help="How far back to fetch (or env ATLAS_WINDOW_SECONDS / .env)")
    p_dl_all.add_argument("--out-dir", help="Output directory (or env ATLAS_OUT_DIR / .env)")
    p_dl_all.set_defaults(func=cmd_download_last_all)

    p_hist = sub.add_parser(
        "access-history-last",
        help="Download last N seconds of DB access history (JSON) for a cluster",
    )
    p_hist.add_argument("--cluster", help="Cluster name (or env ATLAS_CLUSTER / .env)")
    p_hist.add_argument("--window-seconds", type=int, help="How far back to fetch (or env ATLAS_WINDOW_SECONDS / .env)")
    p_hist.add_argument("--out-dir", help="Output directory (or env ATLAS_OUT_DIR / .env)")
    p_hist.set_defaults(func=cmd_access_history_last)

    p_csv = sub.add_parser(
        "export-scram-logins-csv",
        help='Scan .gz audit logs and export SCRAM-SHA "authenticate" events to CSV',
    )
    p_csv.add_argument("--in-dir", help="Directory to scan (default: . or env ATLAS_IN_DIR)")
    p_csv.add_argument("--glob", help="Glob to match (default: *.gz or env ATLAS_GZ_GLOB)")
    p_csv.add_argument("--out-csv", help="Output CSV path (default: scram_logins.csv or env ATLAS_OUT_CSV)")
    p_csv.add_argument("--exclude-user", help="Exclude username (default: mms-automation or env ATLAS_EXCLUDE_USER)")
    p_csv.set_defaults(func=cmd_export_scram_logins_csv)

    p_workflow = sub.add_parser(
        "fetch-last-hour-and-export-scram-csv",
        help="Fetch last 1 hour of audit logs then export SCRAM-SHA logins to CSV",
    )
    p_workflow.add_argument("--log-name", help="Which audit log to download (or env ATLAS_LOG_NAME / .env)")
    p_workflow.add_argument("--window-seconds", type=int, help="How far back to fetch (default 3600)")
    p_workflow.add_argument("--out-dir", help="Output directory for downloaded .gz files (or env ATLAS_OUT_DIR / .env)")
    p_workflow.add_argument("--out-csv", help="Output CSV path (default: scram_logins.csv or env ATLAS_OUT_CSV)")
    p_workflow.add_argument("--exclude-user", help="Exclude username (default: mms-automation or env ATLAS_EXCLUDE_USER)")
    p_workflow.set_defaults(func=cmd_fetch_last_hour_and_export_scram_csv)

    return p


def main(argv: list[str]) -> int:
    p = build_parser()
    args = p.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

