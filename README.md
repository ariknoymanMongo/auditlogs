## Atlas audit log downloader (Python)

This script uses **HTTP Digest auth** (same as your `curl --digest`) to:

- **List** Atlas hosts for a project and show the audit-log `logName` options.
- **Download the most recent** audit-log slice as a `.gz` file.

### Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Configure

Edit `.env` and set your Atlas project id + API keys (and any defaults like window/out-dir).

### List hosts + audit log names

```bash
python3 atlas_auditlog_download.py list
```

### Download the last 5 minutes (default)

```bash
python3 atlas_auditlog_download.py download-last
```

### Download from all nodes (processes)

```bash
python3 atlas_auditlog_download.py download-last-all
```

### Pseudocode (what the script does)

```text
inputs:
  groupId
  atlas public/private key (digest auth)
  time window (last X minutes => startDate/endDate)
  logName (e.g. mongodb-audit-log or mongos-audit-log)

function listHosts(groupId):
  call GET /api/atlas/v2/groups/{groupId}/processes (Accept: ...+json)
  extract hostnames (node/hostnames) from response
  return host list

function downloadLastFromHost(groupId, host, logName, startDate, endDate):
  # This does not "list log files" — it directly downloads the log slice by logName.
  call GET /api/atlas/v2/groups/{groupId}/clusters/{host}/logs/{logName}.gz
       with query params startDate/endDate
       (Accept: ...+gzip)
  if Atlas replies 400 TENANT_CLUSTER_LOGS_FOR_HOST_NOT_SUPPORTED:
     record failure for this host; continue to next host
  else:
     save response bytes to "{groupId}_{host}_{logName}_{timestamp}.gz"

command "list":
  listHosts(groupId) and print discovered hosts
  print supported audit logName values (mongodb-audit-log, mongos-audit-log)

command "download-last":
  hosts = listHosts(groupId)
  pick 1 host (first or --host)
  downloadLastFromHost(groupId, host, logName, startDate, endDate)

command "download-last-all":
  hosts = listHosts(groupId)
  for each host in hosts:
    downloadLastFromHost(groupId, host, logName, startDate, endDate)
  # Note: CSV/extraction will only include events present in the downloaded host files.

command "access-history-last" (fallback):
  call GET /api/atlas/v2/groups/{groupId}/clusters (Accept: ...+json)
  pick 1 cluster name
  call GET /api/atlas/v2/groups/{groupId}/dbAccessHistory/clusters/{clusterName}
       with startDate/endDate (Accept: ...+json)
  save response JSON to "{groupId}_{clusterName}_dbAccessHistory_{timestamp}.json"

command "export-scram-logins-csv":
  for each .gz file in a directory:
    for each JSON line:
      if atype == "authenticate"
         and param.mechanism starts with "SCRAM-SHA-"
         and user != "mms-automation":
           write row to CSV: user, timestamp, auth_mechanism

command "fetch-last-hour-and-export-scram-csv":
  download audit logs from last 1 hour (download-last-all behavior)
  export SCRAM-SHA authenticate events (excluding mms-automation) to CSV
```

### If your cluster is tenant/shared (M0/M2/M5)

Atlas may not allow per-host log downloads (including audit logs). The closest API-accessible fallback is DB access history:

```bash
python3 atlas_auditlog_download.py access-history-last
```

### Notes

- **Where params live**: `.env` (loaded automatically), or regular environment variables
- **Audit logName values**: typically `mongodb-audit-log` or `mongos-audit-log`
