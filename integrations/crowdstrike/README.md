# CrowdStrike Falcon Integration

A Starlark integration that pulls hosts and vulnerabilities from CrowdStrike
Falcon into Zafran's `InstanceData` and `Vulnerability` models.

## What it does

1. Authenticates to CrowdStrike via OAuth2 client credentials.
2. Pulls every host from `/devices/combined/devices/v1` and maps each one to
   an `InstanceData` proto.
3. Pulls every open/reopened vulnerability from
   `/spotlight/combined/vulnerabilities/v1` and maps each one to a
   `Vulnerability` proto, linked to its host by `aid`.
4. Flushes per vulnerability page so memory stays bounded on large estates.

## Prerequisites

### CrowdStrike API client

Create an API client in the Falcon console under **Support and Resources →
API Clients and Keys** with these scopes:

| Scope | Why |
|---|---|
| Hosts: read | List + read host details |
| Vulnerabilities: read | Read Spotlight vulnerability data |

Note the client ID (`api_key`) and client secret (`api_secret`).

### Base URL

Use the base URL for your CrowdStrike cloud:

| Cloud | URL |
|---|---|
| US-1 | `https://api.crowdstrike.com` |
| US-2 | `https://api.us-2.crowdstrike.com` |
| EU-1 | `https://api.eu-1.crowdstrike.com` |
| US-GOV-1 | `https://api.laggar.gcw.crowdstrike.com` |

## Running

The easiest path is the wrapper at the repo root, which loads `.env` and
picks the right runner binary for your platform:

```bash
cp .env.example .env              # then fill in credentials
python3 scripts/run.py            # output to stdout
python3 scripts/run.py out.json   # output to file
```

Or invoke the runner directly:

```bash
./vendor/starlark-runner-mac \
  -script integrations/crowdstrike/crowdstrike.star \
  -params "api_url=https://api.us-2.crowdstrike.com,api_key=YOUR_CLIENT_ID,api_secret=YOUR_CLIENT_SECRET" \
  -output results.json
```

On Linux substitute `starlark-runner-linux`.

### Parameters

The Starlark runner only accepts three parameters; anything else has to be a
constant in the script.

| Parameter | Required | Description |
|---|---|---|
| `api_url` | yes | CrowdStrike API base URL (see table above) |
| `api_key` | yes | OAuth2 client ID |
| `api_secret` | yes | OAuth2 client secret |

### Tunable constants

Edit the top of `crowdstrike.star` to change:

- `VULN_FILTER` — FQL filter applied to the vulnerabilities query. Defaults
  to `status:['open','reopen']`. Examples:
  - `status:['open','reopen']+cve.severity:['HIGH','CRITICAL']` — only high/critical
  - `status:['open','reopen']+cve.exprt_rating:['HIGH','CRITICAL']` — by ExPRT rating
- `PAGE_SIZE` — items per page. Default 1000. Hosts endpoint allows up to
  10000, Spotlight up to 5000.

## Data mapping

### Host → `InstanceData`

| CrowdStrike field | Zafran field |
|---|---|
| `device_id` | `instance_id` |
| `hostname` | `name`, `hostname` | 
| `os_version` | `operating_system` | 
| `local_ip`, `external_ip` | `asset_information.ip_addresses` |
| `mac_address` | `asset_information.mac_addresses` |
| `instance_id` + `service_provider` | extra `InstanceIdentifier` |
| `platform_name`, `product_type_desc` | `labels` |
| `tags` | `key_value_tags` |
| — | `instance_type` |

### Vulnerability → `Vulnerability`

| CrowdStrike field | Zafran field |
|---|---|
| `aid` | `instance_id` |
| `cve.id` | `cve` |
| `cve.description` | `description` |
| `cve.severity` | `severity` |
| `cve.base_score` + `cve.vector` | `CVSS[]` |
| `cve.references[0]` | `references_url` |
| `apps[0]` | `component` |
| `remediation.entities[*]` | `remediation` |
| `id` | `scanner_id` |
| — | `scanner_name` |
| — | `in_runtime` |

## Pagination strategy

Both combined endpoints use opaque continuation tokens, not offsets:

- **Hosts**: `meta.pagination.next` from the previous response is passed as
  the `offset` query parameter on the next request.
- **Vulnerabilities**: `meta.pagination.after` from the previous response is
  passed as the `after` query parameter on the next request.

Loops terminate when either no token is returned or the page is smaller than
`PAGE_SIZE`. Both loops have a defensive upper bound on iterations.

## Flush behavior

The script collects every host into the buffer first, then iterates
vulnerability pages and calls `zafran.flush()` after each one. The first
flush sends the hosts; subsequent flushes send only that page's
vulnerabilities (the host buffer is cleared after the first flush). This
keeps memory bounded regardless of vulnerability volume — important for
large estates where Spotlight can return millions of findings.


## References

- CrowdStrike Devices API — `GET /devices/combined/devices/v1`
- CrowdStrike Spotlight API — `GET /spotlight/combined/vulnerabilities/v1`
- CrowdStrike OAuth2 — `POST /oauth2/token`
- Zafran proto definitions — `vendor/genericimport.proto`
