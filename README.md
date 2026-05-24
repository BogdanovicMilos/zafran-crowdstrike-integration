# Zafran ↔ CrowdStrike Integration

A Starlark integration that pulls hosts and vulnerabilities from CrowdStrike
Falcon and maps them into Zafran's `InstanceData` and `Vulnerability` protos.

## Layout

```
.
├── integrations/
│   └── crowdstrike/
│       ├── crowdstrike.star          # the integration script
│       └── README.md                 # field mapping, design notes
├── scripts/
│   └── run.py                        # convenience wrapper (loads .env)
├── vendor/                           # vendored from Zafran's public repo
│   ├── starlark-runner-mac           # runner binary (macOS)
│   ├── starlark-runner-linux         # runner binary (Linux)
│   ├── genericimport.proto           # Zafran data model definitions
│   ├── ZAFRAN_README.md              # runner module reference
│   └── LICENSE
├── .env.example                      # template for credentials
└── .gitignore
```

## Quick start

1. Create an API client in the Falcon console with scopes **Hosts: read** and
   **Vulnerabilities: read**. Note your cloud's base URL (e.g.
   `https://api.us-2.crowdstrike.com`).
2. Copy `.env.example` to `.env` and fill in `CROWDSTRIKE_API_URL`,
   `CROWDSTRIKE_CLIENT_ID`, `CROWDSTRIKE_CLIENT_SECRET`.
3. Run:
   ```bash
   python3 scripts/run.py                  # output to stdout
   python3 scripts/run.py results.json     # output to file
   ```

For mapping details and design decisions see
[integrations/crowdstrike/README.md](integrations/crowdstrike/README.md).
