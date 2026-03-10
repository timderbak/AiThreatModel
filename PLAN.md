# AiThreatModel — AI-Powered Threat Modeling

## Architecture

```
Browser (index.html)
    │
    │  POST /api/scan  (github_urls[] + app_description + language)
    ▼
FastAPI (app/main.py)
    │  BackgroundTask in thread pool:
    │    for each URL: clone → semgrep → collect structure
    │    then: generate_threat_model()
    │
    ├─── GET /api/scan/{id}        SSE stream (live progress)
    └─── GET /api/scan/{id}/report Full JSON ThreatModelReport

Pipeline (per repo):
  git_service.py          →  scanner_service.py         →  threat_service.py
  clone_repo()               run_semgrep()                 generate_threat_model()
  [temp dir]                 collect_file_tree_v2()        [Claude API → ThreatModelReport]
                             read_key_files()              [incl. Mermaid diagram]
```

## Files

```
aithreatmodel/
├── PLAN.md
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
└── app/
    ├── __init__.py
    ├── main.py                    FastAPI app, endpoints, SSE, background tasks
    ├── config.py                  Pydantic settings from ENV
    ├── models.py                  STRIDE threat models, data flow diagram models
    ├── services/
    │   ├── __init__.py
    │   ├── git_service.py         clone_repo(), cleanup_repo()
    │   ├── scanner_service.py     run_semgrep(), collect_file_tree_v2(), read_key_files()
    │   └── threat_service.py      generate_threat_model() → ThreatModelReport
    ├── prompts/
    │   ├── __init__.py
    │   └── threat_model_prompt.py SYSTEM_PROMPT, JSON_SCHEMA, build_system_prompt()
    └── static/
        └── index.html             Single-page cyber-themed frontend with Mermaid diagrams
```

## Key Differences from VulnLens

| Feature | VulnLens | AiThreatModel |
|---------|----------|---------------|
| Input | 1 repo URL | 1–2 repo URLs + app description |
| Output | Vulnerability triage report | STRIDE threat model + data flow diagram |
| Approach | Find & filter known vulns | Model attack surfaces & threat scenarios |
| Diagram | ❌ | ✅ Mermaid data flow diagram with threat markers |
| Focus | False positive reduction | Real-world attack scenario modeling |

## Running Locally

```bash
cd aithreatmodel
cp .env.example .env
# Edit .env and add your ANTHROPIC_API_KEY

pip install -r requirements.txt

uvicorn app.main:app --reload --port 8081
# Open http://localhost:8081
```

## Docker Deploy

```bash
cp .env.example .env
# Edit .env with real ANTHROPIC_API_KEY
docker-compose up -d --build
# Open http://your-vps:8081
```
