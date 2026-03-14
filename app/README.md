# SAST YAML Rules

This project loads a directory of YAML tool descriptors (format similar to analysis-tools-dev/static-analysis/data/tools), normalizes them into generic rules, and uses them for static analysis (Python/JS in MVP).

Stage highlights:
- YAML loader (`core/yaml_loader.py`)
- Normalizer (`core/normalizer.py`)
- Parsers for Python/JS (`core/parsers/*`)
- Detectors: signature, heuristic, taint (`core/detectors/*`)
- Engine (`core/engine.py`) + HTML report (`core/report.py`)
- CLI (`cli/sast.py`) and FastAPI API (`web/backend/main.py`)

## Quick start

Create a virtualenv and install dependencies:
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

Run tests:
```bash
pytest -q
```

Generate normalized rules preview from your YAML tools dir:
```bash
python scripts/generate_normalized_rules_preview.py /home/mirmeweu/Desktop/projects/sast/tools
```

Run a scan (examples included):
```bash
python -m sast_yaml_rules.cli.sast scan ./sast_yaml_rules/data/examples \
  --rules-dir /home/mirmeweu/Desktop/projects/sast/tools \
  --output ./reports/report.json \
  --html ./reports/report.html \
  --languages python js --jobs 4 --include-deprecated --ai --ml
```

Dry-run (only load rules and summarize):
```bash
python -m sast_yaml_rules.cli.sast scan ./sast_yaml_rules/data/examples \
  --rules-dir /home/mirmeweu/Desktop/projects/sast/tools \
  --dry-run --languages python js
```

API server (dev):
```bash
uvicorn sast_yaml_rules.web.backend.main:app --reload
```

Docker (API):
```bash
docker compose up --build -d
# API at http://127.0.0.1:3000
# POST a scan
curl -s -X POST http://127.0.0.1:3000/scan -H 'content-type: application/json' -d '{
  "path": "./sast_yaml_rules/data/examples",
  "rules_dir": "/app/tools",
  "languages": ["python", "javascript"],
  "ai": false
}'
# List rules
curl -s 'http://127.0.0.1:3000/rules?language=python&rule_type=taint'
```

## AI provider selection (Ollama vs Google AI Studio)

The AI features (explanations + AI detector) use `SAST_AI_PROVIDER` to choose a backend.

Ollama (local):
```bash
export SAST_AI_PROVIDER=ollama
export OLLAMA_BASE_URL=http://localhost:11434
export SAST_AI_MODEL=qwen3.5:9b
export SAST_AI_OLLAMA_THINK=false
export SAST_AI_OLLAMA_REQUEST_TIMEOUT=0
```

Google AI Studio (Gemini):
```bash
export SAST_AI_PROVIDER=google
export SAST_AI_API_KEY=your_api_key_here
export SAST_AI_MODEL=gemini-1.5-flash
# Optional override:
export SAST_AI_BASE_URL=https://generativelanguage.googleapis.com
```

Docker compose:
```bash
cp .env.example .env
docker compose up --build -d
# Optional: run bundled Ollama container
docker compose --profile ollama up --build -d
```

## Acceptance criteria
- `python -m sast_yaml_rules.cli.sast scan examples_path --rules-dir data/tools --output reports/report.json` completes and writes `reports/report.json`.
- `sast_yaml_rules/data/normalized_rules.json` is created/updated from YAML in rules dir (and persisted to SQLite).
- For `sast_yaml_rules/data/examples/python/sql_injection.py`, at least one finding with `rule_type` signature or taint is reported.
- `pytest` passes locally.
- `docker compose up --build` runs the API and `POST /scan` returns an id; `GET /report/{id}` returns JSON.
- YAML with `deprecated: true` appears in results with `deprecated=true` but is excluded from default summary unless `--include-deprecated` used.

## Notes
- Logs are structured JSON where applicable.
- Types and docstrings included across modules.
- Extensibility points: add new languages under `core/parsers/*` and detectors under `core/detectors/*`.
- ML filter is optional and off by default; when `--ml` is enabled without a trained model, it keeps `final_confidence` equal to `raw_confidence`.
