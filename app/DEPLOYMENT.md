# Deployment Modes

SAST Scanner supports two deployment modes:

## 1. Self-Hosted Mode (Default)

For users running the application on their own infrastructure.

**Features:**
- ✅ Real-time file monitoring
- ✅ Direct file system access
- ✅ Docker volume mounting
- ✅ Full control over security

**Setup:**
```bash
# No special configuration needed - this is the default
docker compose up -d
```

Before the first start, validate the local setup:
```bash
python scripts/preflight_check.py
```

**Use Cases:**
- Internal company deployments
- Development environments
- Security-sensitive organizations
- Users who want full control

## 2. SaaS Mode

For public cloud deployments where users don't have direct file system access.

**Features:**
- ✅ File uploads
- ✅ Git repository integrations (GitHub/GitLab)
- ✅ CI/CD webhooks
- ✅ API access
- ❌ No real-time file monitoring (not applicable)

**Setup:**
```bash
# Set environment variable
export DEPLOYMENT_MODE=saas
docker compose up -d
```

Or in `docker-compose.yml`:
```yaml
environment:
  - DEPLOYMENT_MODE=saas
```

**Use Cases:**
- Public cloud deployments
- Multi-tenant SaaS applications
- API-first services

## Real-Time Scanner

**Self-Hosted Mode:**
- Users can mount directories in `docker-compose.yml`
- Or specify host paths (with automatic resolution)
- Real-time monitoring of file changes

**SaaS Mode:**
- Real-time scanner is hidden
- Users upload files or connect Git repositories
- Better suited for cloud deployments

## Adding Host Paths for Real-Time Scanning (Self-Hosted)

### Option 1: Manual Mount (Recommended)

Set the mounted directory in `.env`:
```bash
SAST_PROJECTS_PATH=/absolute/path/to/your/project
```

The container will expose it under `/app/projects`.

## AI Provider Selection

The backend supports two AI modes:

Ollama (local):
- Set `SAST_AI_PROVIDER=ollama`
- Set `OLLAMA_BASE_URL` to your Ollama server URL
- Optional `SAST_AI_MODEL=qwen3.5:9b`
- Optional `SAST_AI_OLLAMA_THINK=false` (recommended for reasoning models like qwen3.5 to avoid empty `response`)
- Optional `SAST_AI_OLLAMA_REQUEST_TIMEOUT=0` to disable timeout for slow local models

Google AI Studio (Gemini):
- Set `SAST_AI_PROVIDER=google`
- Set `SAST_AI_API_KEY` (Google AI Studio API key)
- Optional `SAST_AI_MODEL=gemini-1.5-flash`
- Optional `SAST_AI_BASE_URL=https://generativelanguage.googleapis.com`

With Docker, use `.env` based on `.env.example`, then `docker compose up -d`.

## Production Checklist

1. Run `python scripts/preflight_check.py`.
2. Build the frontend once with `cd web/frontend && npm ci && npm run build` if you serve static assets outside Docker.
3. Set `SAST_ALLOWED_ORIGINS` to the exact UI domains instead of `"*"`.
4. Set `SAST_PROJECTS_PATH` explicitly for self-hosted real-time scanning.
5. If using Google AI Studio, set `SAST_AI_API_KEY` before startup.

### Option 2: Automatic Detection

1. Go to Real-Time Scanner page
2. Select "Host Path" option
3. Enter your host path (e.g., `/Users/username/myproject`)
4. System will provide instructions if mount is needed

## Future Features (SaaS Mode)

- GitHub App integration
- GitLab integration
- CI/CD pipeline scanning
- Repository webhooks
- Scheduled scans
