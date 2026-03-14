README.md line-by-line
L1: Title heading for the project name.
L2: Blank line for readability.
L3: One-sentence summary of what the project does: load YAML tool descriptors, normalize them, and run static analysis (MVP languages).
L4: Blank line.
L5: Section label introducing highlighted pipeline stages.
L6: Bullet noting the YAML loader module and where it lives.
L7: Bullet noting the normalizer module.
L8: Bullet noting Python/JS parsers location.
L9: Bullet noting detectors (signature/heuristic/taint).
L10: Bullet noting scan engine and HTML report module.
L11: Bullet noting CLI entrypoint and FastAPI backend.
L12: Blank line.
L13: Section heading for quick start instructions.
L14: Blank line.
L15: Sentence introducing virtualenv setup.
L16: Fenced code block start with bash for setup commands.
L17: Command to create venv and activate it.
L18: Command to install Python dependencies.
L19: Code block end.
L20: Blank line.
L21: Sentence introducing tests.
L22: Code block start for pytest.
L23: pytest command with quiet output.
L24: Code block end.
L25: Blank line.
L26: Sentence introducing normalized rules preview generation.
L27: Code block start for script invocation.
L28: Command running the preview generator with a tools directory path.
L29: Code block end.
L30: Blank line.
L31: Sentence introducing an example scan command.
L32: Code block start for scan command.
L33: CLI scan invocation (module entrypoint) and target path.
L34: Rules directory argument.
L35: JSON output path.
L36: HTML output path.
L37: Languages, jobs, deprecated rules, AI/ML flags.
L38: Code block end.
L39: Blank line.
L40: Sentence introducing dry-run mode.
L41: Code block start.
L42: CLI scan invocation with dry-run.
L43: Rules directory argument.
L44: Dry-run and language filters.
L45: Code block end.
L46: Blank line.
L47: Sentence introducing dev API server.
L48: Code block start.
L49: uvicorn command to run FastAPI app with reload.
L50: Code block end.
L51: Blank line.
L52: Sentence introducing Docker usage.
L53: Code block start.
L54: docker compose command to build and run.
L55: Comment showing API URL.
L56: Comment introducing a scan POST example.
L57: curl POST command start with JSON payload.
L58: JSON field: path to scan.
L59: JSON field: rules_dir inside container.
L60: JSON field: languages list.
L61: JSON field: ai flag.
L62: JSON payload end and command end.
L63: Comment introducing list rules.
L64: curl GET for rules filtered by language and type.
L65: Code block end.
L66: Blank line.
L67: Section heading for AI provider selection.
L68: Blank line.
L69: Sentence describing SAST_AI_PROVIDER usage.
L70: Blank line.
L71: Label for Ollama configuration.
L72: Code block start.
L73: export SAST_AI_PROVIDER for local Ollama.
L74: export OLLAMA_BASE_URL.
L75: export SAST_AI_MODEL.
L76: Code block end.
L77: Blank line.
L78: Label for Google AI Studio configuration.
L79: Code block start.
L80: export provider as google.
L81: export API key.
L82: export model name.
L83: Comment about optional override.
L84: export base URL for Gemini API.
L85: Code block end.
L86: Blank line.
L87: Label for docker compose usage with .env.
L88: Code block start.
L89: Copy example env to .env.
L90: docker compose up with build.
L91: Comment about optional Ollama container.
L92: docker compose with ollama profile.
L93: Code block end.
L94: Blank line.
L95: Section heading for acceptance criteria.
L96: Bullet: CLI scan completes and writes report.json.
L97: Bullet: normalized_rules.json created/updated and persisted to SQLite.
L98: Bullet: at least one finding for sample SQL injection.
L99: Bullet: pytest passes.
L100: Bullet: docker compose up works; API scan/report endpoints respond.
L101: Bullet: deprecated rules appear only when requested.
L102: Blank line.
L103: Section heading for notes.
L104: Bullet: logs are structured JSON where applicable.
L105: Bullet: code has types and docstrings.
L106: Bullet: extensibility points for parsers and detectors.
L107: Bullet: ML filter is optional and default behavior.
