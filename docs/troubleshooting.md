# Troubleshooting

| What you see | Why | Fix |
| --- | --- | --- |
| `python: command not found` or the wrong version | Python 3.14 is not first on the PATH | Use `python3.14 -m venv .venv` (macOS, Linux) or `py -3.14 -m venv .venv` (Windows) |
| PowerShell refuses `Activate.ps1` | Script execution is restricted | Run `Set-ExecutionPolicy -Scope Process RemoteSigned`, then activate again |
| `No module named fastapi`, or `uvicorn: command not found` | The virtual environment is not active, or the install step was skipped | Activate `.venv`, then `pip install -e ".[dev]" -c constraints.txt` from the repository folder |
| `Address already in use` on port 8000 | Another program uses the port | `uvicorn securedesk.api:app --port 8010` and open that port |
| Every request returns 401 after a restart | No `SECUREDESK_JWT_SECRET` is set, so a new one is created at each start | Put a value in `.env` (see `.env.example`), start with `--env-file .env`, then sign in again |
| The page says "Lab mode is off" | `SECUREDESK_LAB` is not `1`, or `.env` was not loaded | Set `SECUREDESK_LAB=1` in `.env` and start with `--env-file .env` |
| Old data after you changed the seed | The database file is kept between runs | Stop the app and delete `securedesk.db` (Docker: `docker compose down -v`) |
| `Set OLLAMA_MODEL to the name of a model you pulled` | The Ollama model is selected but no model name is given | `ollama pull <model>`, then set `OLLAMA_MODEL=<model>` |
| Connection refused to port 11434 | Ollama is not running | Start the Ollama app, or `ollama serve` |
| Ollama answers are very slow | The model is too large for the machine | Use the simulated model. All labs and tests work with it |
| `docker compose` cannot bind port 8000 | Port in use | Change the left side of `127.0.0.1:8000:8000` in `docker-compose.yml` |
| 429 "Too many requests" while testing by hand | The rate limit works: 20 requests per minute per user | Wait a minute, or sign in as another lab user |
