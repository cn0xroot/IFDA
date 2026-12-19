# .venv (repo root, --system-site-packages, has cve-bin-tool + gsutil on top
# of the system python3's capstone/pyelftools/cryptography/Pillow) goes first
# on PATH so the bare `python3`/`cve-bin-tool` exec.Command() shells out to
# resolve there instead of /usr/bin/python3, which never had cve-bin-tool
# installed (PEP 668 externally-managed-environment; see ENVIRONMENT.md §2).
PATH="/home/init3/Tools/IDA/.venv/bin:$PATH" ./ifda-service -addr :8080 -user admin -pass ifda@2026 -data ./.data
