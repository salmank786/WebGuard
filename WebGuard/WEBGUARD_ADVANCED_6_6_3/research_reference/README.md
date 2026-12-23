# Orphan Detector research source (integrated reference)

These are the original supporting research scripts from the second uploaded project. They are retained for traceability and reproducibility of the archive-study workflow (local archive fixture, candidate processing, labels, funnel charts, and accuracy measurement).

**These scripts are now linked to the dashboard.** The *Research evaluation* tab calls `website/research.py`, which runs them in a temporary copy on the local test site only and shows the funnel, accuracy and charts. They are still not a second application. Its single `/api/crawl` workflow uses the integrated implementations in `website/server.py` and `website/orphan_steps.py`.

The runtime integration carries over the research pipeline's core methods: last-seen archive discovery, non-page resource filtering, DUDe dynamic URL filtering, liveness checks, size filtering, SimHash similarity, orphan scoring, page labels, redirect/frame following, and funnel counts. WebGuard adds the bounded same-origin crawler and passive security review around those methods.

To run the original scripts independently for research reproduction, follow their original `run_all.sh` / `run_real.sh` workflow only in a controlled test environment. They are not part of a normal website scan.


## Dependencies for dashboard evaluation

Install the project dependencies from the application root with `python -m pip install -r requirements.txt`. This includes Matplotlib, which is required by `check_headers.py` and `draw_funnel.py` to generate the evaluation charts. The dashboard launcher installs these requirements into its project-local `.venv`.
