# SBOM Triage · Why the demo returns 3

The [demo inventory](examples/demo-sbom.cdx.json) includes a component without a usable identity. Four of five components are queried. The fifth stays in the report for review. The demo returns exit code 3 because coverage is partial.

[View the PDF](examples/demo-report/report.pdf) · [Inspect the JSON](examples/demo-report/report.json) · [View CI](https://github.com/sumant30s/sbom-triage/actions/runs/41271276645)

```mermaid
flowchart LR
  A["5 components"] --> B["4 queried"]
  A --> C["1 skipped"]
  B --> D["4 findings in synthetic data"]
  C --> E["Partial report"]
  D --> E
```

## Reproduce on Windows

Run from the project root with Python 3.11 or 3.12. The package installation needs internet access. The demo uses synthetic responses and needs no API keys.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\sbom-triage.exe --demo --output reports/demo
if ($LASTEXITCODE -ne 3) { throw "Unexpected demo exit code $LASTEXITCODE" }
(Get-Content reports/demo/report.json -Raw | ConvertFrom-Json).summary
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m streamlit run app.py --server.address 127.0.0.1
```

In the dashboard, select **Load offline demo**. Inspect the component that needs review. The workflow uses report files instead of a database or hosted REST API. For a demo, use the local dashboard and export only synthetic reports.

## Code map

[Parsing](src/sbom_triage/sbom.py) → [external clients](src/sbom_triage/clients.py) → [priority decisions](src/sbom_triage/triage.py) → [reports](src/sbom_triage/reports.py).

[CI](.github/workflows/checks.yml) covers Windows and Linux. [CLI tests](tests/test_exports_cli.py) and [dashboard tests](tests/test_dashboard.py) exercise different interfaces. The [policy](README.md#priority-policy) is specific to this project.
