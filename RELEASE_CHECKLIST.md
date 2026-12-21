# Release checklist (manual; nothing here is automated)

> deserguard is prepared **locally only**. No GitHub repo has been created and nothing has
> been pushed or published to PyPI. Each step below is a deliberate, human-approved action.

## 0. Owner/namespace

The owner is **`matthiasstralman`**. All URLs point to `github.com/matthiasstralman/deserguard`
(`pyproject.toml` `[project.urls]`, `src/deserguard/cli.py` `_HOMEPAGE`, and the `README.md`
name note). The repo is created **private** first; the public visibility flip and the PyPI
publish are the two held steps below.

(PyPI name `deserguard` was free as of 2026-12-20; re-check at release time.)

## 1. Pre-flight (local)

- [ ] `pip install -e ".[dev]"`
- [ ] `python tools/evaluate.py` → **15/15**
- [ ] `deserguard scan corpus/vulnerable` exits 1; `deserguard scan corpus/hardened` exits 0
- [ ] `deserguard scan corpus/vulnerable --format sarif` is valid SARIF 2.1.0
- [ ] re-run `docs/VALIDATION.md` out-of-sample numbers if any rule changed
- [ ] bump `version` in `pyproject.toml` **and** `src/deserguard/__init__.py`

## 2. Build (local, no upload)

```bash
python -m build            # produces dist/*.whl and dist/*.tar.gz
twine check dist/*
# confirm the wheel bundles the rules:
python -c "import zipfile,glob; z=zipfile.ZipFile(glob.glob('dist/*.whl')[0]); assert 'deserguard/rules/deserguard.yaml' in z.namelist(), z.namelist()"
```

## 3. GitHub (human-approved push)

- [ ] create the repo under the chosen owner
- [ ] push `main`; confirm CI (`.github/workflows/ci.yml`) is green
- [ ] (optional) enable code scanning and upload the SARIF from a scheduled scan
- [ ] tag `v0.1.0`

## 4. PyPI (human-approved publish)

- [ ] `twine upload dist/*` (TestPyPI first: `twine upload -r testpypi dist/*`)
- [ ] verify `pip install deserguard` in a clean venv; `deserguard scan <path>` works

**Matthias approves steps 3 and 4 explicitly after review. Claude does not push or publish.**
