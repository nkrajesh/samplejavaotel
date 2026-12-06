# Python & `pytest` Quick-Start Guide (Monorepo Setup)

A beginner-friendly reference for organizing, running, and testing Python scripts inside a monorepo—written with Java/Node.js equivalents in mind.

---

## 1. Monorepo Folder Layout

In a monorepo, **GitHub Actions workflows** live at the very top root (`.github/workflows/`), while your **Python scripts, `pytest.ini`, and `tests/`** live together inside your project subfolder (`iam-key-governance/`):

```text
my-monorepo/
├── .github/
│   └── workflows/
│       ├── 1-iam-key-audit-report.yml
│       └── 2-iam-key-cleanup.yml
├── iam-key-governance/              <-- Your project folder
│   ├── scripts/
│   │   ├── generate_key_report.py   <-- Production code
│   │   └── cleanup_keys.py          <-- Production code
│   ├── tests/
│   │   ├── test_generate_key_report.py  <-- Unit & integration tests
│   │   └── test_cleanup_keys.py         <-- Unit & integration tests
│   ├── pytest.ini                   <-- Tells pytest where your scripts live
│   └── README.md
└── other-service/
```

---

## 2. Setting Up Your Python Virtual Environment (`venv`)

Think of a Python `venv` like a local `node_modules/` folder—it keeps your project's packages isolated from the rest of your Mac.

### Create and Activate (One-Time Setup)
```bash
cd iam-key-governance
python3 -m venv .venv
source .venv/bin/activate
```
*(You will see `(.venv)` appear in your terminal prompt.)*

### Install Dependencies
```bash
pip install boto3 pytest "moto[iam,s3]"
```

---

## 3. Configuring `pytest.ini` (Avoids Import Errors)

Because your production code is in `scripts/` and your tests are in `tests/`, create a 2-line file named `pytest.ini` inside `iam-key-governance/`:

```ini
[pytest]
pythonpath = scripts
```

With this file in place, your test files can simply write:
```python
from generate_key_report import classify_key
```
without `ModuleNotFoundError`.

---

## 4. `pytest` Essentials (Java / JUnit Equivalents)

| Concept | Java / JUnit 5 | Python / `pytest` |
| :--- | :--- | :--- |
| **Test file name** | `*Test.java` | `test_*.py` (must start with `test_`) |
| **Test method/function** | `@Test void shouldPass()` | `def test_should_pass():` (must start with `test_`) |
| **Assertions** | `assertEquals(expected, actual)` | `assert actual == expected` (plain Python `assert`) |
| **Setup / Teardown** | `@BeforeEach` | `@pytest.fixture` |
| **Parameterized tests** | `@ParameterizedTest` | `@pytest.mark.parametrize(...)` |
| **Temp files/folders** | `@TempDir Path tmp` | Built-in `tmp_path` parameter (auto-cleaned) |
| **Mocking objects** | Mockito (`mock(...)`) | `from unittest.mock import MagicMock` |
| **Mocking AWS services** | LocalStack | `@mock_aws` (from `moto` library) |

---

## 5. How to Run Your Script & Tests

### Run All Tests
Always run `pytest` from your project subfolder (`iam-key-governance/`), **not** from inside `tests/`:
```bash
cd iam-key-governance
pytest -v
```
* `-v` (verbose) prints each individual test name and `PASSED` / `FAILED`.
* `-s` prints any `print(...)` statements inside your code during a test run.

### Run a Single Test File
```bash
pytest tests/test_generate_key_report.py -v
```

### Run the Script Locally (Offline with Downloaded CSV)
```bash
python scripts/generate_key_report.py \
  --account_id 111111111111 \
  --account_name dev \
  --cred_report ~/Downloads/credential_report.csv \
  --output_dir reports/dev
```

### Run the Script Locally (Live AWS)
```bash
python scripts/generate_key_report.py \
  --account_id 111111111111 \
  --account_name dev \
  --output_dir reports/dev
```

---

## 6. Quick Troubleshooting

* **`command not found: pytest`:** Make sure your virtual environment is active (`source .venv/bin/activate`), or run `python3 -m pytest -v`.
* **`ModuleNotFoundError: No module named 'generate_key_report'`:** Ensure `pytest.ini` exists in `iam-key-governance/` with `pythonpath = scripts` and that you are running `pytest` from `iam-key-governance/`.
* **`pytest` says `collected 0 items`:** Check that both your test file (`test_*.py`) and your test functions (`def test_*():`) start with `test_`.
