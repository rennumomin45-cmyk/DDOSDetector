# Contributing

Thanks for helping improve Minimon. Contributions that keep the project useful
as a small, testable learning project are welcome.

## Set up

Use Python 3.11 or newer. From the repository root, install the package in
editable mode:

```console
python -m pip install -e .
```

The install includes the test runner. For linting, install the development
extra:

```console
python -m pip install -e ".[dev]"
```

## Before submitting

Run the test suite:

```console
pytest
```

If you installed the development extra, also run:

```console
ruff check .
ruff format --check .
```

Keep changes focused, add or update tests for behavior changes, and update
documentation when user-facing behavior or configuration changes. Do not
include real credentials, private traffic captures, or other sensitive data in
issues or pull requests.

## Pull requests

Describe the problem and the change, note any relevant testing, and call out
configuration or compatibility impacts. Keep pull requests limited to one
coherent change where practical.
