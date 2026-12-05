# EU AI Act Article 9 as a workflow for a risk team

A working backend slice that turns Article 9 of the EU AI Act (the risk management system for high-risk AI) into a workflow for a risk team. It covers the data model, API, states, sign-off and audit trail. It was written for a practical task.

- [`SUBMISSION.txt`](SUBMISSION.txt): the write-up, as submitted.
- [`REVIEW.md`](REVIEW.md) covers:
  - Article 9 read paragraph by paragraph, and what each reading means for the code;
  - how it is handled in practice;
  - the findings and fixes;
  - the full test matrix;
  - the mutation results.
- [`art9/`](art9): the service, in FastAPI.
  - `workflow.py`: gates and sign-off.
  - `service.py`: the operations and access rules.
  - `store.py`: the in-memory and PostgreSQL stores.
  - `auth.py`: bearer tokens.
  - `audit.py`: the hash-chained trail.
  - `clauses.py`: the Article 9 text, from EUR-Lex.
- [`schema.sql`](schema.sql): the PostgreSQL schema, with row-level security per tenant, and the triggers and checks that hold whoever connects.
- [`tests/`](tests): 140 tests, each named for the rule it checks. The API tests run against both stores.
- [`mutate.py`](mutate.py): breaks each of 141 rules in turn and checks that its test fails on an assertion.

## Run

Python 3.12 or later with [uv](https://docs.astral.sh/uv/). Tested on 3.14.

```bash
uv run pytest -q
```

```bash
uv run python mutate.py
```

The PostgreSQL tests need a local server reachable through `psql`. They create and drop their own database and role. Without a server, the PostgreSQL runs are skipped.

To serve the API, see section 10 of [`REVIEW.md`](REVIEW.md).
