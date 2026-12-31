# NetSecure

Review changes across saved network assessment reports. Compare the latest counts with earlier reports for the same asset and profile, inspect the original evidence, and export a compact summary.

**[Try the interactive demo](https://parthkotadiya36.github.io/NetSecure/)** · [Model and benchmarks](MODEL.md) · [Report a problem](https://github.com/parthkotadiya36/NetSecure/issues)

![NetSecure demo showing changes versus historical medians](overview.png)

## Explore three examples

Open the report selector in the demo. Switch between **Unusual change**, **Within the usual range** and **Building a baseline**. Compare each bar with its median marker. Open the corresponding report or save its comparison as JSON.

The public demo uses fixed examples and contacts no assessment API. The local application computes comparisons from SQLite. Only completed, earlier records with a matching asset and profile count toward the baseline.

## What the model can tell you

NetSecure compares host, open-port and finding totals using a three-nearest-neighbor model. It needs at least nine comparable prior reports and uses up to 50. Before that it shows available counts and withholds a classification.

A sudden drop to zero may be a collection problem. A large increase might be a planned deployment. Similar totals can conceal different findings. Check the underlying evidence and the change record before taking action.

In a reproducible simulation of 250 histories the model flagged 16 routine variations, 56 small increases, 228 large increases and 250 complete coverage losses. Small changes were often missed. These figures measure behavior on simulated reports only. [See the full experiment](MODEL.md).

## Use the demo offline

In a Linux terminal at the repository root with Python 3 installed, run the following and visit [the local demo](http://127.0.0.1:5173).

~~~sh
python3 -m http.server 5173 --bind 127.0.0.1 --directory demo
~~~

## Local report review

Use a trusted local machine. The API has no multi-user access control. Keep stored data and HTML reports private. Only assess systems you own or are explicitly authorized to manage. The history model reads stored totals and never initiates an assessment.

In terminal 1 at the repository root, use Python 3.11 or newer.

~~~sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000
~~~

In terminal 2 at the repository root, stop the static demo first if it is using port 5173. Then start the local interface.

~~~sh
python3 -m http.server 5173 --bind 127.0.0.1 --directory frontend
~~~

Open [the dashboard](http://127.0.0.1:5173) to review existing records. A new installation starts with no history. The [local API reference](http://127.0.0.1:8000/docs) describes the report routes, including `GET /api/scans/{scan_id}/drift`. The separate assessment feature requires Nmap. The demo, comparison model and offline tests do not.

## Run checks

In a terminal at the repository root with the virtual environment active, run the following.

~~~sh
python -m report_drift
python -m pytest -q --ignore=tests/e2e
python -m playwright install chromium
python -m pytest -q tests/e2e
~~~

Browser tests use temporary loopback servers and mocked API responses. Use fictional reports for contributions. Please include the expected and observed behavior and omit real asset identifiers.
