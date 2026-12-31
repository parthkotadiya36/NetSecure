# Reading historical drift

**Question** — Does this completed report look unusual for the same asset and assessment profile? The dashboard compares three counts with their historical medians. It also checks whether the *combination* resembles a previously observed operating mode.

An unexpected decrease can reflect a coverage gap. A planned change can legitimately increase the totals. Review the underlying report and change record before acting. This model cannot tell whether an asset is compromised.

## Data and scope

The local endpoint `GET /api/scans/{scan_id}/drift` reads existing SQLite reports. It uses the most recent 50 completed reports with exactly matching target and profile that finished **before** the selected report started. If completion times tie, report ID breaks the tie. Failed, pending, overlapping, future and undated prior reports are excluded. Deleting history can change the result.

The three features are the number of recorded hosts, port rows with state equal to `open`, and findings across all severities. A single SQL statement aggregates these counts for the selected reports. The response contains totals, medians, signed differences and model metadata only. It does not include report IDs, addresses, service names or evidence text. This endpoint runs no network assessment, stores no model file and sends no telemetry. The rest of the API still handles sensitive data. Keep it local.

## Method

1. **Cold start.** With fewer than nine earlier reports, return `insufficient_history` and a null tail fraction. Historical medians and differences appear as soon as one comparison exists.
2. **Scale.** Pool the candidate with its comparison reports for symmetric ranking. Divide differences in each feature by its median absolute deviation, floored at one count. The displayed medians use earlier reports only.
3. **Fit and score.** For every observation, take its mean Manhattan distance to the three nearest *other* observations. Repeated values count as distinct observations. This unsupervised nearest-neighbor model can accommodate more than one routine operating mode.
4. **Rank.** The tail fraction is the share of observations, including the candidate, scoring at least as high as the candidate. Ties count together. A fraction at or below 0.10 produces `unusual`. Otherwise the result is `typical`. With nine earlier observations the smallest possible fraction is 1/10. Identical observations yield 1.

The fraction is a relative rank. It is neither a probability of compromise nor a calibrated confidence score. An unusual combination may have modest individual differences. Medians describe individual features and do not decompose the model score.

## Reproducible offline check

From the repository root in the project Python environment, run the following commands.

~~~sh
python -m report_drift
python -m pytest -q tests/test_drift.py
~~~

The benchmark uses a fixed seed of 31415 and 250 independent synthetic histories of 20 reports each. Routine counts fluctuate around two operating modes. Each history is tested with one ordinary observation and three paired artificial changes. The simple comparison flags any difference from the most recent observation. The model uses the full history.

| Candidate scenario | Any count changed | Model flagged unusual |
| --- | ---: | ---: |
| Ordinary variation | 246 / 250 | 16 / 250 |
| Two additional open rows and findings | 245 / 250 | 56 / 250 |
| Ten additional open rows and findings | 250 / 250 | 228 / 250 |
| Coverage drops to zero | 250 / 250 | 250 / 250 |

This experiment checks sensitivity to simulated changes. It does not measure real incident detection. In these trials, the model missed most small increases and flagged 16 ordinary observations. Review individual findings even when the totals look typical. Recurring changes may become part of the baseline. Asset reassignment, configuration changes and correlated observations can also distort the comparison. The public demo illustrates the interface with sample data.
