# Email Authentication Rollout Lab

**Change review for MAIL-122 · Payroll notices**

I’d hold enforcement until payroll’s signing change shows up at both receivers. Under the original configuration, Meridian reports a passing SPF check for `bounce.paypost.example` and a passing DKIM signature from `paypost.example`. Employees see `payroll.northstar.example` in the From address. All 100 payroll observations in this two-day sample fail DMARC. The service owner’s approval for this sender is MAIL-122. [Meridian’s original XML](fixtures/baseline/2026-11-18-meridian.xml) · [Sender approvals](fixtures/inventory.json)

[Open the report viewer](https://jintkim12.github.io/dmarc-rollout-lab/) · [Read the investigation notes](ENGINEERING.md)

[![Report viewer showing payroll authentication and the source evidence](preview.png)](https://jintkim12.github.io/dmarc-rollout-lab/)

| Approved observations that fail | Relaxed alignment | Strict alignment |
| --- | ---: | ---: |
| Original reports | 100 | 300 |
| Payroll adds its own passing signature, selector `pay-a` | 0 | 200 |
| Payroll signature fails under `pay-b` on November 19 | 44 | 244 |

The row that matters after the repair is the one for the next day. In the regression replay, Meridian counts 28 payroll observations signed under the failing `pay-b` selector. Beacon counts 16. The vendor’s signature still passes in both reports. Strict alignment is a separate change for the service alerts team. Their 200 observations pass under relaxed alignment because the parent domain signs their mail. [Meridian’s November 19 XML](fixtures/regression/2026-11-19-meridian.xml) · [Beacon’s November 19 XML](fixtures/regression/2026-11-19-beacon.xml)

Each replay covers the same 1,960 receiver observations, including 1,900 attributed to approved streams. The reports and service inventory are synthetic. Receivers reported their authentication results under a monitoring policy. The counts measure exposure under a proposed change and do not establish delivery, unique messages across receivers or sender intent. [Full replay data](report.json)

## Run it locally

Run these commands from the repository root with Python 3.11 or later.

```sh
python engine.py
python build_view.py
python -m unittest discover -v
python engine.py --check
python build_view.py --check
```

Open `index.html` directly. Python’s standard library is enough for the replay and the offline viewer.
