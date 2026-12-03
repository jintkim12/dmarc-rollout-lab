# Email Authentication Rollout Lab

A payroll provider's messages passed SPF. Its signing domain also passed DKIM. Why would all 100 payroll observations still fail DMARC?

The vendor authenticated its own domain. Neither passing result aligned with the domain employees saw in the From address. This lab follows the failure from receiver XML to the payroll team's sender approval, then replays a repair and a later signing regression.

**[Open the interactive lab](https://jintkim12.github.io/dmarc-rollout-lab/)** · [Inspect sender approvals](fixtures/inventory.json) · [Read the engineering notes](ENGINEERING.md)

[![Interactive email authentication analysis with sender comparison and payroll evidence](preview.png)](https://jintkim12.github.io/dmarc-rollout-lab/)

## Investigate the rollout

1. Open **Before fix** and select **Payroll notices**. Inspect a receiver record to compare the visible From domain with the domain that actually authenticated. Each report ID links to its source XML.
2. Switch to **After fix**. Adding a passing DKIM signature for the exact payroll domain clears all 100 payroll failures under relaxed alignment. Switch to **Strict** to see a separate 200-count exposure for approved service alerts.
3. Select **Regression** and choose the second report date. The payroll domain now matches, but the signature under the new selector fails. Seeing a familiar domain is insufficient to count a pass.

| Report set | Approved traffic failing relaxed alignment | Approved traffic failing strict alignment |
| --- | ---: | ---: |
| Before the payroll fix | 100 | 300 |
| After the payroll fix | 0 | 200 |
| After a signing regression | 44 | 244 |

Each replay holds volume and the owner-approved inventory constant. Four accepted reports from two receivers cover a reported count of 1,960 across two days. One redelivery contributes no additional volume. Two conflicting files and two overlapping files are quarantined. Ten unattributed observations pass DMARC, illustrating why alignment and sender ownership need independent evidence.

## Reproduce the results

From the repository root, run these commands with Python 3.11 or later. The engine and the self-contained browser view require no third-party packages.

```sh
python engine.py
python build_view.py
python -m unittest discover -v
python engine.py --check
python build_view.py --check
```

Open `index.html` directly to inspect the results offline. The [aggregate evidence](report.json) retains report IDs, counts, authentication methods, selectors, From domains, reported dispositions, modeled decisions and approval references.

All messages, identities and reports are synthetic. The lab uses supplied organizational-domain boundaries and a documented XML input profile. Counts describe receiver observations. Actual delivery outcomes, unique message counts and attacker identity cannot be inferred from these aggregates. The alignment and reporting concepts follow [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html) and [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html).
