# MAIL-122 review notes

The two receivers in this exercise are Beacon and Meridian. Both report the same two UTC dates, November 18 and 19, 2026. Each replay uses the same sender inventory and message volumes. Only the payroll signing results change. The three replay totals therefore represent three versions of one workload.

## The record behind the 44

Meridian’s November 19 regression report groups 28 observations under source IP `203.0.113.40`. Its envelope sender is `bounce.paypost.example` and its From domain is `payroll.northstar.example`. Those three values match the Payroll systems entry MAIL-122. [Meridian XML](fixtures/regression/2026-11-19-meridian.xml) · [Owner inventory](fixtures/inventory.json)

| Receiver evidence in that row | Result | What it establishes |
| --- | --- | --- |
| SPF, MAIL FROM `bounce.paypost.example` | Pass | The envelope sender authenticated under the vendor’s domain. |
| DKIM, `d=paypost.example`, `s=vendor-a` | Pass | The vendor signature verified. Its domain differs from payroll’s. |
| DKIM, `d=payroll.northstar.example`, `s=pay-b` | Fail | The signature carrying the payroll domain failed verification. |

Beacon counts 16 more in the same state. That accounts for all 44 approved failures under relaxed alignment after the regression. In the repaired fixture both receivers report `pay-a` passing for the payroll domain. The failed signature under `pay-b` is enough to pinpoint the affected stream and selector. Aggregate XML alone cannot distinguish a missing key, a signing problem or an in-transit change. [Beacon’s regression record](fixtures/regression/2026-11-19-beacon.xml) · [Meridian after the repair](fixtures/repaired/2026-11-19-meridian.xml)

A separate record uses the same source IP, the payroll From domain and a passing payroll signature under selector `legacy`. Its envelope sender is `postroom.example`. MAIL-122 covers `bounce.paypost.example`, so those 10 passing observations stay unattributed. Another 50 unattributed observations fail. Both groups need an owner before their traffic can inform the approved-sender decision. [November 18 Beacon XML](fixtures/baseline/2026-11-18-beacon.xml)

## Why four reports count

Each replay reads nine XML deliveries and admits four primary daily reports containing 20 rows. The other five files each have a reason for exclusion. [Disputed XML files](fixtures/intake-exceptions)

| Input | Intake decision |
| --- | --- |
| Beacon resends its November 18 report | The reporter, policy domain, report ID and canonical XML digest match. Count it once. |
| Delta uses ID `D-42` twice | The payloads differ. Quarantine both versions, whichever arrived first. |
| Zenith submits `Z-81` and `Z-82` | The time intervals overlap for one reporter and policy. Quarantine both reports. |

I excluded both Zenith reports because their rows give period totals. They give no way to subtract just the observations inside the overlap. The cost is losing any legitimate coverage outside it. Different receivers may cover the same hours. Their counts describe separately reported observations and cannot be deduplicated to unique messages.

The intake computes SHA-256 over canonical XML, groups by case-folded receiver name, policy domain and report ID, then compares inclusive begin/end timestamps. Whitespace changes survive redelivery checks. Reordered records count as a changed payload. Reporter names come from the supplied files. Sender authentication for the report transport and reconciliation of receiver aliases are outside the exercise. All 19 checked-in XML files passed a separate validation against the RFC 9990 Appendix A schema, including the four disputed files. [Aggregate reporting schema](https://www.rfc-editor.org/rfc/rfc9990.html#appendix-A)

## What the replay assumes

For DMARC to pass, at least one of the reported SPF or DKIM identities must authenticate and align with the visible From domain. The evaluator checks each DKIM signature separately and uses the SPF MAIL FROM identity. Strict alignment requires exact normalized domain equality. Relaxed alignment looks up the longest matching organizational domain at a DNS label boundary in the fixture registry. Unknown boundaries quarantine the report. The receiver supplies the raw authentication results. No DNS query or cryptographic re-verification takes place. [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html) · [Exercise domain registry](fixtures/inventory.json)

The input profile accepts plain UTF-8 XML up to 2 MB in the DMARC 2.0 namespace, one UTC date per interval, the exercise policy domain, a monitoring policy and relaxed published alignment. The parser excludes DTDs and requires an explicit, nonempty envelope identity. The source totals describe this bounded corpus. Actual delivery decisions depend on receiver policy. [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html)

## Check the arithmetic

The receiver fixture builder and the replay evaluator share no decision code. The tests compare the recomputed relaxed result with both mechanism verdicts in every accepted row, then check all six exposure totals against a separate acceptance matrix. They also exercise shared IPs, conflicting report IDs, interval boundaries and the November 19 regression. [Acceptance matrix](fixtures/acceptance.json) · [Regression tests](test_engine.py)

```sh
python fixtures/build_reports.py
python engine.py --check
python -m unittest discover -v
```

`--check` compares freshly replayed XML with the published report byte for byte. To evaluate a different fixture directory, run `python engine.py --fixtures PATH --output result.json`. The viewer’s build and verification commands are in the [README](README.md).
