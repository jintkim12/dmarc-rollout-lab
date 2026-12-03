# Engineering notes

The fixture freezes receiver coverage and sending volume so that one change to a payroll signature can be isolated. Each replay is a counterfactual of the **same two reporting days**. Adding counts across the three replays would triple-count the experiment.

## Reproduce the result

From the repository root with Python 3.11+, run the following. The replay uses only the standard library.

```sh
python fixtures/build_reports.py
python engine.py --check
python -m unittest discover -v
```

The fixture builder reproduces the XML from a separately authored synthetic receiver schedule. The evaluator reparses the actual XML on disk. Run `python engine.py` to write a fresh report, or pass `--fixtures` and `--output` to replay an alternate fixture directory. For a new scenario to be comparable, keep its reporting periods, receiving organizations and stream volumes fixed.

## Rollout decision

| Scenario | Approved observations | At risk under relaxed alignment | At risk under strict alignment |
|---|---:|---:|---:|
| Before repair | 1,900 | 100 | 300 |
| After payroll signs with its exact From domain | 1,900 | 0 | 200 |
| After day-two payroll signing failure | 1,900 | 44 | 244 |

At baseline, payroll's SPF check and DKIM signature pass on the vendor's domains. Neither identifier aligns with payroll's visible From domain. Adding the exact-domain payroll signature clears all 100 approved failures at relaxed alignment. A later failure on selector `pay-b` exposes 44 observations across both receivers on November 19. Even after payroll is repaired, strict alignment still exposes 200 approved alerts signed by a parent domain. The 50 failing unattributed observations and 10 passing unattributed observations remain a separate open ownership question in every replay.

These numbers measure hypothetical eligibility for a receiver's handling of DMARC failures. Receivers can apply local policy. Aggregate reports contain grouped observations and cannot establish actual final delivery, distinct messages across receivers, or whether a message was malicious.

## Evidence model

- **Corpus.** Each scenario includes four daily reports from two synthetic receivers, one exact redelivery and four disputed deliveries from two additional reporters. The four accepted reports contain 20 aggregate rows. All addresses and domains belong to the synthetic exercise. The XML format uses the DMARC 2.0 namespace and the aggregate reporting elements for observations, identities and raw authentication results. [RFC 9990](https://www.rfc-editor.org/rfc/rfc9990.html)
- **Intake order.** Parse supported fields and compute a SHA-256 digest of canonical XML. Group by receiver name, policy domain and report ID. Match canonical copies once. If an ID has conflicting content, quarantine every version of that ID. For distinct IDs from the same receiver and policy, quarantine both groups if their inclusive UTC reporting windows overlap. Different receiver organizations can cover the same interval. This deliberately conservative policy excludes ambiguous coverage even where a human might later prove the messages disjoint. XML record reordering is treated as a content change. Real report transport authentication and sender alias resolution fall outside the fixture.
- **Ownership.** A synthetic service owner's inventory records an approval reference for each authorized combination of source IP, visible From and envelope From. Unmatched records remain unattributed. One unmatched stream shares the payroll IP and a passing payroll-domain DKIM signature. Its envelope identity differs, so it remains open for review. An inventory match here is an exercise assumption about a sending stream; message-level authorization would need additional independent evidence.
- **Authentication.** Raw authentication evidence comes from the receiver. For each reported DKIM signature and the eligible MAIL FROM SPF identity, require a passing result and a matching domain. One qualifying method suffices. A failing signature with the correct domain and a passing signature with the wrong domain can coexist in the same record. The evaluator keeps both. Its relaxed results are tested against the separately emitted receiver verdict for each mechanism. This lab does not perform cryptographic DKIM verification or repeat SPF lookups. [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html)
- **Organizational domains.** Strict comparison uses the exact normalized domain. Relaxed comparison uses the longest label-boundary match in the explicit exercise registry. Unmapped domains are quarantined. The registry stands in for organizational-domain determination for these reserved names. The model covers no public DNS tree walk, public-suffix discovery, SMTP null sender, missing envelope identity or Internet-wide report formats. [RFC 9989, section 4](https://www.rfc-editor.org/rfc/rfc9989.html#section-4)
- **Supported inputs.** The parser accepts plain UTF-8 XML within a 2 MB per-file limit, an explicit matching policy domain, relaxed published alignment, and a monitoring policy. Each inclusive time interval fits a single UTC date, so the date view never prorates aggregate rows across days. XML declarations beyond the prolog, including DTDs, are outside the input profile. Parsing is a bounded exercise-specific normalization, not full schema validation.
- **Reconciliation.** An independent acceptance matrix fixes expected volume and exposure for all six views. Tests also reconcile source and daily totals, regroup and redeliver inputs, change payloads under an existing ID, exercise shared-IP ownership boundaries, and localize the regression to a selector and reporting day. A byte-for-byte replay check detects stale published data.

The service inventory, acceptance matrix and complete receiver inputs are in [fixtures](fixtures).

All 19 checked-in XML files also passed a separate validation against the published XML Schema. Schema validation measures document structure; the two conflicting and two overlapping reports are structurally valid and are still excluded by the intake controls. [RFC 9990, Appendix A](https://www.rfc-editor.org/rfc/rfc9990.html#appendix-A)
