# Earlier SIEM results

Result files of earlier SIEM benchmark runs, kept as they were published so the numbers quoted from them stay checkable. The current results are one folder up; [docs/results.md](../../../docs/results.md) says which run each published row comes from.

| folder | measured on | files |
|---|---|---|
| `2026-11-24-cc85ac7` | commit cc85ac7 with local changes, before v0.1.0. 22 detection scenarios, 66 incidents, 13 benign scenarios. Replaced by the v0.4.1 run (2026-12-22 UTC). | `siem.{json,md}`: Zircolite `fair` and `default` (events sha256 `3538fe2e93db...`). `siem_pysigma.{json,md}`: Zircolite `fair`, `fair-alias`, `default` and pySigma on Elasticsearch 8.17.0 (events sha256 `c3275501d2ba...`). |

The Elastic prebuilt-rules result, `../siem_elastic.{json,md}`, is from the same cc85ac7 night as `siem_pysigma` and has not been re-run since, so it stays in its original place.
