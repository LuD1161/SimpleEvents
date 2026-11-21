# README images

Each image comes in a `-light.svg` and a `-dark.svg` variant; the README picks one with `<picture>` and `prefers-color-scheme`. Both are self-contained (no external fonts, images or links).

- `scenario-impossible-travel-*.svg`: the JSON excerpts are lines 15 and 18 of
  `simple-events generate -q -n 300 --sources okta --scenarios okta_suspicious_session --per-scenario 1 --seed 1 --end 2026-11-01T00:00:00Z`.
  Values, nesting and key order are copied from those records; `…` marks fields left out.
- `overview-*.svg`: how the generator fits between the five log sources and a SIEM.

Third-party artwork inlined in the SVGs:
- Vendor logos (AWS, Google Cloud, Okta, GitHub, Google) from [devicon](https://devicon.dev/), MIT license. The logos are trademarks of their owners and identify the log source only.
- Icons (cpu, file-text, file-check, workflow) from [Lucide](https://lucide.dev/), ISC license.
