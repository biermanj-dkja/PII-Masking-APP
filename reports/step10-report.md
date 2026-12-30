# Build step 10 report: banner, README, release list

**Date:** Tuesday, December 29, 2026

## Status: COMPLETE. All 10 build steps are done.
All **83 of 83** checks pass in headless Chrome, including from the unzipped release folder. Still to do, by the owner: README section 5 on a Chromebook, Chrome on Windows, and Edge.

## Current files
| File | Where in the project |
|---|---|
| index.html, app.js, styles.css, spec.md | Main project files |
| README.md | `step10/README.md` (the copy in `step7/` is out of date) |
| xlsx.full.min.js | Not in the project; the owner downloads it |

The `step6/` to `step9/` folders are history only.

## What changed
- **index.html:** the banner now says "Nothing is uploaded. Files you download are saved on your computer."
- **README.md:** release list, security policy as a server header, what the Network check can't prove, separate keys for unrelated projects, matching codes, key-first order, and the check count of 83.
- app.js and styles.css did not change in this step.

## Checked
- Mask step 4 and the top of the page by eye, at 1366 px and phone width: nothing overlaps or runs off the side. This also covers the step 9 layout.
- The README's Python script opened a new protected key with a matching code (120 entries).
