# Build step 7 report: sample data, full self-test list, README, polish

**Date:** Monday, December 28, 2026

## Result: step 7 is built, and its self-tests pass
- **Before:** the current files passed **74 of 74**.
- **After:** the step 7 build passes **76 of 76**, with nothing skipped, in repeated runs (about 26 seconds each). It passed opened from a local folder and served from a local test web address, both in headless Chrome on the build machine.
- **Not done here:** the real-device checks on a Chromebook, Chrome on Windows, and Edge. Those need you.

## Files
Saved in `step7/`: **app.js, styles.css, spec.md, README.md**. `index.html` and `xlsx.full.min.js` did not change.

## What changed

**Sample data.** Every item in the spec's list was already there, so the sample itself did not change. A new self-test now checks each item, so none can go missing unnoticed.

**Self-test list.** Two spec checks weren't fully covered:
- **Contact details** had no check of its own; it was tested only through the planted-data sets. It now has one, with 21 cases in both a free-text and a kept column.
- **No storage used** looked at storage but didn't do a full mask and unmask itself. It now does, and it runs last.

**spec.md.** The proposed text for step 6 choices 1 to 8 was added. Nothing else changed. The AI instructions text is unchanged.

**README.md.** New; covers everything in the spec's README section. The license notices were copied from the two projects' own LICENSE files. It also has a short Python script for decrypting a key without the tool, which goes slightly beyond the spec's list.

**Polish (styles.css, plus one outdated code comment in app.js):**
- On a phone, the Mask tab was 153 pixels wider than the screen. It now fits.
- On a phone, the Merged spellings table split words in the middle. Fixed.
- "More options" and the other sections that open had no arrow, so they looked like plain text. They now have one.
- The outlines of boxes and the keyboard focus outline were too faint. Both are darker.
- "Show each place" was a small click target. It is now as tall as the buttons.

## Proof that the checks catch mistakes
I broke 11 things on purpose, one at a time, and the matching new check failed each time:
- the tool writing to browser storage
- the sample missing its nickname, "Jr.", 5-digit score, trailing-space name, or a planted ID that belongs to a student
- warnings missing for phone numbers, addresses, birthdates, short IDs, or titled names

## Other checks
- **README key description:** its Python script opened a protected key downloaded from the page (120 entries), and refused a wrong passphrase and an edited file.
- **Clicked through like a person** at 1366x768 and phone size: mask, download, unmask, View key. No errors.
- **Keyboard only:** loaded the sample, confirmed the columns, and masked it.
- **Network:** the hosted copy requested only the tool's own four files.

## Every spec check and its self-test

| Spec check | Self-test (start of its name) |
|---|---|
| Unmasked cells identical; masked cells restore | Unmask: mask the sample data, then unmask it |
| Random round trip, 1,000 values | Unmask: 1,000 random names; Random round trip |
| Same value, same label; shuffled numbers | Same value gets the same label; Different values never share a label; Label numbers are shuffled |
| Hyphenated first name; un-merging | Full names: middle names, hyphens...; Merged spellings |
| "will", "Lincoln Elementary", "joe" | Free text: "will" and "Lincoln Elementary" |
| Planted email and ID; 5-digit score | Leak check on the sample |
| Planted-data test sets | Planted-data test sets |
| Social Security numbers | Social Security numbers |
| Email addresses | Email addresses |
| Contact details | Contact details (**new**) |
| First-1 and First-12; "First-1's" | Unmask: label boundaries |
| Sample AI text | Unmask sample AI text |
| Restored CSV formula protection | Restored CSV |
| "Last-3" blocks masking | Label-like text check |
| Dates, percentage, blanks, leading zeros | Sample .xlsx round trip on the page |
| Both key formats, round trip | Both key formats, Mask/Unmask round trip |
| Both key formats, View key and reuse | Both key formats, View key and reuse |
| Defaults and fields | Defaults and fields |
| Encryption | Encryption |
| Passphrase handling | Passphrase handling |
| Authenticated metadata | Authenticated metadata |
| Parameters checked before key derivation | Encryption parameters checked before key derivation |
| No unencrypted fallback | No unencrypted fallback |
| Invalid keys in either format | Invalid keys in either format |
| Reuse modes | Reuse modes |
| Earlier copies | Earlier copies |
| Encryption unavailable | Encryption unavailable |
| Secure randomness unavailable | Secure randomness unavailable |
| Corrupted .xlsx | A corrupted .xlsx |
| Performance | Performance |
| No storage used | No storage used (**extended**) |
| Secure context | Page is in a secure context |
| Sample data list | Sample data (**new**); Load sample data |

## Things to know
- **Shared web addresses.** If the tool is hosted on an address shared with other pages, one of those pages may have saved something in the browser. The "No storage used" check would then fail, although this tool stores nothing. The failure message and the README explain this. No spec change is needed.
- **How the spec was updated.** On December 29, the approved text was added directly to the main spec.md. The result is identical to `step7/spec.md`, so nothing else changed.

## Next step
On December 29, the main app.js, styles.css, and spec.md were replaced with the step 7 versions. index.html did not need to change. The README is in `step7/README.md`.

Next: do the manual checks in README section 5 on all three setups.
