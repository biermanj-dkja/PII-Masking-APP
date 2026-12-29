# Overnight report: build step 3

**Date:** Tuesday, October 27, 2026 (night)

## Result: step 3 is complete

All checks pass in headless Chromium with the page opened as a local file (file://), with nothing skipped.

| Self-test run | Passed | Failed | Skipped | Total |
|---|---|---|---|---|
| Before (your current project files) | 36 | 0 | 0 | 36 |
| After (step 3 build), run 1 | 47 | 0 | 0 | 47 |
| After, run 2 | 47 | 0 | 0 | 47 |
| After, run 3 | 47 | 0 | 0 | 47 |

The run took about 7 seconds. All step 1 and step 2 checks still pass. Every step 3 check the spec lists as required passed: both key formats with the Mask/Unmask round trip, key validation in both formats (including the prototype TEST-key message), authenticated metadata, encryption parameters checked before key derivation, passphrase handling, no unencrypted fallback, defaults and fields, earlier unprotected copies, encryption unavailable, secure randomness unavailable, and the encryption checks. The View key and reuse checks are left for step 6, as the spec says. I did not start step 4.

The step 3 files are saved in the project as **step3/index.html**, **step3/app.js**, and **step3/styles.css**. Your original index.html, app.js, styles.css, and spec.md were not changed.

### Extra checks I ran outside the self-test
- **Clicked through the page like a person**, with real downloads. I masked the sample data, then downloaded an unencrypted key and a protected key. Next I unlocked the protected key in Unmask (first with a wrong passphrase, then the right one) and downloaded a restored file. Everything behaved as the spec describes.
- **A separate program can read the protected key.** A short Python program decrypted the protected key using only what spec.md describes (passphrase as UTF-8, PBKDF2-SHA256 at 600,000 rounds, AES-GCM, and the authenticated metadata built in the spec's order). Its result matched the unencrypted key from the same session exactly. So the README promise that keys can be read without this tool holds.
- **No network use.** The page loaded only its own files and made no other requests. localStorage and sessionStorage were empty after use.
- **The "skipped" path works in a real browser.** I served the page over plain http from a made-up hostname, where Chrome really turns encryption off. The page showed the "Passphrase protection is unavailable" message. The 8 encryption checks showed **SKIPPED** with that reason, and both simulation checks still passed. The summary read "38 passed, 1 failed, 8 skipped… Some checks FAILED". It never said "all passed". (The one failure there was the step 1 check "Page is in a secure context". That check is supposed to fail on such a page; see spec question 5.)
- No inline scripts, styles, or `onclick` attributes in index.html. Every element the code uses exists in the page.

## Which files changed

All three: **index.html, app.js, styles.css**. Replace them in project knowledge with the copies in step3/ once you've tried them in Chrome.

What changed, in plain terms:
- **The temporary TEST key is gone.** It was replaced by the two real key formats: unencrypted (`<label>_UNENCRYPTED.pmkey.json`) and protected with a passphrase (`<label>.pmkey.json`).
- **Mask, step 4** now has a "Protect this key with a passphrase" box, which starts unchecked. It also has the passphrase and confirmation fields, the red warning that matches the chosen format, "Working..." while a protected key is made, and the message about deleting an earlier unprotected copy.
- **Unmask, step 1** works out which kind of key you chose. It asks for a passphrase only for a protected key. It shows the spec's exact message for a wrong passphrase or a changed key, for a key from the early test version, and when protection is unavailable.
- **Every key load runs the spec's six validation steps in order.** A damaged protected key is rejected before you are asked for a passphrase.
- **Secure randomness and encryption are now checked separately.** The old single "must be opened over https" message was replaced with the spec's two messages. Unmasking no longer needs either of them, so it is no longer switched off when one is missing.
- **The self-test now shows PASS, FAIL, or SKIPPED.** It can simulate each missing capability, and it never really downloads files.
- **The "Before using AI" checklist** gained the spec's sentence: "A key without a passphrase can be read by anyone who gets it."

### Changes to existing step 1–2 checks (none were deleted or weakened)
Three existing checks tested the temporary TEST key, which spec.md says step 3 replaces. I pointed them at its replacement:
- **"Test key file: correct structure…"** now checks the unencrypted key. It is stricter than before: it also checks `"protection": "none"`, exactly the right fields, and properly written UTC dates.
- **"File names come from the project label…"** now expects `_UNENCRYPTED.pmkey.json` and `.pmkey.json` instead of `_TEST-KEY-UNENCRYPTED.json`.
- **"Test key: broken or changed key files are rejected…"** now uses the unencrypted key. It keeps all 11 of the same broken-key cases.

"Page is in a secure context" now also requires secure randomness, so it is stricter too. During the first run, one of my *new* checks failed because of a mistake in my own test, not in the app. I had checked that no real name appears anywhere in the protected key file. But the scrambled encrypted text can contain short letter runs like "Kai" by pure chance. The check now looks only at the readable parts of the file, which is what it was meant to test.

## Spec questions waiting for your approval

None of these blocked step 3. In each case I chose the reading that matches the spec's wording most closely. Please confirm, or tell me which way you want it, and I'll update the code. If you agree, here is the replacement spec text for each.

**1. Two slightly different "not encrypted" warnings.** "Choosing protection → When unchecked" gives one sentence to show beside the download button. "Downloads" gives a longer red warning for the same spot. The longer one contains the shorter one's meaning, so I show only the longer one.
Proposed text: under "When unchecked", replace the quoted sentence with: *"Beside the download button, show the unencrypted red warning from Downloads."*

**2. Which decryption failures get the "couldn't be unlocked" message.** Validation step 5 says "If decryption fails for any reason, stop with the combined message (used only for authentication failures)". Meanwhile, the non-negotiable rules say a "not supported" failure means protection is unavailable. I did this: a browser "not supported" error shows the unavailability message and turns protection off. Every other unlock failure shows the combined message.
Proposed text for step 5: *"If the browser reports that an encryption operation is not supported, treat passphrase protection as unavailable and show that message. Any other failure to derive the key or decrypt shows the combined 'couldn't be unlocked' message."*

**3. Extra, unknown fields in a key file.** The spec says a key must have "exactly the fields that mode requires". I took "exactly" literally, so a key with any extra field (for example a leftover `"warning"`) is rejected as damaged.
Proposed text for validation step 3: *"…has exactly the fields that mode requires: no missing fields, no fields from the other mode, and no other fields."*

**4. How strict "strictly valid base64" is.** Besides the alphabet, padding, and no whitespace, I also reject base64 written in an unusual way. That is when the unused bits at the end aren't zero, so two different texts would decode to the same bytes. This tool never writes base64 that way.
Proposed text for validation step 4: *"…(standard alphabet, correct `=` padding, no whitespace or other characters, and unused padding bits set to zero)."*

**5. The step 1 check "Page is in a secure context".** On a page where encryption really is unavailable, this check fails rather than being skipped. The spec says encryption checks are skipped there, but this check is about the environment rather than encryption. I left it as a failure, since that seems the honest answer: the page isn't fully working.
Proposed text for the Testing section: *"The 'page is in a secure context' check fails (it is not skipped) when the page lacks secure randomness or encryption."*

## Your Chrome checklist for step 3

Open **step3/index.html** in Chrome. You'll need xlsx.full.min.js in the same folder as usual; this step doesn't use it yet.

1. **Self-test.** Open "Self-test" at the bottom and click **Run self-test**. *Working:* after about 10 seconds it says **"All 47 checks passed"**, every line is green PASS, and no files appear in your Downloads folder.
2. **Default key.** Click **Load sample data**, tick "I checked the type of every column", and click **Mask the file**. In step 4, look at the key area. *Working:* "Protect this key with a passphrase" is **unchecked**, there are no passphrase boxes, the file name ends in **`_UNENCRYPTED.pmkey.json`**, and the red warning starts "This key is not encrypted."
3. **Unprotected download.** Click **Download key (not encrypted)**. *Working:* a file named `masked-<today>_UNENCRYPTED.pmkey.json` downloads. Opened in a text editor, it shows `"protection": "none"` and the readable names.
4. **Protected download.** Tick the box. *Working:* two passphrase boxes appear and the file name changes to `masked-<today>.pmkey.json`. Then try each of these:
   - an 11-character passphrase. *Working:* a "must be at least 12 characters" message, and nothing downloads.
   - two different entries. *Working:* a "don't match" message.
   - a passphrase ending in a space. *Working:* the space hint appears, but it is allowed.
   - a good matching passphrase, then download. *Working:* "Working..." shows briefly, then the protected key downloads, and a yellow message tells you to delete the earlier unprotected copy. Opened in a text editor, this file has **no readable names**.
5. **Unmask with the protected key.** Download the masked file too. On the **Unmask** tab, choose the `.pmkey.json` key. *Working:* it asks for the passphrase. A wrong passphrase gives "This key couldn't be unlocked…" and an empty box to try again. The right one (Enter works) shows the project label, "protected with a passphrase, and it was unlocked", and the date. Then choose the masked .csv, click **Apply checked**, and download. *Working:* the restored file has the real names back.
6. **Unmask with the unprotected key.** Click **Start over** and choose the `_UNENCRYPTED.pmkey.json` key. *Working:* it loads straight away with **no passphrase box**.
7. **Damaged key.** Make a copy of the protected key and, in a text editor, change `600000` to `600001`. Choose it in Unmask. *Working:* a "damaged or has been changed" message mentioning "iterations", and **no passphrase box**.
8. **Old TEST key**, if you still have one from steps 1–2. *Working:* the message "This key came from an early test version of this tool…"
9. **Start over** in Mask. *Working:* the passphrase boxes empty, the box unchecks, and the yellow message disappears.

## Things I wasn't sure about

- **xlsx.full.min.js isn't in the project**, so the browser logs a "file not found" message for it. Nothing uses it until step 5, so it has no effect, but remember to have it in the folder.
- **How I got your files onto the test machine.** The project tool gave me your files' text, and I wrote it out to disk. In a few places I wrote invisible characters (the UTF-8 byte-order mark and the "garbled" replacement character) as escape codes such as `﻿` instead of the raw characters. They behave the same, and the "before" run passed 36 of 36. The step3/ files are built on that copy.
- **"Created" date for a new key.** If you save the same masked result twice in one session (say unprotected, then protected), both files keep the first save's "created" time, and "updated" changes each time. Making new labels (changing a column type, re-merging) starts a fresh key. The spec only defines this for reused keys, so this was my reading.
- **Passphrase boxes show dots**, like normal password boxes. There is no "show passphrase" button, because the spec doesn't ask for one. Unchecking the box empties the passphrase boxes, so a passphrase isn't kept around.
- **Running the self-test clears anything in progress** in the Mask and Unmask tabs, because some checks use the real page. I added a note saying so next to the button.
- **One hint addition.** Under the passphrase boxes I added "It must be at least 12 characters long." after the spec's hint "Four or more random words is a good passphrase."
- **After a wrong passphrase in Unmask**, the box empties and you can try again. Nothing else continues until the key unlocks.
