# range6 gate status: GREEN (both engines) -- wired into CI in Phase 226

Last run: `python range6/runner.py --engine both` (2026-10-13, Phase 226)

```
sync  r6-pos-dompurify-207   TP   6 findings
sync  r6-neg-dompurify-3417  TN   4 findings
async r6-pos-dompurify-207   TP   6 findings
async r6-neg-dompurify-3417  TN   4 findings
=> TP1 FP0 TN1 FN0 ERR0 (both engines)
```

The safe twin's four findings are all LOW now -- delivery/hygiene evidence,
nothing claimable as execution or exploitability:

```
low  dom_dynamic                     <- Tier-2: delivered, not executed
low  trusted_types_taint_flow        <- fixed (graded by sanitizer mediation)
low  trusted_types_no_policy         <- fixed (same)
low  sanitizer_output_to_innerhtml   <- fixed (version-graded)
```

History: this file was written while the gate was RED, with the measurement
and the three causes (Phase 225).  Two were fixed that phase; the third --
the DOM engine's circular execution claim -- was fixed in Phase 226, which
is also the commit that wired `range6/runner.py --engine both` into CI
(ci.yml, after the range5 step) and replaced the "not wired" note here.

## The three causes (all fixed)

### Fixed (Phase 225) — `sanitizer_output_to_innerhtml` was version-blind

The note fired at **medium** on every sanitize()->innerHTML flow, so the
canonical correct usage (a current sanitizer whose output goes to innerHTML)
was reported as a medium "mXSS risk" on a page whose CVE-2020-26870 payload
is provably stripped. It is now graded by evidence: a recognised version
outside every vulnerable range -> low; unknown version or a vulnerable
version present -> medium (unchanged).

### Fixed (Phase 225, continuation) — the TT pair claimed exploitability the page refutes

`trusted_types_taint_flow` ("a concrete DOM-XSS finding" per the layer's own
comment) and `trusted_types_no_policy` ("trivially exploitable") both fired
at **medium** on the safe twin. The project had dodged this shape twice
rather than grading it -- `benchmark/server.py`'s `m_sanitizer_safe` uses
textContent because "the layer flags any sanitise->innerHTML flow", and the
Phase 128b fixture note says the innerHTML family "would make the SAFE twin
emit trusted_types_no_policy (medium), turning a correct case into a red
gate" (so it used DOMParser). The dodges are why it stayed invisible.

Now graded by sanitizer mediation: a recognised sanitizer between source and
sink (the vocabulary imported from the sanitizer layer) keeps the flow
reported -- the write IS still TT-unprotected, which is this layer's subject
-- but at **low**, naming the sanitizer; `policy.createHTML` still drops the
flow entirely; one unmediated write path keeps the medium claim (reverse
guard tested).  Tests: `tests/test_tt_sanitizer_mediation.py` (8 cases, two
counterproofs).  The same round also fixed an attribution weakness the new
tests exposed: `find_taint_flows` took the FIRST taint source in the window
instead of the one nearest the sink, so two adjacent statements could credit
a raw write's flow to the other statement's `sanitize()` call.

### Fixed (Phase 226) — `dom_dynamic` claimed execution it never measured

**The defect (as measured in Phase 225):** the negative twin reported

```
high  dom_dynamic  evidence_class=browser-executed  headless.outcome=fired
"DOM XSS CONFIRMED in real browser: attacker-controlled source
 'location.search' reached executable sink 'Element.innerHTML'
 (marker executed)."
```

while `dev/_r6_fp_probe.py` replayed the engine's own recorded value
(`payload: xssentinel_dom_<hex>`, a bare taint token) on both twins and got
plain text, zero dialogs, zero live elements. The mechanism: probes injected
a bare marker; `hit()` fired its own `alert(MARKER)` as the "hard proof";
`analyze()` turned every hit into high/high; and both wrappers hardcoded
`confirmed: True / outcome: fired`.

**The fix (Phase 226), in one sentence:** execution is now what the PAGE
does, not what the instrumentation says.

1. `hit()` no longer fires a dialog of its own -- the instrumentation only
   records delivery;
2. when a hit stands and no dialog was observed, the SAME channel is
   replayed with executable carriers (html `<img src=x onerror=alert(N)>` /
   js `alert(N)` / url `javascript:alert(N)`, where N is a quote-free
   decimal token derived from the marker -- the shapes must survive
   interpolation into single-quoted JS configs, measured on range4);
   ONLY a dialog fired by the page during that replay earns the
   browser-executed tier;
3. the wrappers grade through the shared `_grade_evidence`: executed ->
   high/browser-executed/fired; delivered-but-not-executed ->
   low/browser-refuted/not-fired.  A dict without the measured `executed`
   key grades conservatively as delivery-only.

The negative twin now carries `low dom_dynamic` (Tier-2) among its four
low findings, and the gate passes on both engines.

Along the way the carrier wave exposed two more measurement bugs, both
fixed with evidence: a fragment-only navigation does not re-run a page's
load-time code (pos-dom-06 measured not-fired while trivially exploitable;
the carrier wave now hops through about:blank when the non-fragment parts
match), and the init script's unconditional postMessage delivery
misattributed its hits to whichever source probe was running (pos-dom-03;
hits caused by the dispatch are now attributed to postMessage and replayed
through the recorded handlers).

**Known measured limitation, kept honest:** three benchmark positives whose
only sink is a raw-read hash (`innerHTML = location.hash.slice(1)` and
family: pos-dom-01/04/05) score as Tier-2 delivery evidence, because modern
Chromium percent-encodes `<` in fragments on EVERY delivery path (measured:
goto, JS setter, link click -- dev/_p1_hash_delivery_audit.py), so no HTML
carrier can execute there.  They still score TP (the matrix credits by
finding TYPE), and the tier is the measured truth rather than an
over-claim.

## What is already locked

`tests/test_range6.py` (7 cases, green, in CI) proves everything about this
range that does not depend on the defect above:

* construct validity: served bytes are query-independent, attacker string
  absent from server bytes;
* the twins differ in exactly one place (the vendored version);
* vendor integrity + `integrity.txt` pins (tarball URL + sha512);
* gate/manifest semantics, including the rule that a demoted low mXSS note
  is not a false positive;
* **the live pair**: the PoC really executes through 2.0.7 (dialog) and is
  really stripped by 3.4.17 (no live element, no dialog).

The last one is what makes "vulnerable"/"safe" measured labels rather than
labels copied out of an advisory table.
