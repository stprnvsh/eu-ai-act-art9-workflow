# Review: Article 9 as a workflow for a risk team

Date: 5 December 2026, second pass the same day. Covers the code in this folder (`art9/`, `schema.sql`, `tests/`, `mutate.py`).

## 1. What was asked

The Modulos interviewer offered three practical tasks. The one chosen was A at deep depth:

> A. Clause to workflow: pick one obligation, such as Article 9 of the EU AI Act or clause 6.1.2 of ISO/IEC 42001, and design the backend that turns it into a workflow for a risk team. Cover the data model, API, states, sign-off and audit trail. At deep depth, build a working slice with tests.

After the interviewer's reply, the result can be pasted as text, and up to two short questions about it follow.

For this review the scope was:

1. Restate what was asked and what had been built.
2. Read Article 9 in full and set out how each part can be read.
3. Work out what each reading means for the code.
4. Look at how companies and tools handle Article 9 in practice.
5. Review the code against all of that.
6. Make the tests cover every workflow a person can follow and every mistake a person can make.

That review ended with four things the tests did not cover:

- two people acting at the same moment;
- the service writing to PostgreSQL;
- real login tokens;
- staff turnover.

A second pass tested each of the four, fixed what the tests exposed, and searched for anything else left untested. Section 6 reports it.

## 2. Where Article 9 stands today

- **Text.** Regulation (EU) 2024/1689, OJ L of 12 July 2024. [`art9/clauses.py`](art9/clauses.py) holds the paragraphs verbatim, taken from the EUR-Lex HTML. The first version used artificialintelligenceact.eu instead, and noted it should be checked against the Official Journal; that check is now done. `CATALOG_VERSION` is a hash of the text and source, so a later change to the wording is detectable.
- **Amendments.** The Digital Omnibus, Regulation (EU) 2026/1744 (OJ 24 July 2026), moved the application dates for high-risk obligations in Chapter III:
  - 2 December 2027 for Annex III systems.
  - 2 August 2028 for Annex I systems.

  It does not change the wording of Article 9.
- **Standards.** No harmonised standard for AI risk management has been cited yet. prEN 18228 (CEN-CENELEC JTC 21) is still a draft. EN 18286 (quality management) is cited by Implementing Decision (EU) 2026/2274. The JRC notes that existing ISO/IEC AI standards look at risks to the organisation, while the AI Act looks at risks to the health, safety and fundamental rights of people (JRC 139430). So ISO/IEC 23894 or 42001 alone does not show Article 9 is met.
- **Guidance.** The Commission has issued no guideline on Article 9. The closest official texts are:
  - MDCG 2025-6 / AIB 2025-1 (June 2025), on medical devices that are also high-risk AI.
  - The Spanish AI sandbox results report (September 2026).

## 3. Article 9 paragraph by paragraph: readings and what they mean for the code

"Gate" means submission is refused while the paragraph is unmet. "Signer" means the risk owner must attest to it, because no rule can check it. "Scope" means it is not modelled. The live map is `COVERAGE` in [`art9/clauses.py`](art9/clauses.py), served at `GET /v1/obligations/eu-ai-act/article-9`. A test (`test_every_paragraph_of_article_9_is_accounted_for`) fails if any paragraph is left out.

### 9(1): establish, implement, document and maintain a risk management system

- **Readings**
  - "Documented" ties to Article 11 and Annex IV point 5, under which the risk management system is part of the technical documentation.
  - Article 17(1)(g) puts it inside the quality management system.
  - Article 18 requires keeping the documentation for 10 years.
- **Code (gate)**
  - Every measure needs evidence that it is implemented (a URI to a commit, document or ticket).
  - The cycle records the catalogue version it was checked against, and a stale one is a gap.
  - Every write goes to the hash-chained audit trail.
  - `GET /v1/cycles/{id}/record` returns the cycle with its trail, for the technical documentation.

### 9(2): a continuous iterative process across the whole lifecycle, with regular systematic review and updating

- **Readings**
  - The Act sets no review interval, and "regular" is left to the provider.
  - Schuett reads the process as the iterative assess-and-reduce loop of ISO/IEC Guide 51: it repeats until every risk is acceptable, or development stops.
  - The natural triggers are:
    - a substantial modification (Art. 3(23), Art. 43(4));
    - a post-market monitoring finding (Art. 72);
    - a serious incident (Art. 73);
    - the calendar.
- **Code (gate)**
  - The steps in 9(2) are not states. They are gates that a team can satisfy in any order.
  - A **cycle** is one pass of the loop, opened by a trigger: `initial`, `substantial_modification`, `post_market_signal` or `periodic_review`.
  - Approval sets `review_due` from the tenant's policy, or sooner if the signer asks.
  - Once that date has passed, releasing the system is refused until a new cycle is approved.
  - A system has one open cycle at a time.
  - A cycle that events have overtaken, for example by a new intended purpose, can be **abandoned** with a reason while it is editable. It stays in the record.

### 9(2)(a): identify and analyse known and reasonably foreseeable risks to health, safety or fundamental rights under the intended purpose

- **Readings**
  - "Risk" is the combination of the probability of harm and its severity (Art. 3(2)).
  - "Intended purpose" is the provider's stated use (Art. 3(12)).
  - If the purpose changes, the analysis no longer holds.
- **Code (gate)**
  - A cycle needs at least one active risk under the intended purpose.
  - Each risk names its harms: health, safety, fundamental rights.
  - The system's purpose is versioned. Changing it requires a reason, and each cycle keeps the purpose it was opened under.
  - If the system's purpose changes after a cycle opens, that cycle shows a 9(2)(a) gap, and release is blocked until a cycle under the new purpose is approved.

### 9(2)(b): estimate and evaluate risks under the intended purpose and under reasonably foreseeable misuse

- **Readings**
  - "Reasonably foreseeable misuse" is use against the intended purpose that results from predictable human behaviour or interaction with other systems (Art. 3(13)).
  - Point (a) only asks to identify risks under the intended purpose, while (b) estimates risks under misuse too. A risk cannot be estimated before it is identified, so in practice identification has to cover misuse as well. The code follows that reading.
  - Schuett points out a related overlap: the "analysis" in (a) and the "estimation" in (b) describe the same step, and he suggests the legislator remove one of them.
- **Code (gate)**
  - At least one active risk under foreseeable misuse.
  - Each risk is scored as likelihood × severity on 1 to 5 scales.

### 9(2)(c): evaluate other risks from post-market monitoring data (Art. 72)

- **Readings**
  - The narrow reading applies this only when monitoring has raised something.
  - The wider reading expects every cycle, once the system is on the market, to look at monitoring data.
- **Code (gate, narrow reading)**
  - A cycle opened by a monitoring signal must name its record.
  - It must contain a risk whose `source_ref` is that record.
  - Any risk in the post-market context must cite a record.
- **Limit.** A periodic review is not forced to cite monitoring data. See section 8.

### 9(2)(d): adopt appropriate and targeted measures for the risks identified under point (a)

- **Readings**
  - Read literally, this covers only risks under (a).
  - 9(5)(a) speaks of risks "identified and evaluated pursuant to paragraph 2", which covers all of them. The safer reading is that measures address every risk.
  - Whether a low risk needs any measure is not settled. Under ISO 14971 practice, a risk inside the acceptance criteria may be accepted without one.
- **Code (gate)**
  - Every active risk scoring above the acceptance score has a measure, whatever its context.
  - A risk at or below the score needs none, and the signer still sees it.
  - Every design or mitigation measure must address at least one active risk, so orphaned measures are caught.
  - The acceptance score is set per tenant, and only by a risk owner. It is frozen into each cycle when the cycle opens, so changing it later does not move the goalposts for a cycle in progress.

### 9(3): the risks are only those that can be reasonably mitigated or eliminated by development, design or adequate technical information

- **Readings**
  - This limits scope. It is not permission to forget a risk.
  - A risk that cannot be reasonably mitigated still belongs in the instructions for use. Article 13(3)(b)(iii) requires them to list known or foreseeable circumstances that may lead to risks.
- **Code (gate)**
  - Such a risk is **retired** with basis `outside_9_3` and a reason. It is never deleted.
  - It must be linked from a deployer-information measure.
  - The signer must acknowledge it by id.

### 9(4): measures consider the combined effect of the Section 2 requirements, minimising risk with an appropriate balance

- **Readings**
  - Measures can work against each other. For example, more data for accuracy (Art. 15) can mean more personal data (Art. 10).
  - This is a judgement, and no rule can check it.
- **Code (signer)**
  - The signer must attest to 9(4) when accepting.
  - A measure that creates a new risk is recorded as a new risk in the same cycle.

### 9(5), first subparagraph: residual risk per hazard and overall must be judged acceptable

- **Readings**
  - The Act does not say acceptable to whom, or by what test.
  - Fraser and Bello y Villarino show that "as far as possible", the Commission proposal's wording, is unworkable. They argue for an explicit reasonableness or cost-benefit judgement.
  - The final text uses "as far as technically feasible" in point (a).
  - Medical device law uses "as far as possible", and MDCG 2025-6 lets manufacturers run one risk management process for both laws.
  - UK practice uses ALARP.
  - All of these agree on two things: a person makes a documented judgement, and both each risk and the whole system are judged.
- **Code (gate and signer)**
  - Every active risk has a residual estimate, which cannot exceed its inherent score (checked in the service and in SQL).
  - A residual above the acceptance score needs a written justification, and the signer must acknowledge it.
  - The cycle view shows the overall residual: the number of active risks, the highest residual score, and which risks are above acceptable.
  - Changing a risk's likelihood or severity clears its residual estimate, so a stale one cannot survive the change.

### 9(5)(a): eliminate or reduce risks as far as technically feasible through design and development

- **Readings**
  - This sets an order of preference: design first, then mitigation, then information. It is the three-step method of ISO/IEC Guide 51 (Schuett).
  - "Technically feasible" is a lower bar than "as far as possible", but a provider must still be able to say why design was not used.
- **Code (gate)**
  - A risk above the acceptance score needs a `design` measure, or a `design_infeasible_reason`.
  - The reason appears among the signer's attention items, and the signer must acknowledge it.

### 9(5)(b): where appropriate, mitigation and control measures for risks that cannot be eliminated

- **Code (gate)**
  - Measure kind `mitigation`.
  - Like design measures, it must address a risk and must be tested.

### 9(5)(c): information under Article 13 and, where appropriate, training for deployers

- **Readings**
  - A disclaimer is not a mitigation. Information supports design and mitigation and does not replace them, so information alone never clears 9(5)(a).
  - Training is "where appropriate".
- **Code (gate)**
  - At least one `deployer_information` measure, with evidence.
  - Information measures do not count toward 9(5)(a), and they need no test.
  - Information alone cannot lower a risk. A residual below the inherent score needs a design or mitigation measure on that risk.
- **Limit.** Training is not modelled as its own kind.

### 9(5), last subparagraph: consider the deployer's expected knowledge, experience, education and training, and the context of use

- **Code (signer)**
  - An attestation, because this is a judgement about the expected deployer.

### 9(6): test to find the most appropriate measures, and to show the system performs consistently for its intended purpose

- **Code (gate)**
  - Every design or mitigation measure has a live test plan with a passing result.

### 9(7): testing may include real-world conditions under Article 60

- **Readings**
  - Real-world testing outside a sandbox needs a registered plan under Article 60.
- **Code (gate)**
  - A plan with `setting: real_world` must cite its Article 60 plan (checked in the service and in SQL).

### 9(8): test throughout development and in any case before release, against prior defined metrics and probabilistic thresholds suited to the intended purpose

- **Readings**
  - **"Prior defined"** means fixed before the results are known. The common failure in practice is choosing or lowering a threshold after seeing the numbers.
  - **"Probabilistic thresholds"** is not defined. Read narrowly, it is a threshold on a rate, such as an error rate of at most 1 %. Read more strongly, it is a threshold met with stated statistical confidence.
    - Participants in the Spanish sandbox asked why statistical significance testing was needed for their metrics, and the guide asked for metrics that are suitable, reliable and technically justified.
    - The JRC expects standards to set suitable metrics and thresholds.
  - **"In any event prior to"** placing on the market: an untested version must not ship.
- **Code (gate)**
  - A plan fixes metric, comparator, threshold and confidence before any result.
  - The confidence must be at least the tenant's minimum. That minimum is 0.9 by default, must be above 0.5, and is frozen into each cycle. At 0.5 the bound equals the estimate, so the test would prove nothing.
  - A proportion's threshold must lie between 0 and 1. A threshold of −5 or 7.5 would make the test pass trivially.
  - Once a plan has results it cannot be changed (SQL trigger). It can only be withdrawn with a reason, which the signer must acknowledge.
  - Defining a second, lower threshold does not hide the failed plan: the failed plan still blocks.
  - The **bound passes**, not the point estimate:
    - For proportions, the server computes a one-sided Wilson bound from successes and trials, so a pipeline cannot round in its own favour. At 99 % confidence, 0 failures in 500 trials gives an upper bound of 0.0107, which fails a ≤ 0.01 threshold. 0 failures in 1,000 trials gives 0.0054, which passes.
    - For other estimates, the pipeline supplies the estimate, its bound and the sample size. The service refuses a bound on the optimistic side of the estimate.
  - A result recorded by mistake is voided with a reason, never deleted, and the signer sees it.
  - The latest valid result counts.
  - Release of a version needs an approved, in-date cycle for that exact version.

### 9(9): consider adverse impact on persons under 18 and, as appropriate, other vulnerable groups

- **Readings**
  - This is a duty to consider, and the consideration must be visible.
  - Saying "none affected" while a risk names a vulnerable group is a contradiction.
- **Code (gate)**
  - The assessment is required, with a rationale.
  - It is checked against the risks in both directions:
    - groups affected but no risk flagged;
    - a risk flagged but the assessment says none.
  - The assessment is locked with the rest of the cycle (also in SQL).

### 9(10): may be combined with risk management required by other Union law

- **Readings**
  - MDCG 2025-6 lets device manufacturers integrate the Article 9 requirements into their MDR or IVDR process.
  - The Spanish sandbox guide allows an existing risk management system to be reused, if it is aligned with the AI Act measures, especially on fundamental rights.
- **Code (scope)**
  - Not modelled. A crosswalk to ISO 14971, ISO/IEC 42001 6.1.2 or the NIST AI RMF would sit beside the catalogue, using the same mechanism.

## 4. How companies handle it today

- **Governance platforms** structure compliance as a requirement, linked to controls, linked to evidence. A risk register is one module among many.
  - Modulos goes further on quantification: it expresses risk in money and says a 5 × 5 matrix is not quantification.
  - This slice uses the ordinal matrix that Article 3(2) suggests (probability and severity), and puts the acceptance level in a per-tenant policy. Monetary quantification is listed as a limit.
- **The Spanish sandbox** (12 high-risk systems, report September 2026) found:
  - Providers moved from generic controls to granular, auditable risk management with defined roles.
  - Post-market monitoring shifted from business metrics to risk-based indicators.
  - Risk management was one of the areas where participants had the most questions; about half of its measures were addressed during the pilot.
  - Reusing an existing risk management system is accepted when it is aligned with the AI Act.
- **Medical devices** run one ISO 14971 process and add the AI-specific parts (MDCG 2025-6).
- **Open-source tools:**
  - RiskForge keeps a hash-chained `audit.jsonl`, but its actors are self-declared, so the chain proves order, not who acted.
  - This slice takes identity from a verified token, never from the body, and takes roles from its own membership list. It draws the list of contributors to a cycle from the audit trail.
- **Recurring failures** reported in practice, and the control for each here:

  | Failure in practice | Control in this slice |
  |---|---|
  | Register goes stale after release | `review_due` set at approval; release blocked once overdue; post-market signals open cycles |
  | Threshold chosen or lowered after results | plans fixed before results; frozen once tested (SQL); withdrawal only, with a reason the signer sees |
  | Point estimate passes on a tiny sample | Wilson bound computed by the server; cautious bound required for estimates |
  | Disclaimer used as the mitigation | information measures do not satisfy 9(5)(a) and do not count as tested measures |
  | Tests not traceable to risks | test plan → measure → risk links, checked in gates and with composite foreign keys |
  | Preparer approves own work | four-eyes rule; contributors come from the audit trail, not a form field |
  | Signer approves a different version from the one they read | signer sends the content hash they reviewed; a mismatch is a 409 |
  | Inconvenient risk deleted | nothing is deleted: risks retired, results voided, plans withdrawn, all with reasons, all in the trail |

## 5. Review of the first version: findings and fixes

The first version had 22 tests and 26 mutations. It covered the main gates and the basic sign-off. Reading Article 9 in full and comparing it with practice found these problems. All are fixed, and each fix has a test.

| # | Finding in the first version | Fix |
|---|---|---|
| 1 | Article text came from a secondary website | verbatim from EUR-Lex; catalogue hash; a stale catalogue is a 9(1) gap |
| 2 | 9(3), 9(4), 9(5)(a), 9(5)(b), 9(5) last subparagraph, 9(7) and 9(10) had no coverage | every paragraph mapped to gate, signer or scope; test fails if one is missing |
| 3 | 9(5)(a) design-first order not enforced | design measure, or a reason the signer acknowledges |
| 4 | 9(8) compared the point estimate with the threshold | the confidence bound must pass; server-computed Wilson bound for proportions |
| 5 | 9(2)(c) risk did not have to cite the signal that opened the cycle | risk `source_ref` must equal the cycle's `trigger_ref` |
| 6 | Acceptance score was a constant | per-tenant policy set by risk owners, frozen into each cycle at opening |
| 7 | No way to correct a mistake except editing or deleting | update (old and new values in the trail), retire, relink, void, withdraw, recall |
| 8 | A measure could address no risk, or only retired ones | gap under 9(2)(d) |
| 9 | Residual could exceed inherent | refused in the service and by a SQL check |
| 10 | Changing a score kept the old residual | residual cleared on any likelihood or severity change |
| 11 | A change of intended purpose went unnoticed | purpose versioned with a reason; cycle snapshot; gap and release blocker |
| 12 | Approval had no next review, and nothing linked approval to release | `review_due`; release endpoint needs a current approval for that version |
| 13 | Signer saw no list of exceptions, and gaps were not rechecked at acceptance | attention items acknowledged by id; attestations for signer clauses; gaps rechecked; review can be set sooner, never later |
| 14 | Whoever opened or recalled a cycle could sign it | opener and recaller count as contributors |
| 15 | Unknown JSON fields were silently ignored (`{"likelyhood": 5}` returned 200) | `extra="forbid"` on every input model |
| 16 | 9(9) checked in one direction only | both directions; assessment locked after submission |
| 17 | SQL allowed edits to submitted content, any state change, edits to frozen cycle fields, updates to results, and unchecked releases | triggers for each; one approved cycle per system |
| 18 | A whitespace-only rationale passed | `rationale.strip()` checked |
| 19 | Mutation testing found 3 untested rules, including a foreign-key test that a broken schema also passed | tests added; positive control (same-tenant insert must succeed first) |

## 6. Second review: the four untested areas, and what else was missing

### 6.1 Two people acting at the same moment

- **Before.**
  - The service read, checked and wrote with no lock and no transaction.
  - Python 3.14 runs here without the GIL, so two requests really do run at once.
- **Change.** Every request is one unit of work for one tenant ([`art9/store.py`](art9/store.py)):
  - **Writes are serialized per tenant.** Memory uses a lock. PostgreSQL uses a transaction-scoped advisory lock keyed on the tenant, so separate processes queue too.
  - **Reads see one consistent state.** Memory takes the lock. PostgreSQL uses a `REPEATABLE READ, READ ONLY` transaction.
  - **A failed write leaves nothing behind.** Memory restores its copy; PostgreSQL rolls back. That includes a write whose audit event fails.
  - **Membership is checked again inside the unit**, so a removal that commits first wins.
- **Tests** ([`tests/test_concurrency.py`](tests/test_concurrency.py)).
  - Each race holds the first request just after its check and before its write, lets the second person act, then lets the first finish.
  - The races:
    - two people open a cycle for the same system;
    - two risk owners sign the same cycle, one accepting and one rejecting;
    - several people write at once, and the audit chain must stay one unbroken chain;
    - an edit races a submission;
    - people read while others write;
    - several people use the API in parallel threads.
  - Each race runs on both stores. On PostgreSQL the transactions are real and concurrent.
- **Evidence the tests bite.** With both locks removed, 10 of the 12 runs fail:
  - two open cycles for one system;
  - a double sign-off;
  - a broken or conflicting audit chain;
  - an edit landing in a cycle after it was submitted, on PostgreSQL too;
  - readers crashing while others write.

  The two runs that still pass are on PostgreSQL, where the unique index and the sign-off trigger stop the race on their own.

### 6.2 The service writing to PostgreSQL

- **Before.** The service kept its data in memory, and `schema.sql` was tested on its own.
- **Change.** `PgStore` runs each unit as one transaction:
  - It connects as a non-owner role and sets `app.tenant_id` inside the transaction, so row-level security applies to the service's own queries.
  - Changes are written at the end of the unit, in an order the triggers accept: a superseded cycle before the new approval, and sign-off rows before the state change.
  - A refusal by a constraint or trigger becomes a 409.
- **Tests.** Every API test runs twice, once per store: 118 tests × 2, plus the 22 schema tests.
- **What running on PostgreSQL found:**
  - **Relinking a measure was refused.** The delete guard refused every delete, and relinking deletes the old link. A link can now be deleted only while its cycle is editable, and a test covers that.
  - **Rows came back in no fixed order.** SQL rows have no natural order. Each content table now has an `ord` identity column, so a cycle reads back in the order it was written.
  - **The abandon reason was not enforced.** The CHECK on it let NULL through, because `length(trim(NULL))` is NULL. Fixed with `coalesce`.
- **New rules, held by the database too:**
  - a sign-off lands only on a submitted cycle (a trigger);
  - numbers are finite, and proportions lie between 0 and 1;
  - abandoning needs a reason, and is allowed only from an editable state;
  - roles are a closed list;
  - membership is under row-level security.

### 6.3 Real login tokens

- **Before.** Tenant, user and role came from `X-Tenant`, `X-User` and `X-Role` headers.
- **Change** ([`art9/auth.py`](art9/auth.py)). Every request needs a bearer token from the organisation's identity provider.
  - **Signature.** ES256 or RS256, checked against the provider's keys, looked up by key id.
  - **Claims.** Issuer and audience must match. `exp`, `iat` and `sub` are required. The lifetime is at most one hour, with 30 seconds of leeway.
  - **Who and where.** The tenant is the `org_id` claim, and the person is `sub`.
  - **The role is never read from the token.** It comes from the organisation's membership list in the app.
  - **No keys means no access.** Without a configured key set, the app refuses everyone.
- **Tests** ([`tests/test_tokens.py`](tests/test_tokens.py)):
  - 13 kinds of bad token:
    - signed by another key;
    - an unknown key id;
    - expired;
    - not valid yet;
    - issued in the future;
    - from another issuer;
    - for another audience;
    - with no expiry;
    - with no subject;
    - with no organisation;
    - living too long;
    - with the payload swapped;
    - not a token at all.
  - An unsigned token (`alg: none`), and HS256 signed with the public key as the secret.
  - Headers cannot override the token's organisation.
  - A valid token for someone outside the organisation gets 403.
  - A role claimed in the token grants nothing.

### 6.4 Staff turnover

- **Members.** A member is admin, preparer, risk owner or auditor.
  - Admins manage members through `PUT /v1/members/{user_id}`.
  - Every change is in the audit trail, with the values before and after.
- **Changes apply on the next request.** Removing someone, or changing their role, takes effect immediately, even if their token has not expired. Membership is checked inside every unit of work.
- **Admins manage people, not risk.** They do no risk work and sign nothing, and they cannot change their own access.
- **People are their subject.** A person is identified by the provider's `sub`, never by name, so a second "Ana" is a different person.
- **Tests** ([`tests/test_people.py`](tests/test_people.py)):
  - someone who leaves is refused on their next request, and also between signing in and writing;
  - the work and signatures of people who left stay valid, and the system can still be released;
  - another risk owner takes over a review from someone who left;
  - a demoted risk owner cannot sign;
  - someone who comes back in a new role still counts as a contributor to the cycles they worked on;
  - only admins manage people.

### 6.5 What else was missing

A separate reviewer probed a copy of the code through the API. Each finding below was reproduced, then fixed, then given a test (mostly in [`tests/test_inputs.py`](tests/test_inputs.py)).

| # | Found | Fix |
|---|---|---|
| 1 | An explicit `null` in a risk PATCH was stored (200), and every later read or submit of the cycle failed with a 500 | nulls refused for required fields (422); nothing changes |
| 2 | A PATCH refused with 422 still left its changes behind, with no audit event | changes are validated on a copy and applied only when valid |
| 3 | `-Infinity`, `NaN` or `1e999` as a threshold were stored and passed the gate. The cycle could reach approval while every response was a 500 | finite numbers only (422), plus finite CHECKs in SQL; the 422 response no longer echoes the input |
| 4 | The test gate could be satisfied trivially: a proportion threshold of −5 or 7.5, or a confidence of 0.5, where the bound equals the estimate | proportion thresholds in [0, 1]; confidence at least the policy minimum, 0.9 by default and always above 0.5 |
| 5 | Whitespace-only text satisfied every gate, through to an approved and released cycle | text is trimmed and NFC-normalised; blank text and control characters are refused |
| 6 | Retiring a risk again with another basis erased its 9(3) duty to inform deployers. A second void or withdrawal replaced the reason the signer had acknowledged | retired, voided and withdrawn are final (409) |
| 7 | A residual could be set on a retired risk | 409 |
| 8 | No way out of two ordinary mistakes: a cycle overtaken by a new purpose, and a measure added by mistake | abandon a cycle with a reason while editable; withdraw a measure with a reason, which the signer sees |
| 9 | Deployer information alone could cover high risks, lower their residuals to 1 × 1 and pass with no test at all | a residual below inherent needs a design or mitigation measure on that risk |
| 10 | Very large inputs: a 5 MB title or 100,000 risk ids were accepted, and a 400-digit `trials` crashed with a 500 | sizes bounded; integers capped |
| 11 | `true` was stored as likelihood 1, and `"3"` as 3 | strict integers and booleans |
| 12 | Duplicate harms and links were stored twice | stored once |
| 13 | Two cycles with the same content had the same hash, so a reviewed hash could be replayed on the other cycle | the hash includes the cycle and system ids |
| 14 | Deleting the last events of the trail went unnoticed: verify still said intact | verify takes a head kept elsewhere (sequence and hash) and reports `missing` or `differs`. A test also shows the limit: a trail rewritten from some point on is self-consistent, and only a head kept from after that point reveals it |

Also pinned with tests, because they were correct but untested:

- A review cannot be set 0 days or −3 days ahead.
- Near-miss release versions such as `"v2.3.0"`, `"2.3.0 x"` and full-width digits are refused.
- The hash moves with every field the signer judges.
- Withdrawing the only tested measure reopens 9(2)(d) and 9(5)(a).
- A release stays possible while a new cycle is open, because the approved cycle remains the current assessment until a new one is approved.

Left as is: the same version can be released twice. That gives two release records, which is accurate if a version really is shipped twice.

## 7. Test matrix: what people do and what goes wrong

140 tests: 118 run through the API (or the service) against both stores, which makes 236 runs, and 22 run directly against PostgreSQL's schema. That is 258 runs in all. The PostgreSQL runs use a throwaway database and a non-owner role, so row-level security applies. Each test name says the rule it checks.

### Preparer (risk team): doing the work

| Action | Rule | Test |
|---|---|---|
| Opens an empty cycle | every open paragraph listed in the official wording | `test_gates::test_an_empty_cycle_lists_the_open_paragraphs_in_the_official_wording` |
| Completes a cycle | no gaps remain | `test_gates::test_a_complete_cycle_has_no_gaps` |
| Submits too early | 422 with the open paragraphs | `test_gates::test_submission_is_refused_while_paragraphs_are_open` |
| Opens a post-market cycle | must name the signal; must have a risk citing it; post-market risks cite a record | `test_gates::test_a_post_market_cycle_must_name_its_signal`, `..._needs_a_risk_citing_that_signal`, `test_a_post_market_risk_must_cite_its_record` |
| Scores risks | above the acceptance score needs a measure; at or below needs none | `test_gates::test_a_risk_above_the_acceptance_score_needs_a_measure`, `test_a_risk_within_the_acceptance_score_needs_no_measure` |
| Plans design measures | design or a reason | `test_gates::test_a_high_risk_handled_without_design_needs_a_reason`, `test_a_design_measure_needs_no_reason` |
| Estimates residuals | required; above acceptable needs justification; never above inherent | `test_gates::test_every_risk_needs_a_residual_estimate`, `test_a_residual_above_the_acceptance_score_needs_a_justification`, `test_residual_risk_cannot_exceed_inherent_risk` |
| Writes deployer information | required; risks set aside under 9(3) must reach deployers | `test_gates::test_deployer_information_is_required`, `test_a_risk_set_aside_under_9_3_must_reach_deployers` |
| Records evidence and tests | each measure needs both; real-world tests cite Article 60 | `test_gates::test_a_measure_needs_evidence_and_a_test`, `test_a_real_world_test_must_cite_its_article_60_plan` |
| Records results | bound must pass; 0 failures in a small sample is not enough; estimates need a cautious bound; latest counts | `test_gates::test_the_bound_must_pass_not_the_point_estimate`, `test_zero_failures_is_not_enough_evidence_without_enough_trials`, `test_an_estimate_must_come_with_a_cautious_bound`, `test_the_latest_result_counts` |
| Assesses vulnerable groups | affected groups need a risk; a flagged risk contradicts "none" | `test_gates::test_affected_vulnerable_groups_need_a_risk_that_addresses_them`, `test_a_risk_for_vulnerable_groups_contradicts_an_assessment_of_none` |

### Preparer: mistakes and how they are corrected

| Mistake | What happens | Test |
|---|---|---|
| Typo in a risk | PATCH; old and new values kept in the trail | `test_corrections::test_a_typo_in_a_risk_is_fixed_and_the_old_text_kept_in_the_trail` |
| Wrong likelihood or severity | fixed; residual cleared, so it must be estimated again | `test_corrections::test_changing_likelihood_or_severity_clears_the_residual_estimate` |
| Misspelt field, or editing a retired risk | 422; 409 | `test_corrections::test_a_risk_cannot_be_given_unknown_fields_or_edited_once_retired` |
| Risk entered by mistake or twice | retired with basis and reason, never deleted | `test_corrections::test_a_risk_entered_by_mistake_is_retired_not_deleted`, `test_retiring_needs_a_reason_and_a_basis` |
| Retiring the only risk a measure covers | measure shows as orphaned | `test_corrections::test_retiring_the_only_risk_a_measure_addresses_leaves_the_measure_orphaned` |
| Measure linked to the wrong risk | relinked; links outside the cycle refused | `test_corrections::test_a_measure_linked_to_the_wrong_risk_is_relinked`, `test_a_measure_cannot_link_to_a_risk_outside_its_cycle` |
| Wrong evidence link | replaced; both kept in the trail | `test_corrections::test_a_wrong_evidence_link_is_replaced_and_both_kept_in_the_trail` |
| Result recorded by mistake | voided with a reason; signer sees it | `test_corrections::test_a_result_recorded_by_mistake_is_voided_not_deleted` |
| Unknown id; out-of-range score | 404; 422 | `test_corrections::test_unknown_ids_are_not_found`, `test_out_of_range_input_is_refused` |
| Notices a problem after submitting | cannot edit; recall with a reason | `test_corrections::test_a_submitted_cycle_cannot_be_edited_but_can_be_recalled` |
| Opens a second cycle | refused while one is open | `test_corrections::test_a_system_has_one_open_cycle_at_a_time` |
| Test fails, defines a lower threshold | failed plan still blocks | `test_gates::test_a_missed_threshold_cannot_be_hidden_by_defining_a_lower_one` |
| Records a result on a withdrawn plan | refused | `test_gates::test_a_withdrawn_plan_takes_no_more_results` |
| Works on an old catalogue, or after the purpose changed | gap | `test_gates::test_a_cycle_checked_against_an_older_catalogue_must_be_rechecked`, `test_a_changed_intended_purpose_reopens_9_2_a` |
| Drops a paragraph from the coverage map | test fails | `test_gates::test_every_paragraph_of_article_9_is_accounted_for` |
| Lowers a residual with deployer information alone | gap under 9(5) | `test_gates::test_information_alone_cannot_lower_a_residual` |
| Purpose changes while a cycle is open | cycle abandoned with a reason, new one opened | `test_inputs::test_a_cycle_overtaken_by_a_new_purpose_is_abandoned_and_a_new_one_opened`, `test_a_submitted_cycle_is_recalled_before_it_can_be_abandoned` |
| Adds a measure by mistake, or drops the only tested one | withdrawn with a reason the signer sees; gates reopen | `test_inputs::test_a_measure_added_by_mistake_is_withdrawn_and_the_signer_sees_it`, `test_withdrawing_the_only_tested_measure_reopens_the_gate` |

### Risk owner (signer)

| Action or mistake | What happens | Test |
|---|---|---|
| Approves | second person; review date set | `test_signoff::test_a_second_person_approves_and_the_review_date_is_set` |
| Preparer or auditor tries to sign | 403 | `test_signoff::test_only_a_risk_owner_signs` |
| Someone who worked on the cycle signs | 403, four eyes | `test_signoff::test_nobody_who_worked_on_the_cycle_signs_it`, `test_whoever_opened_or_recalled_the_cycle_is_a_contributor` |
| Signs a version they did not read | 409 | `test_signoff::test_the_signer_names_the_exact_version_reviewed` |
| Signs a draft, or signs twice | 409 | `test_signoff::test_only_a_submitted_cycle_can_be_signed_and_only_once` |
| Accepts without acknowledging an exception | 422 listing them | `test_signoff::test_accepting_requires_acknowledging_every_exception` |
| Accepts without attesting 9(4) and the 9(5) last subparagraph | 422 | `test_signoff::test_accepting_requires_the_signer_attestations` |
| Empty or whitespace rationale | 422, at the API and in the service | `test_signoff::test_a_rationale_is_required`, `test_the_service_itself_refuses_a_blank_rationale` |
| Rejects | back to the team; the same signer may judge the fixed version | `test_signoff::test_a_rejection_goes_back_and_the_same_signer_judges_the_new_version` |
| Sets an earlier review, or tries a later one | earlier allowed, later refused | `test_signoff::test_an_earlier_review_can_be_set_but_not_a_later_one` |
| Accepts after the catalogue or purpose changed | gaps rechecked; refused | `test_signoff::test_acceptance_rechecks_gaps_that_arise_after_submission` |

### Lifecycle and release

| Situation | What happens | Test |
|---|---|---|
| New cycle approved | old one superseded; approved one locked | `test_lifecycle::test_an_approved_cycle_is_locked_and_the_next_one_supersedes_it` |
| Release a version | only with a current approved cycle for that version | `test_lifecycle::test_a_system_is_released_only_on_a_current_approved_cycle_for_that_version` |
| Review date passes | release blocked until re-approved | `test_lifecycle::test_an_overdue_review_blocks_release_until_a_new_cycle_is_approved` |
| Intended purpose changes | release blocked until reassessed | `test_lifecycle::test_a_new_intended_purpose_blocks_release_until_reassessed` |
| Acceptance criteria change | only risk owners; open cycles keep theirs | `test_lifecycle::test_acceptance_criteria_belong_to_risk_owners_and_open_cycles_keep_theirs` |
| Monitoring signal on a released system | opens a new cycle | `test_lifecycle::test_a_post_market_signal_opens_a_cycle_on_a_released_system` |
| Technical documentation | record holds the cycle and its trail | `test_lifecycle::test_the_record_holds_the_cycle_trail_for_the_technical_documentation` |

### Security and audit

| Threat or mistake | What happens | Test |
|---|---|---|
| Another tenant's id | 404, not 403 | `test_security::test_another_tenant_finds_nothing` |
| Auditor writes | 403; reads allowed | `test_security::test_auditors_read_everything_and_change_nothing` |
| Write not logged, or read logged | every write logged, reads not | `test_security::test_every_write_is_in_the_trail_and_reads_are_not` |
| Guessable ids | random ids | `test_security::test_ids_reveal_nothing_about_other_tenants` |
| Audit event edited or deleted | verify names the first broken event | `test_security::test_the_audit_chain_detects_an_edited_or_deleted_event`, `test_a_deleted_event_breaks_the_chain` |
| Event deleted, later events renumbered and resealed | the broken link shows it | `test_security::test_a_deleted_event_shows_even_when_the_rest_are_renumbered_and_resealed` |
| Event deleted, later events relinked and resealed | the gap in numbering shows it | `test_security::test_a_deleted_event_shows_as_a_gap_when_the_rest_are_relinked_and_resealed` |
| Last events of the trail deleted | a head kept elsewhere shows it | `test_security::test_a_trail_cut_short_shows_against_a_kept_head` |
| Trail rewritten from a point on (renumbered, relinked, resealed) | self-consistent; only a head kept from after that point shows it | `test_security::test_a_trail_rewritten_from_a_point_on_shows_only_against_a_kept_head` |

### Two people at the same moment

| Race | What happens | Test |
|---|---|---|
| Two people open a cycle for one system | one cycle; the other gets 409 | `test_concurrency::test_two_people_opening_a_cycle_at_once_get_one` |
| Two risk owners sign at once | one sign-off; the other gets 409 | `test_concurrency::test_two_signers_at_once_sign_once` |
| Several people write at once | one unbroken audit chain | `test_concurrency::test_writes_at_once_keep_one_unbroken_audit_chain` |
| An edit races a submission | the edit is refused, never slipped in | `test_concurrency::test_an_edit_racing_a_submission_is_refused_not_slipped_in` |
| Reads during writes | never fail | `test_concurrency::test_reading_while_others_write_never_fails` |
| Many people through the API | all served, state consistent | `test_concurrency::test_the_api_serves_people_at_once` |
| The audit write fails halfway | the whole change is undone | `test_inputs::test_a_write_that_fails_halfway_leaves_nothing_behind` |

### Signing in

| Attempt | What happens | Test |
|---|---|---|
| No token, Basic auth, or identity headers | 401; the law text stays public | `test_tokens::test_the_law_text_is_public_and_everything_else_needs_a_token` |
| 13 kinds of bad token | 401 | `test_tokens::test_a_token_that_does_not_verify_is_refused` |
| `alg: none`, or HS256 keyed with the public key | 401 | `test_tokens::test_unsigned_tokens_and_the_public_key_as_a_secret_are_refused` |
| Headers naming another organisation | ignored; the token decides | `test_tokens::test_the_organisation_comes_from_the_token_not_from_headers` |
| Valid token, not a member | 403 | `test_tokens::test_a_valid_token_for_someone_outside_the_organisation_is_refused` |
| Role claimed in the token | grants nothing | `test_tokens::test_a_role_claimed_in_the_token_grants_nothing` |
| Normal use | signer is the token's subject | `test_tokens::test_signing_works_end_to_end_with_tokens` |

### People joining, changing role and leaving

| Situation | What happens | Test |
|---|---|---|
| Someone leaves | refused on their next request | `test_people::test_someone_who_leaves_is_refused_on_their_next_request` |
| Removed between signing in and writing | the write checks again and is refused | `test_people::test_access_is_checked_again_inside_each_request` |
| Demoted between signing in and signing | the sign-off is refused | `test_people::test_a_role_change_applies_to_a_request_already_under_way` |
| Their earlier work | stays valid; release still possible | `test_people::test_the_work_and_signatures_of_people_who_left_stay_valid` |
| Signer leaves mid-review | another risk owner takes over | `test_people::test_another_risk_owner_takes_over_a_review_from_someone_who_left` |
| Risk owner demoted | cannot sign from the next request | `test_people::test_a_demoted_risk_owner_cannot_sign_from_their_next_request` |
| Someone returns in a new role | still a contributor to what they prepared | `test_people::test_someone_who_returns_still_counts_as_a_contributor` |
| A new colleague with the same name | a different person | `test_people::test_a_new_colleague_with_the_same_name_is_a_different_person` |
| Non-admin manages people; admin changes own access | 403 | `test_people::test_only_admins_manage_people_and_never_their_own_access` |
| Admin does risk work or signs | 403 | `test_people::test_admins_manage_people_but_do_no_risk_work` |
| Any membership change | in the trail, before and after | `test_people::test_every_change_of_membership_is_in_the_trail` |

### Bad input and repeated corrections

| Input or mistake | What happens | Test |
|---|---|---|
| `null` for a required field | 422; nothing changes | `test_inputs::test_an_explicit_null_cannot_blank_a_required_field` |
| A correction that is refused | nothing changes, nothing logged | `test_inputs::test_a_refused_correction_changes_nothing_and_logs_nothing` |
| Retire, void or withdraw twice; residual on a retired risk | 409; first reason stands | `test_inputs::test_retired_withdrawn_and_voided_are_final` |
| Infinity, NaN, 1e999, a 400-digit count | 422 | `test_inputs::test_numbers_must_be_finite` |
| Threshold outside [0, 1]; confidence 0.5 or below the policy | 422 | `test_inputs::test_the_test_gate_cannot_be_made_trivial` |
| `true` or `"3"` as a score; `"yes"` as a boolean | 422 | `test_inputs::test_integers_and_booleans_are_not_guessed` |
| Whitespace-only text anywhere a gate reads it | 422 | `test_inputs::test_blank_text_satisfies_nothing` |
| Decomposed Unicode; control characters | normalised; refused | `test_inputs::test_text_is_normalised_and_control_characters_refused` |
| 5 MB title; 100,000 links | 422 | `test_inputs::test_sizes_are_bounded` |
| Duplicate harms or links | stored once | `test_inputs::test_duplicates_are_stored_once` |
| Replaying one cycle's hash on another | 409 | `test_inputs::test_a_reviewed_hash_binds_one_cycle` |
| Changing anything the signer judges | the hash moves | `test_inputs::test_the_content_hash_moves_with_every_judged_field` |
| A near-miss version string | 409 | `test_inputs::test_release_versions_match_exactly` |
| Release while a new cycle is open | allowed on the current approval | `test_inputs::test_a_release_stays_possible_while_a_new_cycle_is_open` |
| Review in 0 or −3 days | 422 | `test_inputs::test_reviews_cannot_be_set_to_zero_or_the_past` |

### PostgreSQL: what holds whoever connects

The tenant rules:

- Each tenant sees only its own rows.
- With no tenant set, no rows are returned.
- A tenant cannot write into another tenant's rows.
- A row cannot reference another tenant's row.

The data rules:

- A measure cannot link a risk from another cycle.
- Residual risk is never above inherent risk.
- A real-world test cites its Article 60 plan.
- A system has one open cycle at a time.
- Cycle content is never deleted.
- A tested threshold can be withdrawn but never lowered.
- A result can be voided once, with a reason.
- Audit events, sign-offs and releases cannot be changed.
- The audit chain cannot fork.
- A submitted cycle is locked.
- A cycle moves only along the workflow.
- A cycle keeps the fields it was opened with.
- A release needs an approved cycle for that version.
- A sign-off lands only on a submitted cycle.
- A link is replaced only while the cycle is editable.
- Numbers are finite, and proportions lie between 0 and 1.
- A cycle is abandoned only while editable, and with a reason.
- Membership stays inside its tenant, and roles are a closed list.

That is 22 tests in [`tests/test_postgres.py`](tests/test_postgres.py). They, and the PostgreSQL runs of every API test, are skipped if no local server is reachable.

### What the tests still do not cover

- **Load.** The races prove correctness, not throughput. Writes for one tenant are serialized, which is simple and safe, but a very large tenant would need finer locks (per system or per cycle).
- **Several app servers against one database.** The advisory lock covers it in principle, but the tests run one process. The memory store is for one process only.
- **Losing the database mid-request.** Rollback is PostgreSQL's own, and no test kills a connection.
- **Key rotation.** Keys are configured, not fetched from the provider's JWKS URL. Rotation is a redeploy.
- **Directory sync.** Members are managed in the app. There is no SCIM feed from the organisation's directory, so someone removed there stays a member here until an admin acts. Their tokens still stop working at expiry.
- **Clock skew between servers.** There is one clock per process. The token leeway is 30 seconds.
- **Erasure.** A person's subject id stays in the audit trail for the 10 years of Article 18. A request to erase it would need a pseudonymised trail.
- **Lifecycle events not modelled:** a system being decommissioned, and one risk shared across several systems.

## 8. Mutation testing

`mutate.py` breaks each rule in turn and runs the test named for it. A mutation counts as caught only if that test fails on an assertion. An error during setup does not count, because a test that fails for the wrong reason proves nothing.

| Where the rule lives | Mutations |
|---|---|
| `art9/workflow.py` (gates, sign-off, abandoning) | 38 |
| `art9/service.py` (corrections, lifecycle, membership, access) | 38 |
| `schema.sql` (RLS, foreign keys, triggers, checks) | 29 |
| `art9/model.py` (bound, latest result, attention items) | 9 |
| `art9/api.py` (input rules) | 9 |
| `art9/store.py` (locks, rollback, PostgreSQL flush) | 8 |
| `art9/auth.py` (token checks) | 6 |
| `art9/audit.py` (hash, links, numbering) | 4 |
| **Total caught** | **141 / 141** |

**What earlier runs found**

- **First version, 23 of 26 caught.**
  - 9(1) and 9(6) had no test.
  - The cross-tenant foreign-key test also passed on a schema that rejected every insert.
- **Second version, 3 survivors.**
  - The rationale check was hidden by pydantic's `min_length`. Added a whitespace-only rationale case.
  - The release-ready check was hidden by the version check. Added a release of the right version during an overdue review.
  - Two SQL trigger mutations broke the test fixture instead of the rule. They were rewritten so the mutation moves the trigger to another table, and the rule alone is removed.
- **Third version (this review), 3 survivors of 139. Fixing them turned up one more, and 2 mutations were added: 141 / 141 now.**
  - **Role change mid-request.** Membership is checked again inside every unit, but no test changed a role between signing in and writing. Only removal was tested. Added a test where a risk owner is demoted just before their sign-off is written.
  - **Audit link check.** Deleting an event was already caught by the numbering, so the link check had no test of its own. The same was true the other way round. Added two forged trails: one renumbered and resealed, which only the link check catches, and one relinked and resealed, which only the numbering catches. A third forgery shows what no internal check can see, a trail rewritten from some point on, which only a head kept elsewhere reveals.
  - **Non-finite numbers in SQL.** The database test sent a non-finite estimate and bound together, so the bound's check hid the estimate's. Each column is now tested on its own.
- **Removed as unprovable.** Some checks were duplicated inside the service, behind an earlier check that always fires first. Their mutations survive by design. They were removed, so every remaining rule has a test that fails without it:
  - the service's own finite-number check, behind the API's;
  - the active check in `who()`, behind the unit's;
  - the PostgreSQL optimistic `AND state = …` check, behind the advisory lock.

## 9. Limits and next steps

1. **Scale.** Writes for one tenant are serialized. That is simple and safe at the size of a risk team, but a very large tenant would need finer locks, per system or per cycle.
2. **Identity.**
   - Keys are configured from a JWKS file, not fetched from the provider's URL, so rotating keys means a redeploy.
   - Members are managed in the app, with no SCIM sync from the organisation's directory.
3. **Four eyes in SQL.** Four-eyes is enforced in the service, not in SQL. A trigger could compare the signer with the actors in `audit_event` for the cycle.
4. **9(2)(c), wider reading.** Periodic reviews are not forced to look at post-market monitoring data.
5. **Article 73.**
   - There is no serious-incident clock. The 15-day report, or shorter for some incidents, would start from the `post_market_signal`.
   - Article 26(5) deployer reports would feed the same intake.
6. **Monetary quantification.**
   - Risk is an ordinal 5 × 5 score.
   - A cost or loss distribution per risk would sit beside it, not replace it, because Article 3(2) still asks for probability and severity of harm to people.
7. **9(10) and crosswalks.**
   - Not modelled.
   - The catalogue mechanism allows ISO 14971, ISO/IEC 42001 6.1.2 and the NIST AI RMF to map onto the same register.
8. **Annex IV export.** `/record` returns the cycle and its trail, but not an Annex IV point 5 document.
9. **Training under 9(5)(c).** Not a measure kind of its own.
10. **Retention.** Evidence files would go to object storage under a 10-year retention lock (Art. 18); here, evidence is a URI.
11. **Anchoring the trail.** `verify` accepts a head kept elsewhere, but the system does not publish one itself. Each sign-off could carry the current head, or the head could be sent to the customer or a timestamping service on a schedule.
12. **Releases.** The same version can be released twice. That gives two release records, which is accurate if it really was shipped twice.

## 10. How to run

```bash
cd ~/modulos-art9 && uv run pytest -q
```

```bash
cd ~/modulos-art9 && uv run python mutate.py
```

The PostgreSQL tests need a local server reachable through `psql`. They create and drop their own database and role. Without one, the PostgreSQL runs are skipped and the memory runs still go.

To serve the API:

```bash
cd ~/modulos-art9 && ART9_DATABASE_URL=postgresql://... ART9_JWKS_FILE=jwks.json ART9_ISSUER=https://id.example.com ART9_AUDIENCE=art9 uv run --with uvicorn uvicorn art9.api:app
```

- `ART9_DATABASE_URL` is optional. Without it, the data is kept in memory.
- Without `ART9_JWKS_FILE`, every request is refused.
- The database role should own nothing, so that row-level security applies to it.

## Sources

- Regulation (EU) 2024/1689 (AI Act), Articles 3, 8 to 18, 26, 27, 43, 60, 72 and 73, and Annex IV. https://eur-lex.europa.eu/eli/reg/2024/1689/oj
- Regulation (EU) 2026/1744 (Digital Omnibus on AI), OJ L of 24 July 2026: the new application dates.
- J. Schuett, *Risk management in the Artificial Intelligence Act*, European Journal of Risk Regulation (2023): purpose, scope and reading of each paragraph; the ISO/IEC Guide 51 loop and three-step method.
- H. Fraser and J.-M. Bello y Villarino, *Acceptable risks in Europe's proposed AI Act: reasonableness and other principles for deciding how much risk management is enough*: "as far as possible" compared with reasonableness and cost-benefit.
- JRC 139430, *Harmonised Standards for the European AI Act* (2024): the gap between product-oriented and organisation-oriented risk standards; metrics and thresholds.
- MDCG 2025-6 / AIB 2025-1, *Interplay between the MDR & IVDR and the AI Act* (June 2025): integrating Article 9 into device risk management.
- Spanish AI Regulatory Sandbox, *Results Report, First Pilot* (September 2026): practice across 12 high-risk systems; reuse of existing risk management systems; statistical testing of metrics.
- Modulos knowledge base, read through its MCP server: risk quantification in money.
