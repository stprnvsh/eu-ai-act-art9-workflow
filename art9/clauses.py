"""EU AI Act Article 9 as data: the official wording, and how this system covers each part.

The text is Regulation (EU) 2024/1689, Official Journal L of 12 July 2024, as published
on EUR-Lex. Every cycle records the catalogue version it was assessed against, so an
approved cycle can always be traced to the exact wording it was checked with.

Each part of the Article is covered in one of three ways:
- gate: the system checks it, and submission is refused until it holds;
- signer: it needs human judgement, so the signer attests to it at sign-off;
- scope: it limits or frames the obligation and is not checked on its own.
"""

import hashlib
import json
from dataclasses import dataclass

SOURCE = "Regulation (EU) 2024/1689 (Artificial Intelligence Act), Article 9: Risk management system"
SOURCE_URL = "https://eur-lex.europa.eu/eli/reg/2024/1689/oj"

CLAUSES: dict[str, str] = {
    "9(1)": "A risk management system shall be established, implemented, documented and maintained in relation "
    "to high-risk AI systems.",
    "9(2)": "The risk management system shall be understood as a continuous iterative process planned and run "
    "throughout the entire lifecycle of a high-risk AI system, requiring regular systematic review and updating.",
    "9(2)(a)": "the identification and analysis of the known and the reasonably foreseeable risks that the high-risk "
    "AI system can pose to health, safety or fundamental rights when the high-risk AI system is used in accordance "
    "with its intended purpose;",
    "9(2)(b)": "the estimation and evaluation of the risks that may emerge when the high-risk AI system is used in "
    "accordance with its intended purpose, and under conditions of reasonably foreseeable misuse;",
    "9(2)(c)": "the evaluation of other risks possibly arising, based on the analysis of data gathered from the "
    "post-market monitoring system referred to in Article 72;",
    "9(2)(d)": "the adoption of appropriate and targeted risk management measures designed to address the risks "
    "identified pursuant to point (a).",
    "9(3)": "The risks referred to in this Article shall concern only those which may be reasonably mitigated or "
    "eliminated through the development or design of the high-risk AI system, or the provision of adequate "
    "technical information.",
    "9(4)": "The risk management measures referred to in paragraph 2, point (d), shall give due consideration to the "
    "effects and possible interaction resulting from the combined application of the requirements set out in this "
    "Section, with a view to minimising risks more effectively while achieving an appropriate balance in "
    "implementing the measures to fulfil those requirements.",
    "9(5)": "The risk management measures referred to in paragraph 2, point (d), shall be such that the relevant "
    "residual risk associated with each hazard, as well as the overall residual risk of the high-risk AI systems is "
    "judged to be acceptable.",
    "9(5)(a)": "elimination or reduction of risks identified and evaluated pursuant to paragraph 2 in as far as "
    "technically feasible through adequate design and development of the high-risk AI system;",
    "9(5)(b)": "where appropriate, implementation of adequate mitigation and control measures addressing risks that "
    "cannot be eliminated;",
    "9(5)(c)": "provision of information required pursuant to Article 13 and, where appropriate, training to deployers.",
    "9(5) last subparagraph": "With a view to eliminating or reducing risks related to the use of the high-risk AI "
    "system, due consideration shall be given to the technical knowledge, experience, education, the training to be "
    "expected by the deployer, and the presumable context in which the system is intended to be used.",
    "9(6)": "High-risk AI systems shall be tested for the purpose of identifying the most appropriate and targeted "
    "risk management measures. Testing shall ensure that high-risk AI systems perform consistently for their "
    "intended purpose and that they are in compliance with the requirements set out in this Section.",
    "9(7)": "Testing procedures may include testing in real-world conditions in accordance with Article 60.",
    "9(8)": "The testing of high-risk AI systems shall be performed, as appropriate, at any time throughout the "
    "development process, and, in any event, prior to their being placed on the market or put into service. "
    "Testing shall be carried out against prior defined metrics and probabilistic thresholds that are appropriate "
    "to the intended purpose of the high-risk AI system.",
    "9(9)": "When implementing the risk management system as provided for in paragraphs 1 to 7, providers shall give "
    "consideration to whether in view of its intended purpose the high-risk AI system is likely to have an adverse "
    "impact on persons under the age of 18 and, as appropriate, other vulnerable groups.",
    "9(10)": "For providers of high-risk AI systems that are subject to requirements regarding internal risk "
    "management processes under other relevant provisions of Union law, the aspects provided in paragraphs 1 to 9 "
    "may be part of, or combined with, the risk management procedures established pursuant to that law.",
}

# How each part is covered, and by what.
COVERAGE: dict[str, tuple[str, str]] = {
    "9(1)": ("gate", "every measure carries evidence; the cycle is checked against the current catalogue; the audit trail documents it"),
    "9(2)": ("gate", "cycles opened by trigger; a review date set at approval; release refused when it has passed"),
    "9(2)(a)": ("gate", "at least one active risk under the intended purpose, which is fixed in the cycle"),
    "9(2)(b)": ("gate", "at least one active risk under reasonably foreseeable misuse"),
    "9(2)(c)": ("gate", "a post-market cycle has a risk that cites the monitoring record that opened it"),
    "9(2)(d)": ("gate", "every risk above the acceptance score has a measure; every measure addresses an active risk"),
    "9(3)": ("gate", "a risk set aside as not reasonably mitigable is kept, acknowledged by the signer, and passed to deployers through an Article 13 measure"),
    "9(4)": ("signer", "the signer attests that the measures were weighed together; a measure that creates a risk is recorded as a new risk"),
    "9(5)": ("gate", "every risk has a residual estimate; one above the acceptance score needs a justification the signer acknowledges; the signer judges the overall residual"),
    "9(5)(a)": ("gate", "a risk above the acceptance score is addressed by design, or carries a reason design cannot address it that the signer acknowledges; residual risk cannot exceed inherent risk"),
    "9(5)(b)": ("gate", "measure kind mitigation"),
    "9(5)(c)": ("gate", "at least one deployer-information measure with evidence"),
    "9(5) last subparagraph": ("signer", "the signer attests that deployer information fits the expected deployer"),
    "9(6)": ("gate", "every design or mitigation measure has a test"),
    "9(7)": ("gate", "a real-world test must cite its Article 60 plan"),
    "9(8)": ("gate", "thresholds and confidence fixed before results; the conservative bound must pass; release needs an approved cycle"),
    "9(9)": ("gate", "minors and vulnerable groups assessed, consistently with the risks"),
    "9(10)": ("scope", "not modelled: combining with other Union-law risk management is a process choice"),
}

SIGNER_CLAUSES = [k for k, (how, _) in COVERAGE.items() if how == "signer"]

CATALOG_VERSION = hashlib.sha256(
    json.dumps({"source": SOURCE, "clauses": CLAUSES}, sort_keys=True).encode()
).hexdigest()[:12]


@dataclass(frozen=True)
class Gap:
    """One unmet part of Article 9, with what is missing in this cycle."""

    clause: str
    detail: str

    def as_dict(self) -> dict:
        return {"clause": self.clause, "requirement": CLAUSES[self.clause], "detail": self.detail}
