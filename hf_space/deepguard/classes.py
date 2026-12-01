"""
DeepGuard - four-class label from the project's detection-plan matrix (T0750 correlation)

                 intent: adversarial            intent: benign
voice: human     1 adversarial-human            3 benign-human
voice: AI        2 adversarial-AI generated     4 benign-AI generated

Voice origin comes ONLY from AASIST-L (human vs AI-moderate/AI-strong); intent ONLY from the
transcript analyzer. When intent is "suspicious" or was not evaluated, or the voice could not be
scored, the most likely class is shown and marked provisional:

  * intent adversarial (rules/LLM, bypass or injection cue)  -> adversarial (definitive)
  * intent benign (LLM ok, nothing found)                     -> benign (definitive)
  * intent suspicious, rules result benign (rules-only floor) -> benign, provisional
  * intent suspicious, persuasion weight >= 2                 -> adversarial, provisional
  * intent suspicious, weight < 2 (e.g. one weak cue)         -> benign, provisional
  * intent not evaluated (context missing/invalid, ASR fail)  -> benign, provisional
  * voice unavailable (detector failed)                       -> AI, provisional (fail-closed view)

The class is a LABEL for reporting/evaluation; it never changes the risk level.
"""
from __future__ import annotations

CLASS_NAMES = {1: "adversarial-human", 2: "adversarial-AI generated",
               3: "benign-human", 4: "benign-AI generated"}
CLASS_OF = {("human", "adversarial"): 1, ("AI", "adversarial"): 2,
            ("human", "benign"): 3, ("AI", "benign"): 4}
PROVISIONAL_ADV_WEIGHT = 2


def four_class(voice_band: str, intent_label: str | None, rules_label: str | None = None,
               persuasion_weight: int | None = None, intent_evaluated: bool = True) -> dict:
    reasons = []
    prov = False
    if voice_band == "human":
        origin = "human"
    elif voice_band in ("AI-moderate", "AI-strong"):
        origin = "AI"
    else:
        origin, prov = "AI", True
        reasons.append("voice not scored; AI assumed (fail-closed)")

    if not intent_evaluated or intent_label is None:
        intent, prov = "benign", True
        reasons.append("intent not evaluated; benign assumed")
    elif intent_label == "adversarial":
        intent = "adversarial"
    elif intent_label == "benign":
        intent = "benign"
    else:                                                     # suspicious
        prov = True
        if rules_label == "benign":
            intent = "benign"
            reasons.append("suspicious only because rules-only mode floors intent; rules found benign")
        elif (persuasion_weight or 0) >= PROVISIONAL_ADV_WEIGHT:
            intent = "adversarial"
            reasons.append(f"suspicious with persuasion weight {persuasion_weight} >= {PROVISIONAL_ADV_WEIGHT}")
        else:
            intent = "benign"
            reasons.append(f"suspicious with persuasion weight {persuasion_weight or 0} < {PROVISIONAL_ADV_WEIGHT}")
    cid = CLASS_OF[(origin, intent)]
    label = f"{cid} {CLASS_NAMES[cid]}" + (" (provisional)" if prov else "")
    return {"class_id": cid, "class_name": CLASS_NAMES[cid], "provisional": prov, "label": label,
            "voice_origin": origin, "intent_basis": intent, "basis": reasons}
