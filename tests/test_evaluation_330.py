"""330-case labeled evaluation with per-family metrics (CI gate).

Dataset: sample_data/labeled_alerts_330.json — 180 malicious across 10
attack families, 150 benign twins across 10 benign families.
Synthetic RFC5737 data; measures triage logic, not production performance.
Real public-data analysis (CISA KEV) lives in lab/real-run-evidence.json.
"""
import json, unittest
from collections import defaultdict
from pathlib import Path
from src.demo_triage import analyze_alert_demo
from src.models import RawSecurityLog, ThreatIntelReport

DATASET = Path(__file__).resolve().parent.parent / "sample_data" / "labeled_alerts_330.json"

def predict(case):
    log = RawSecurityLog(**case["log"])
    intel = ThreatIntelReport(ip_address=log.source_ip,
        abuse_confidence_score=case["abuse_score"], country_code="XX",
        isp="synthetic evaluation fixture", total_reports=0)
    return analyze_alert_demo(log, intel).verdict

class Evaluation330Tests(unittest.TestCase):
    def test_330_per_family_gate(self):
        cases = json.loads(DATASET.read_text())["cases"]
        self.assertGreaterEqual(len(cases), 300)
        tp=fp=tn=fn=0; fam=defaultdict(lambda:[0,0])
        for c in cases:
            escalate = predict(c) in ("True Positive","Suspicious")
            mal = c["label"]=="malicious"
            fam[c["family"]][1]+=1
            if mal and escalate: tp+=1; fam[c["family"]][0]+=1
            elif mal: fn+=1
            elif escalate: fp+=1
            else: tn+=1; fam[c["family"]][0]+=1
        precision=tp/(tp+fp) if tp+fp else 0; recall=tp/(tp+fn) if tp+fn else 0
        print(f"\n[eval330] n={len(cases)} P={precision:.3f} R={recall:.3f} TP={tp} FP={fp} TN={tn} FN={fn}")
        for f,(ok,total) in sorted(fam.items()): print(f"  {f}: {ok}/{total}")
        self.assertGreaterEqual(precision,0.85); self.assertGreaterEqual(recall,0.85)

if __name__=="__main__": unittest.main()
