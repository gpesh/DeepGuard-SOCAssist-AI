"""Real-browser test: click the example buttons, Approve and Deny in the actual UI."""
import re
import sys

from playwright.sync_api import sync_playwright

PASS = "test-fixture-passcode-123"
res = []


def check(name, cond):
    res.append(cond)
    print(("PASS  " if cond else "FAIL  ") + name)


with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/opt/pw-browsers/chromium-1243/chrome-linux64/chrome",
                          args=["--no-sandbox"])
    pg = b.new_page(viewport={"width": 1500, "height": 1100})
    pg.goto("http://127.0.0.1:7860", wait_until="load", timeout=60000)
    pg.wait_for_selector("#upload-audio", timeout=60000)
    body = pg.inner_text("body")
    check("Privacy banner visible", "Prototype for ISEC692. Use only synthetic or consented test audio." in body)
    up = pg.locator("#upload-audio").first
    check("Large 'Upload audio' button present", up.is_visible() and up.bounding_box()["height"] >= 70)

    for label, clip in (("Normal request", "DG-731EC7D8"), ("High-risk request", "DG-48AFCB41"),
                        ("Noisy alert", "DG-11F155B4")):
        pg.get_by_role("button", name=label, exact=True).click()
        pg.wait_for_function(f"document.body.innerText.includes('Analysed 1 clip(s): {clip}')", timeout=120000)
        txt = pg.inner_text("body")
        check(f"'{label}' button → dashboard shows {clip} with risk level, voice, timing, action",
              clip in txt and re.search(r"L[1-4] (LOW|MODERATE|HIGH|CRITICAL)", txt) is not None
              and "spoof softmax" in txt and "upload → classification" in txt and "Recommended action" in txt)
    pg.screenshot(path="/tmp/hftest/shot_examples.png", full_page=False)

    def decide(button):
        pg.get_by_label("Pending mitigation").first.click()
        opt = pg.get_by_role("option").first
        aid = re.search(r"ACT-[0-9A-F]{8}-(BLK|SUSP|TKT)-[0-9A-F]{4}", opt.inner_text()).group(0)
        opt.click()
        pg.get_by_label("Analyst passcode").fill(PASS)
        pg.get_by_role("button", name=button).click()
        pg.wait_for_function(f"document.body.innerText.includes('{aid} {'APPROVED' if 'Approve' in button else 'DENIED'}')",
                             timeout=30000)
        return aid

    a1 = decide("✔ Approve")
    txt = pg.inner_text("body")
    check(f"Approve click → dashboard shows {a1} APPROVED with simulated result",
          f"APPROVE {a1}" in txt and "SIMULATED:" in txt)
    a2 = decide("✖ Deny")
    txt = pg.inner_text("body")
    check(f"Deny click → dashboard shows {a2} DENIED", f"DENY {a2}" in txt and "Denied 1" in txt)
    check("Pending count decreased (8 → 6)", "Pending 6" in txt)
    pg.get_by_text("Audit log (this session, hash-chained)").click()
    pg.wait_for_timeout(800)
    txt = pg.inner_text("body")
    check("Audit log panel shows decision + execution entries",
          "mitigation_decision" in txt and "mitigation_executed" in txt)
    pg.screenshot(path="/tmp/hftest/shot_gate.png", full_page=True)
    b.close()

print(f"\n{sum(res)}/{len(res)} browser checks passed")
sys.exit(0 if all(res) else 1)
