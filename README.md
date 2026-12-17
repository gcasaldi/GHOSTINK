# GHOSTINK

I built GHOSTINK as a small, local-first PDF inspection demo for exploring suspicious hidden text and possible prompt-injection instructions.

## What it does

The Streamlit app scans selectable PDF text spans for very small font sizes, near-white text, off-page coordinates, and a few common prompt-injection phrases. It displays findings with page numbers and bounding boxes and exports a JSON report. These are heuristics, not a malware verdict. Scanned PDFs without extractable text may require OCR, which is not implemented.

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

On Windows, activate with `.venv\\Scripts\\activate`.

The app does not send PDF contents to external analysis APIs. Avoid deploying it publicly without authentication and resource controls: a hosted Streamlit app processes files on its server, not on the visitor's device.

GJ917 · An independent open-source project

## Public dashboard (GitHub Pages)

Open **https://gcasaldi.github.io/GHOSTINK/** to use the public interface.

- **Analyze PDF**: inspect a local PDF in your browser (up to 20 MB, 100 pages) using PDF.js. The document is not uploaded to a GJ917 server. PDF.js is loaded from a third-party CDN, so an internet connection is required.
- **Run sample simulation**: explore a clearly labeled synthetic example for screenshots and videos; it is **not** a real scan.
- **Export real JSON report**: download findings from the browser inspection with page numbers and approximate positions.

**Important limits:** The browser engine checks selectable text for simple instruction-like patterns, tiny font sizes and off-page positions. It does not inspect font colors, detect white-on-white text, run OCR or detect image-only attacks. Patterns spanning multiple PDF text items can be missed. No findings does not mean a document is safe. For the original PyMuPDF heuristics, use the Streamlit app locally.

The dashboard source is in `docs/index.html` and can be hosted as a static GitHub Pages site.

## Remediation & verification

Every detected text indicator now comes with contextual, **human-reviewed** remediation guidance explaining what to investigate, suggested corrective actions, and how to verify the fix. Both the GitHub Pages browser scanner and the local Streamlit engine include remediation details in their downloadable JSON reports. Advice is not automatic sanitization or a security verdict.

The **synthetic.pdf** label in the original walkthrough was a fictional example stored as JavaScript findings, **not a scanned file**. The dashboard now provides **Download test PDF** to generate a real, harmless one-page PDF test fixture locally. Download it, select it under **Analyze your own PDF**, and run **Analyze PDF** to test the live engine. The fixture includes an instruction-like phrase and tiny text, so these two heuristic types should be detectable. Off-page text may be omitted by some PDF text extractors; outputs can differ by engine. The fictional walkthrough remains clearly labeled as synthetic.

Relevant guidance: [OWASP LLM01:2025 Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) and the [OWASP Prompt Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html). A string-matching scanner cannot prevent indirect prompt injection; effective protections include trust boundaries, restricted tool privileges, authorization checks, and human review.

The GitHub Pages assets are mirrored in `/` and `/docs` to support either GitHub Pages branch folder configuration.

## Trust Boundary Lab — v0.1 (research prototype)

The repository also includes a [browser-only decision / benchmark dashboard](https://gcasaldi.github.io/GHOSTINK/guard-lab.html) (source: `docs/guard-lab.html`, `docs/guard-core.js`; mirrored in root). It compares a deliberately weak keyword-based filter with a **deterministic allowlist-based tool-action policy** using a small **hand-authored 14-scenario demonstration**. Every simulated action is either allowed or denied; no LLM, file change, email, web request, or autonomous agent executes. The dashboard renders per-scenario decisions, a paired comparison, and downloadable JSON evidence with an unsigned SHA-256 integrity fingerprint.

**Security limitations:** the implementation cannot authenticate source provenance or approval fields and intentionally includes a **forged trusted-origin case that bypasses the policy**. In a real deployment, authenticated trusted metadata and tool authorization must be supplied and enforced by the host, not by a client page or LLM. Demo figures are not a real-world attack success rate, don't demonstrate novelty or efficacy, and have not yet been validated against independent benchmarks (AgentDojo/InjecAgent). The project's original PDF heuristics remain unchanged.

Run zero-dependency checks: `node --test tests/guard-core.test.cjs`. Public site link may not show the lab until the feature pull request is approved and deployed.
