# Overleaf Setup Guide — Raksha AI / Aelyrix Research Paper (v0.3)

This folder (`research/overleaf-package/`) contains a **1-click Overleaf-ready package** (`overleaf_upload_v03.zip`) combining the frozen Phase 8 study with `EXP-PI-AUTH-007`, `EXP-PI-AUTH-008`, `EXP-TOK-001`, and `EXP-ENG-001`.

## Step 1: Upload to Overleaf (2 minutes)
1. Open https://www.overleaf.com/project
2. Click **New Project → Upload Project**
3. Select `research/overleaf-package/overleaf_upload_v03.zip`
4. Wait for Overleaf to extract `main.tex`, `references.bib`, `FORMAT_GUIDE.md`, and `data/*.csv`.

## Step 2: Compile Settings
- **Default (`main.tex` — ASCII-safe, compiles immediately):**
  - Menu → Compiler: **`pdfLaTeX`**
  - Main document: **`main.tex`**
  - Click **Recompile** → downloads clean PDF!
- **Optional (if adding raw Devanagari Marathi/Hindi script blocks):**
  - Menu → Compiler: **`XeLaTeX`**
  - Uncomment the `fontspec` / `Noto Sans Devanagari` lines documented in `FORMAT_GUIDE.md`.

## Step 3: Verify Before Any Submission
- Check every table, margin, column break, and citation number (no `[?]` unresolved refs!).
- Confirm **no personal identifying details** remain if submitting to a double-blind workshop (`\documentclass[sigconf,anonymous,review]{acmart}`).
- Re-verify all cited DOIs/arXiv IDs against publisher pages before submission.
- Keep the **AI-assistance disclosure** truthful and aligned with the target venue's policy (e.g., ACM, IEEE, NeurIPS, arXiv).
- **Important:** Always perform a full human author read-through prior to Zenodo upload, arXiv deposit, or workshop submission.
