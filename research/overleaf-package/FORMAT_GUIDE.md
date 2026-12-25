# Research Paper Formatting Guide (IEEE / ACM / arXiv / LNCS)

The default `main.tex` uses standard **`twocolumn` LaTeX (`article`)** with only built-in packages (`booktabs`, `amsmath`, `hyperref`, `geometry`, `microtype`, `cite`/`natbib`) so it compiles on **every** Overleaf plan and TeX Live setup without missing class files.

## Switching to Official Venue Formats

### 1. arXiv Preprint (`cs.CR` / `cs.CL`)
- Use `main.tex` as-is (or switch `twocolumn` to single-column `\documentclass[11pt,a4paper]{article}` for easier reading).
- Ensure **no** external URLs fetch images during compile and upload `main.tex` + `references.bib` + `data/*.csv` (or `.bbl` generated from Overleaf's *Logs and output files → Other logs and files*).

### 2. IEEE Conference / Workshop (`IEEEtran` — e.g., IEEE S&P Workshops, EuroS&PW)
Replace lines 1–6 of `main.tex` with:
```latex
\documentclass[conference]{IEEEtran}
\usepackage{cite}
\usepackage{amsmath,amssymb}
\usepackage{booktabs}
\usepackage{hyperref}
\usepackage{microtype}
```
And replace `\author{...}` with `\IEEEauthorblockN{...}` / `\IEEEauthorblockA{...}` and `\bibliographystyle{IEEEtran}`.

### 3. ACM SIGCONF / AISec Workshop (`acmart`)
Replace the preamble with:
```latex
% Double-blind review submission:
\documentclass[sigconf,anonymous,review]{acmart}
% Camera-ready after acceptance:
% \documentclass[sigconf]{acmart}
```
Move `\begin{abstract}...\end{abstract}` **before** `\maketitle`, remove `geometry`, use `\bibliographystyle{ACM-Reference-Format}`, and include CCS concepts + keywords.

### 4. Springer LNCS (`llncs` — e.g., ESORICS Workshops / Indocrypt)
Use `\documentclass[runningheads]{llncs}` with Overleaf's built-in LNCS template, `\institute{...}`, and `\bibliographystyle{splncs04}`.

## Devanagari (Marathi / Hindi) Script Support in LaTeX
If you want raw Marathi/Hindi examples rendered inside tables instead of Romanized/transliterated text:
1. Switch Overleaf compiler to **`XeLaTeX`**.
2. Add:
```latex
\usepackage{fontspec}
\newfontfamily\devanagarifont[Script=Devanagari]{Noto Sans Devanagari}
```
3. Wrap Devanagari phrases with `{\devanagarifont तात्काळ! तुमचे बँक खाते बंद होईल.}`.

## Venue Pre-Submission Checklist
- [ ] Page limit checked against current year's Call for Papers (CFP)
- [ ] Anonymized author/repo URLs (if double-blind)
- [ ] All tables fit cleanly inside single/double column margins (zero `Overfull \hbox` warnings)
- [ ] Zero unresolved citations (`[?]`) or undefined references (`??`)
- [ ] Exact statistical CIs, exact paired tests, multiple-testing correction, and negative results reported
- [ ] AI-assistance disclosure included per venue rules
- [ ] Reproducibility artifact hash & license (`Apache-2.0`) stated clearly
