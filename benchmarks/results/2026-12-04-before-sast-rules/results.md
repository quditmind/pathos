### owasp-java

Source: https://github.com/OWASP-Benchmark/BenchmarkJava/archive/c6717ea295433deba1b20bb3127614833d005462.tar.gz (expectedresults-1.2.csv). Licence: GPL-2.0. 2740 labelled cases (1415 positive, 1325 negative); match rule: a finding in the test case's file with the test case's CWE (OWASP Benchmark rule).

| Tool | Version | Status | Time (s) | Findings | Unrelated | TP | FP | FN | TN | Precision | Recall (TPR) | FPR | F1 | Score (TPR−FPR) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| opengrep | 2.0.0 | succeeded | 3.8 | 449 | 2 | 241 | 206 | 1174 | 1119 | 53.9% | 17.0% | 15.6% | 25.9% | +1.5 |
| semgrep-ce | 1.172.0 | succeeded | 13.1 | 449 | 2 | 241 | 206 | 1174 | 1119 | 53.9% | 17.0% | 15.6% | 25.9% | +1.5 |
| bearer | 2.1.3 | succeeded | 55.6 | 2194 | 17 | 980 | 382 | 435 | 943 | 72.0% | 69.3% | 28.8% | 70.6% | +40.4 |
| **Governed Code combined (merged by fingerprint)** | — | succeeded | 72.5 | 3092 | 21 | 1033 | 434 | 382 | 891 | 70.4% | 73.0% | 32.8% | 71.7% | +40.2 |

Mean over the categories with positive and negative cases (the OWASP Benchmark scorecard's summary; each category weighs the same):

| Tool | Categories | Mean TPR | Mean FPR | Mean score |
|---|---:|---:|---:|---:|
| opengrep | 11 | 8.1% | 8.1% | +0.0 |
| semgrep-ce | 11 | 8.1% | 8.1% | +0.0 |
| bearer | 11 | 70.0% | 32.0% | +38.1 |
| combined | 11 | 71.8% | 34.0% | +37.8 |

Any finding in the test case's file, whatever its CWE (for comparison; not the OWASP rule):

| Tool | TP | FP | Recall (TPR) | FPR | Score |
|---|---:|---:|---:|---:|---:|
| opengrep | 241 | 206 | 17.0% | 15.6% | +1.5 |
| semgrep-ce | 241 | 206 | 17.0% | 15.6% | +1.5 |
| bearer | 1060 | 722 | 74.9% | 54.5% | +20.4 |
| combined | 1113 | 774 | 78.7% | 58.4% | +20.2 |

Per category, recall (TPR) / false positive rate:

| Category | Positive | Negative | opengrep | semgrep-ce | bearer | combined |
|---|---:|---:|---|---|---|---|
| cmdi | 126 | 125 | 0.0% / 0.0% | 0.0% / 0.0% | 47.6% / 32.8% | 47.6% / 32.8% |
| crypto | 130 | 116 | 0.0% / 0.0% | 0.0% / 0.0% | 100.0% / 23.3% | 100.0% / 23.3% |
| hash | 129 | 107 | 0.0% / 0.0% | 0.0% / 0.0% | 69.0% / 0.0% | 69.0% / 0.0% |
| ldapi | 27 | 32 | 0.0% / 0.0% | 0.0% / 0.0% | 55.6% / 37.5% | 55.6% / 37.5% |
| pathtraver | 133 | 135 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| securecookie | 36 | 31 | 0.0% / 0.0% | 0.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% |
| sqli | 272 | 232 | 88.6% / 88.8% | 88.6% / 88.8% | 78.7% / 73.7% | 98.2% / 96.1% |
| trustbound | 83 | 43 | 0.0% / 0.0% | 0.0% / 0.0% | 94.0% / 90.7% | 94.0% / 90.7% |
| weakrand | 218 | 275 | 0.0% / 0.0% | 0.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% |
| xpathi | 15 | 20 | 0.0% / 0.0% | 0.0% / 0.0% | 73.3% / 55.0% | 73.3% / 55.0% |
| xss | 246 | 209 | 0.0% / 0.0% | 0.0% / 0.0% | 52.4% / 38.8% | 52.4% / 38.8% |

### owasp-python

Source: https://github.com/OWASP-Benchmark/BenchmarkPython/archive/f1291485808b66e20ddb6b01b10dc71b3df8c8ba.tar.gz (expectedresults-0.1.csv). Licence: GPL-3.0. 1230 labelled cases (452 positive, 778 negative); match rule: a finding in the test case's file with the test case's CWE (OWASP Benchmark rule).

| Tool | Version | Status | Time (s) | Findings | Unrelated | TP | FP | FN | TN | Precision | Recall (TPR) | FPR | F1 | Score (TPR−FPR) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| opengrep | 2.0.0 | succeeded | 5.6 | 184 | 0 | 101 | 30 | 351 | 748 | 77.1% | 22.4% | 3.9% | 34.6% | +18.5 |
| semgrep-ce | 1.172.0 | succeeded | 23.4 | 184 | 0 | 101 | 30 | 351 | 748 | 77.1% | 22.4% | 3.9% | 34.6% | +18.5 |
| bearer | 2.1.3 | succeeded | 77.4 | 314 | 3 | 84 | 7 | 368 | 771 | 92.3% | 18.6% | 0.9% | 30.9% | +17.7 |
| bandit | 1.9.4 | succeeded | 8.1 | 536 | 3 | 108 | 25 | 344 | 753 | 81.2% | 23.9% | 3.2% | 36.9% | +20.7 |
| ruff | 0.17.5 | succeeded | 0.0 | 348 | 2 | 85 | 14 | 367 | 764 | 85.9% | 18.8% | 1.8% | 30.9% | +17.0 |
| **Governed Code combined (merged by fingerprint)** | — | succeeded | 114.6 | 1566 | 8 | 184 | 30 | 268 | 748 | 86.0% | 40.7% | 3.9% | 55.3% | +36.9 |

Mean over the categories with positive and negative cases (the OWASP Benchmark scorecard's summary; each category weighs the same):

| Tool | Categories | Mean TPR | Mean FPR | Mean score |
|---|---:|---:|---:|---:|
| opengrep | 14 | 25.3% | 16.7% | +8.6 |
| semgrep-ce | 14 | 25.3% | 16.7% | +8.6 |
| bearer | 14 | 12.3% | 1.4% | +10.9 |
| bandit | 14 | 25.0% | 15.7% | +9.3 |
| ruff | 14 | 23.3% | 8.5% | +14.8 |
| combined | 14 | 34.1% | 16.7% | +17.5 |

Any finding in the test case's file, whatever its CWE (for comparison; not the OWASP rule):

| Tool | TP | FP | Recall (TPR) | FPR | Score |
|---|---:|---:|---:|---:|---:|
| opengrep | 121 | 63 | 26.8% | 8.1% | +18.7 |
| semgrep-ce | 121 | 63 | 26.8% | 8.1% | +18.7 |
| bearer | 198 | 98 | 43.8% | 12.6% | +31.2 |
| bandit | 224 | 128 | 49.6% | 16.4% | +33.1 |
| ruff | 201 | 117 | 44.5% | 15.0% | +29.4 |
| combined | 260 | 192 | 57.5% | 24.7% | +32.8 |

Per category, recall (TPR) / false positive rate:

| Category | Positive | Negative | opengrep | semgrep-ce | bearer | bandit | ruff | combined |
|---|---:|---:|---|---|---|---|---|---|
| cmdi | 13 | 7 | 53.8% / 100.0% | 53.8% / 100.0% | 0.0% / 0.0% | 100.0% / 100.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| codeinj | 20 | 33 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| deserialization | 18 | 36 | 100.0% / 33.3% | 100.0% / 33.3% | 72.2% / 19.4% | 72.2% / 19.4% | 72.2% / 19.4% | 100.0% / 33.3% |
| hash | 71 | 80 | 100.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 100.0% / 0.0% |
| ldapi | 16 | 13 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| pathtraver | 65 | 103 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| redirect | 13 | 21 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| securecookie | 24 | 15 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| sqli | 5 | 11 | 100.0% / 100.0% | 100.0% / 100.0% | 0.0% / 0.0% | 100.0% / 100.0% | 100.0% / 0.0% | 100.0% / 100.0% |
| trustbound | 18 | 19 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| weakrand | 99 | 227 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 77.8% / 0.0% | 54.5% / 0.0% | 77.8% / 0.0% |
| xpathi | 51 | 135 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| xss | 31 | 58 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| xxe | 8 | 20 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |

