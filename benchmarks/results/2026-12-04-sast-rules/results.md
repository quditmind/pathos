### owasp-java

Source: https://github.com/OWASP-Benchmark/BenchmarkJava/archive/c6717ea295433deba1b20bb3127614833d005462.tar.gz (expectedresults-1.2.csv). Licence: GPL-2.0. 2740 labelled cases (1415 positive, 1325 negative); match rule: a finding in the test case's file with the test case's CWE (OWASP Benchmark rule).

| Tool | Version | Status | Time (s) | Findings | Unrelated | TP | FP | FN | TN | Precision | Recall (TPR) | FPR | F1 | Score (TPR−FPR) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| opengrep | 2.0.0 | succeeded | 11.4 | 2659 | 5 | 1291 | 194 | 124 | 1131 | 86.9% | 91.2% | 14.6% | 89.0% | +76.6 |
| semgrep-ce | 1.172.0 | succeeded | 25.7 | 2969 | 5 | 1259 | 504 | 156 | 821 | 71.4% | 89.0% | 38.0% | 79.2% | +50.9 |
| bearer | 2.1.3 | succeeded | 49.5 | 2194 | 17 | 980 | 382 | 435 | 943 | 72.0% | 69.3% | 28.8% | 70.6% | +40.4 |
| **Governed Code combined (merged by fingerprint)** | — | succeeded | 86.6 | 7822 | 27 | 1312 | 585 | 103 | 740 | 69.2% | 92.7% | 44.1% | 79.2% | +48.6 |

Mean over the categories with positive and negative cases (the OWASP Benchmark scorecard's summary; each category weighs the same):

| Tool | Categories | Mean TPR | Mean FPR | Mean score |
|---|---:|---:|---:|---:|
| opengrep | 11 | 91.0% | 16.4% | +74.6 |
| semgrep-ce | 11 | 89.0% | 40.6% | +48.4 |
| bearer | 11 | 70.0% | 32.0% | +38.1 |
| combined | 11 | 92.5% | 46.9% | +45.6 |

Any finding in the test case's file, whatever its CWE (for comparison; not the OWASP rule):

| Tool | TP | FP | Recall (TPR) | FPR | Score |
|---|---:|---:|---:|---:|---:|
| opengrep | 1291 | 469 | 91.2% | 35.4% | +55.8 |
| semgrep-ce | 1259 | 779 | 89.0% | 58.8% | +30.2 |
| bearer | 1060 | 722 | 74.9% | 54.5% | +20.4 |
| combined | 1312 | 860 | 92.7% | 64.9% | +27.8 |

Per category, recall (TPR) / false positive rate:

| Category | Positive | Negative | opengrep | semgrep-ce | bearer | combined |
|---|---:|---:|---|---|---|---|
| cmdi | 126 | 125 | 91.3% / 24.0% | 87.3% / 63.2% | 47.6% / 32.8% | 91.3% / 63.2% |
| crypto | 130 | 116 | 100.0% / 0.0% | 100.0% / 0.0% | 100.0% / 23.3% | 100.0% / 23.3% |
| hash | 129 | 107 | 69.0% / 0.0% | 69.0% / 0.0% | 69.0% / 0.0% | 69.0% / 0.0% |
| ldapi | 27 | 32 | 88.9% / 21.9% | 85.2% / 56.2% | 55.6% / 37.5% | 88.9% / 56.2% |
| pathtraver | 133 | 135 | 88.7% / 32.6% | 85.0% / 70.4% | 0.0% / 0.0% | 88.7% / 70.4% |
| securecookie | 36 | 31 | 100.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% |
| sqli | 272 | 232 | 93.8% / 25.9% | 90.8% / 65.5% | 78.7% / 73.7% | 97.8% / 81.9% |
| trustbound | 83 | 43 | 86.8% / 46.5% | 83.1% / 69.8% | 94.0% / 90.7% | 98.8% / 97.7% |
| weakrand | 218 | 275 | 100.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% |
| xpathi | 15 | 20 | 93.3% / 15.0% | 93.3% / 65.0% | 73.3% / 55.0% | 93.3% / 65.0% |
| xss | 246 | 209 | 89.4% / 14.3% | 85.4% / 56.0% | 52.4% / 38.8% | 89.4% / 57.9% |

### owasp-python

Source: https://github.com/OWASP-Benchmark/BenchmarkPython/archive/f1291485808b66e20ddb6b01b10dc71b3df8c8ba.tar.gz (expectedresults-0.1.csv). Licence: GPL-3.0. 1230 labelled cases (452 positive, 778 negative); match rule: a finding in the test case's file with the test case's CWE (OWASP Benchmark rule).

| Tool | Version | Status | Time (s) | Findings | Unrelated | TP | FP | FN | TN | Precision | Recall (TPR) | FPR | F1 | Score (TPR−FPR) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| opengrep | 2.0.0 | succeeded | 4.5 | 643 | 0 | 348 | 54 | 104 | 724 | 86.6% | 77.0% | 6.9% | 81.5% | +70.0 |
| semgrep-ce | 1.172.0 | succeeded | 16.6 | 515 | 0 | 326 | 78 | 126 | 700 | 80.7% | 72.1% | 10.0% | 76.2% | +62.1 |
| bearer | 2.1.3 | succeeded | 33.1 | 314 | 3 | 84 | 7 | 368 | 771 | 92.3% | 18.6% | 0.9% | 30.9% | +17.7 |
| bandit | 1.9.4 | succeeded | 4.9 | 536 | 3 | 108 | 25 | 344 | 753 | 81.2% | 23.9% | 3.2% | 36.9% | +20.7 |
| ruff | 0.17.5 | succeeded | 0.0 | 348 | 2 | 85 | 14 | 367 | 764 | 85.9% | 18.8% | 1.8% | 30.9% | +17.0 |
| **Governed Code combined (merged by fingerprint)** | — | succeeded | 59.1 | 2356 | 8 | 359 | 100 | 93 | 678 | 78.2% | 79.4% | 12.8% | 78.8% | +66.6 |

Mean over the categories with positive and negative cases (the OWASP Benchmark scorecard's summary; each category weighs the same):

| Tool | Categories | Mean TPR | Mean FPR | Mean score |
|---|---:|---:|---:|---:|
| opengrep | 14 | 70.9% | 11.6% | +59.4 |
| semgrep-ce | 14 | 63.9% | 14.8% | +49.1 |
| bearer | 14 | 12.3% | 1.4% | +10.9 |
| bandit | 14 | 25.0% | 15.7% | +9.3 |
| ruff | 14 | 23.3% | 8.5% | +14.8 |
| combined | 14 | 77.8% | 29.1% | +48.8 |

Any finding in the test case's file, whatever its CWE (for comparison; not the OWASP rule):

| Tool | TP | FP | Recall (TPR) | FPR | Score |
|---|---:|---:|---:|---:|---:|
| opengrep | 364 | 97 | 80.5% | 12.5% | +68.1 |
| semgrep-ce | 340 | 120 | 75.2% | 15.4% | +59.8 |
| bearer | 198 | 98 | 43.8% | 12.6% | +31.2 |
| bandit | 224 | 128 | 49.6% | 16.4% | +33.1 |
| ruff | 201 | 117 | 44.5% | 15.0% | +29.4 |
| combined | 390 | 267 | 86.3% | 34.3% | +52.0 |

Per category, recall (TPR) / false positive rate:

| Category | Positive | Negative | opengrep | semgrep-ce | bearer | bandit | ruff | combined |
|---|---:|---:|---|---|---|---|---|---|
| cmdi | 13 | 7 | 76.9% / 14.3% | 61.5% / 14.3% | 0.0% / 0.0% | 100.0% / 100.0% | 100.0% / 100.0% | 100.0% / 100.0% |
| codeinj | 20 | 33 | 60.0% / 15.2% | 60.0% / 21.2% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 60.0% / 21.2% |
| deserialization | 18 | 36 | 61.1% / 8.3% | 55.6% / 11.1% | 72.2% / 19.4% | 72.2% / 19.4% | 72.2% / 19.4% | 94.4% / 25.0% |
| hash | 71 | 80 | 100.0% / 0.0% | 100.0% / 0.0% | 100.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 100.0% / 0.0% |
| ldapi | 16 | 13 | 75.0% / 7.7% | 68.8% / 15.4% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 75.0% / 15.4% |
| pathtraver | 65 | 103 | 64.6% / 14.6% | 53.8% / 22.3% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 64.6% / 22.3% |
| redirect | 13 | 21 | 76.9% / 23.8% | 69.2% / 28.6% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 76.9% / 28.6% |
| securecookie | 24 | 15 | 100.0% / 0.0% | 100.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 100.0% / 0.0% |
| sqli | 5 | 11 | 60.0% / 0.0% | 40.0% / 0.0% | 0.0% / 0.0% | 100.0% / 100.0% | 100.0% / 0.0% | 100.0% / 100.0% |
| trustbound | 18 | 19 | 55.6% / 42.1% | 44.4% / 47.4% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 55.6% / 47.4% |
| weakrand | 99 | 227 | 100.0% / 0.0% | 100.0% / 0.0% | 0.0% / 0.0% | 77.8% / 0.0% | 54.5% / 0.0% | 100.0% / 0.0% |
| xpathi | 51 | 135 | 39.2% / 3.7% | 37.2% / 8.2% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 39.2% / 8.2% |
| xss | 31 | 58 | 61.3% / 12.1% | 41.9% / 19.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 61.3% / 19.0% |
| xxe | 8 | 20 | 62.5% / 20.0% | 62.5% / 20.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 62.5% / 20.0% |

