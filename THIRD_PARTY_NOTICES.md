# Third-Party Open-Source Notices & Attribution

This academic project (**AI-Based Network Intrusion Detection System**) builds upon and substantially extends permissive MIT-licensed open-source foundations, alongside publicly available intrusion detection research datasets. Full attribution and license notices are preserved below.

---

## 1. Primary Machine Learning & Detection Pipeline Foundation: `NIDS-ML`

- **Repository**: https://github.com/Priyanshu-Ku/NIDS-ML
- **Original Author**: Priyanshu Kumar (Copyright (c) 2025)
- **License**: MIT License
- **How Used & Customized**:
  - Adapted configuration concepts (`config.py`), dataset cleaning/scaling/encoding pipeline concepts (`data_preprocessing.py`), and multi-model evaluation structure (`model_training.py`).
  - Completed the unfinished real-time feature vector construction and intrusion persistence logic in `realtime_detection.py`, added strict pre-split preprocessing to prevent data leakage, added Isolation Forest unsupervised anomaly detection, and replaced the Streamlit prototype with a full Flask + Bootstrap 5 + Plotly SOC web application.

```text
MIT License
Copyright (c) 2025 Priyanshu Kumar

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
```

---

## 2. Packet Parsing, Behavioral Sliding-Window Rules & SQLite Foundation: `ARGUS`

- **Repository**: https://github.com/jalibsyeed/ARGUS
- **Original Author**: Jalib Syed (Copyright (c) 2026)
- **License**: MIT License
- **How Used & Customized**:
  - Adapted Scapy packet parsing (`sniffer/packet_parser.py`), sliding-window TCP SYN port-scan and SYN-flood tracking (`detection/port_scan.py`, `detection/syn_flood.py`), and SQLite alert storage concepts (`database/db_manager.py`).
  - Upgraded SQLite persistence to thread-safe WAL mode with comprehensive tables (`alerts`, `packet_logs`, `model_runs`, `detection_runs`), replaced Linux-only `journalctl` SSH log scraping with cross-platform network-flow brute-force detection compatible with Windows 11 + Npcap, added DDoS multi-source pattern detection, Suspicious TCP Flag scan detection, live 20-feature flow aggregation, and interactive Start/Stop monitoring controls.

```text
MIT License
Copyright (c) 2026 Jalib Syed

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
```

---

## 3. Public Benchmark Datasets Referenced / Supported

1. **NSL-KDD Dataset** — Canadian Institute for Cybersecurity (University of New Brunswick).
   - Reference: Tavallaee, M., Bagheri, E., Lu, W., & Ghorbani, A. A. (2009). *A Detailed Analysis of the KDD CUP 99 Data Set*. IEEE CISDA.
   - Publicly available for academic research and educational use.
2. **CIC-IDS2017 Flow Feature Schema** — Canadian Institute for Cybersecurity (UNB).
   - Reference: Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. ICISSP.
3. **UNSW-NB15 Dataset Schema** — Cyber Range Lab of UNSW Canberra.
   - Supported via automatic column schema detection in `src/ml/preprocessor.py`.
