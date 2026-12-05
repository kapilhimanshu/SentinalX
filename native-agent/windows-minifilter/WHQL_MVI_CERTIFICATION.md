# SentinalX — Windows Minifilter, WHQL & Microsoft MVI Certification Guide

## 1. Prerequisites (Start in Month 5 — Long Lead-Time Approvals)
1. **EV Code Signing Certificate**: Purchase an Organization/EV Hardware Token or Cloud HSM Code Signing Certificate (DigiCert / Sectigo / GlobalSign).
2. **Microsoft Partner Center (Hardware Program)**: Register your company with your EV certificate to unlock **WHQL / Attestation Driver Signing**.
3. **Request Official Minifilter Altitude**: Submit a free Altitude request to Microsoft for `FSFilter Activity Monitor` (placeholder `328910` in `SentinalXFilter.inf`).
4. **Apply for Microsoft Virus Initiative (MVI)**:
   - Grants **ELAM** (Early Launch Anti-Malware) signing, **PPL** (`Antimalware-Light` Protected Process Light), **ETW-Ti** access, and **Windows Security Center (WSC)** native AV registration.
   - Requires passing **AV-TEST** / **AV-Comparatives** / **SE Labs** certification (or initial MVI partner track).

## 2. Building the Driver (Windows 11 WDK + Visual Studio 2022)
- `driver/sentinalx_minifilter.c` — File-system Minifilter (`FltRegisterFilter`) with tamper protection, BSOD-safe `__try/__except` pre-write entropy sampling, and `SafeBypass` anti-bootloop switch.
- `driver/sentinalx_wfp.c` — Windows Filtering Platform (`FwpsCalloutRegister1`) sub-second host network isolation.
- `usermode/etw_ti_consumer.cpp` — User-mode `\SentinalXFilterPort` + ETW-Ti (`Microsoft-Windows-Threat-Intelligence`) bridge.

## 3. Anti-BSOD Engineering & Staged Ring Rollout
Never push unvalidated channel or driver updates globally at once:
1. Run **Driver Verifier** (`verifier /standard /driver SentinalXFilter.sys`) + **Windows HLK** + 48-hour filesystem/fuzzing soak in isolated VMs.
2. Deploy through **SentinalX Staged Rings** (live in Control Plane `/api/enterprise/rings` and UI **Future Lab**):
   - **Ring 0 (CANARY — 1%)**: Internal lab devices; auto-halts immediately if error/crash rate exceeds `0.1%`.
   - **Ring 1 (EARLY ADOPTERS — 5%)**: Opt-in pilot fleet with mandatory 24-hour soak window.
   - **Ring 2 (GA — 94%)**: Broad fleet rollout only after Ring 0 + Ring 1 pass green.
3. Every policy/signature update is **Ed25519 cryptographically signed** and supports **1-click Emergency Halt & Instant Rollback**.
