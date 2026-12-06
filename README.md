# Aegis-FS — Kernel-Native Forensic Artifact Interception (Research PoC)

**Author:** opsecblueberry  
**License:** GPL-3.0

## Overview

Most naive anti-forensic approaches rely on post-execution cleanup (deleting `.pf` files, clearing `Amcache.hve`, or wiping the USN Journal). From a DFIR perspective, destructive cleanup is trivial to detect: missing or truncated logs are high-confidence indicators of tampering on their own.

**Aegis-FS** is a Windows Kernel research Proof-of-Concept exploring **pre-recording artifact interception** using documented Ring-0 filter frameworks (`FltMgr.sys`, `CmRegisterCallbackEx`, and `ObRegisterCallbacks`) rather than noisy post-execution deletion or unsupported SSDT/inline kernel hooks.

---

## Architecture & Kernel Mechanisms

* **Prefetch Interception (`IRP_MJ_CREATE` via `FltMgr`):**  
  Intercepts targeted `IRP_MJ_CREATE` requests directed at `.pf` artifact paths and denies creation (`STATUS_ACCESS_DENIED`) for specific targets while leaving normal OS Prefetch activity intact.

* **USN Journal Filtering (`IRP_MJ_FILE_SYSTEM_CONTROL`):**  
  Hooks `FSCTL` queries against `$UsnJrnl:$J` to filter targeted file records on-the-fly when user-mode tools query the journal through the live filesystem stack.  
  *Limitation:* this only affects **live** `FSCTL`-based queries; raw volume/partition acquisition or direct raw NTFS parsing (e.g., offline disk imaging or FTK Imager reading raw sectors/MFT directly) bypasses `FltMgr` and exposes the underlying on-disk records.

* **Registry / Amcache Interception (`CmRegisterCallbackEx`):**  
  Uses `RegNtPostEnumerateKey` callbacks to dynamically filter targeted registry subkeys (such as `Amcache` entries) during enumeration without modifying or deleting the underlying hive on disk.

* **Handle Access Stripping (`ObRegisterCallbacks`):**  
  Dynamically strips `PROCESS_VM_READ` and `PROCESS_VM_WRITE` rights during handle creation/duplication for protected target processes without relying on PatchGuard-incompatible hooks.

---

## Defensive & Detection Perspective

Understanding how Ring-0 filter frameworks can be abused is essential for building resilient DFIR detection. Although this approach avoids destructive log wiping, it still leaves verifiable kernel-level indicators in physical RAM (e.g., registered minifilter instances in `FLTMGR!FltGlobals`, callback arrays in `CmCallbackListHead` / `ObType->CallbackList`, and driver load/unload traces in `PsLoadedModuleList`, `PiDDBCacheTable`, and `MmUnloadedDrivers`).

---

## Disclaimer

This repository is published strictly for **Windows Internals and DFIR research**.
- No pre-compiled binaries are provided.
- No Driver Signature Enforcement (DSE) bypasses or loading instructions are included.
- Use only in isolated, authorized lab environments (e.g., test-signing VMs).
