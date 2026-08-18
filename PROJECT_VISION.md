# CTF Resolver

## Project Charter, Target Vision, Architecture, Security Model, and Tool Universe

> Status: design target  
> Primary interface: command-line application  
> Recommended trusted-core language: Rust  
> Initial challenge families: reverse engineering, digital forensics, and steganography  
> Future-compatible families: web, network, cryptography, binary exploitation, mobile, firmware, OSINT, cloud, hardware, radio, and miscellaneous

---

## 1. Final Target

CTF Resolver will be a secure, extensible, AI-assisted command-line system that investigates authorized Capture the Flag challenge artifacts and targets by orchestrating established security tools, deterministic analyzers, optional AI providers, and isolated execution environments.

The final product should be able to:

1. Accept one or more hostile challenge files, directories, archives, disk images, memory dumps, packet captures, URLs, or explicitly scoped network targets.
2. Preserve original inputs in an immutable, content-addressed artifact store.
3. Detect installed analysis tools and offer to install missing requirements only after showing the user an explicit, verifiable installation plan.
4. Select relevant resolvers based on artifact type, evidence, available capabilities, risk, time, and cost.
5. Execute tools through validated adapters and appropriate sandbox boundaries.
6. Use AI as an optional analyst and planner, never as an unrestricted shell operator or security authority.
7. Correlate observations into an evidence graph and rank flag candidates with transparent confidence and provenance.
8. Record every attempted step, including successes, failures, timeouts, skipped operations, policy denials, costs, derived files, and reasons for subsequent decisions.
9. Produce jury-ready Markdown and JSON reports plus reproducible replay instructions.
10. Resume interrupted investigations without needlessly repeating completed work.
11. Add new challenge categories, tools, providers, workflows, and report formats without redesigning the core.

The system is intended for legal, authorized CTF and laboratory use. It must not silently widen a target scope, attack unrelated systems, expose private challenge material, or execute untrusted content on the host.

---

## 2. Vision

Our vision is to build a dependable CTF investigation partner rather than a fragile “automatic flag finder.”

Many CTF challenges are solved through chains of small discoveries:

```text
PNG metadata
  -> password clue
  -> appended archive
  -> extracted executable
  -> decompiled comparison routine
  -> decoded flag
```

Most existing tools solve one step well. CTF Resolver should connect those tools, preserve the reasoning between steps, and explain the entire investigation afterward.

The core philosophy is:

> The model proposes. Policy authorizes. An isolated worker executes. Deterministic evidence verifies. The journal records.

The system should remain useful without AI. Deterministic triage, artifact extraction, flag scanning, evidence storage, replay, and reporting must work in `--no-ai` and offline modes.

---

## 3. Success Criteria

The project is successful when it can:

- Analyze common reversing, forensic, and steganographic challenge artifacts safely.
- Discover a correct flag or produce a useful, prioritized investigation state when full automation is impossible.
- Explain precisely how each conclusion was reached.
- Reproduce successful steps using artifact hashes and recorded tool versions.
- Preserve failed approaches because they may matter during judging or later analysis.
- Prevent a malicious file, archive, webpage, plugin, or prompt injection from gaining authority over the host.
- Prevent accidental uploads of private challenge files to public analysis services.
- Enforce cost, time, storage, process, request, and token budgets.
- Operate across Windows, Linux, and macOS, with platform-specific capability detection.
- Allow third parties to add resolvers without placing third-party code in the trusted core.

---

## 4. Non-Goals

CTF Resolver is not:

- A guarantee that every challenge will be solved.
- A replacement for human reasoning or manual debugging.
- A general-purpose autonomous attack platform.
- Permission to scan or attack systems outside an explicitly authorized scope.
- A malware execution environment on the user’s normal workstation.
- A reason to upload confidential or competition-restricted material to third parties.
- A package that silently installs hundreds of tools during `pip`, Cargo, or system package installation.
- A single monolithic script containing hardcoded logic for every challenge.

---

## 5. Product Principles

### 5.1 Secure by default

- Static analysis first.
- Network disabled by default.
- Dynamic execution requires a suitable disposable VM or microVM.
- Cloud artifact upload disabled by default.
- Unknown AI price blocks unattended cloud calls.
- Unverified plugins and tools receive no implicit trust.

### 5.2 Evidence before claims

AI conclusions begin as hypotheses. Deterministic tool output or independently reproducible analysis promotes them to confirmed findings.

### 5.3 Explicit authority

The user approves installation, dynamic execution, network scope, expensive brute force, and cloud uploads. A model, artifact, webpage, or plugin cannot grant itself permission.

### 5.4 Composable features

New functionality should normally be added as one of:

- Resolver
- Typed action
- Declarative workflow
- Tool adapter
- AI provider adapter
- Sandbox backend
- Policy
- Artifact parser
- Model-catalog source
- Reporter
- Plugin

### 5.5 Reproducibility

Every material result should identify its input hash, tool and version, arguments, isolation policy, output, time, and parent evidence.

---

## 6. Recommended Technical Direction

### 6.1 Trusted core

Use Rust for:

- CLI and configuration
- Policy enforcement
- Artifact storage
- Evidence graph and event journal
- Workflow orchestration
- Tool discovery and validated process launching
- Sandboxing backends
- Provider routing
- Model catalog and cost accounting
- Report generation

Rust is preferred because this trusted component handles adversarial input and benefits from memory safety, strong types, predictable deployment, and precise process and filesystem control.

Go is the strongest alternative. Python remains valuable for experimental resolvers and integrations. Third-party Python, JavaScript, Java, Go, C, and C++ components should normally run out of process and inside an appropriate sandbox.

### 6.2 Language-neutral extensions

Plugins communicate through a versioned JSON Lines or WASI component protocol. Do not load untrusted native libraries into the core process.

```json
{
  "protocol": "ctf-resolver/1",
  "action": "analyze",
  "artifact_id": "sha256:...",
  "mount": "/input/artifact",
  "limits": {
    "timeout_seconds": 60,
    "memory_mb": 512,
    "network": "none"
  }
}
```

### 6.3 Suggested repository layout

```text
ctf-resolver/
├── Cargo.toml
├── Cargo.lock
├── requirements.txt
├── requirements-dev.txt
├── tools.yaml
├── tools.lock.yaml
├── data/
│   ├── models.seed.json
│   └── models.schema.json
├── crates/
│   ├── cli/
│   ├── core/
│   ├── policy/
│   ├── artifacts/
│   ├── evidence/
│   ├── workflows/
│   ├── providers/
│   ├── model-catalog/
│   ├── tool-registry/
│   ├── sandbox/
│   └── reporting/
├── plugins/
│   ├── sdk/
│   └── examples/
├── workflows/
├── policies/
├── sandbox-images/
├── test-corpus/
└── docs/
```

`requirements.txt` covers optional Python plugins and helpers. `Cargo.toml` and `Cargo.lock` define the main application. External executables belong in `tools.yaml` and `tools.lock.yaml`, not in Python requirements.

---

## 7. Core Architecture

```text
CLI / Trusted Control Plane
│
├── Configuration and policy engine
├── Dependency and capability registry
├── Artifact store
├── Event journal
├── Evidence graph
├── Workflow planner
├── AI provider router
├── Model and price catalog
├── Cost and resource ledger
└── Report generator
        │
        └── Sandbox broker
            ├── Static rootless worker
            ├── Restricted parser/renderer worker
            ├── Network-scoped web worker
            ├── Disposable dynamic-analysis VM
            └── Sandboxed third-party plugin
```

### 7.1 Artifact store

- Stream ingestion and SHA-256 hashing.
- Immutable originals.
- Internal IDs instead of user-controlled pathnames.
- Parent-child provenance for extracted or transformed artifacts.
- Read-only mounts into workers.
- Quotas and retention policies.
- Optional encryption at rest.

### 7.2 Event journal

The append-only journal is the source of truth. Events include:

- `run_started`
- `artifact_ingested`
- `resolver_selected`
- `action_proposed`
- `action_authorized`
- `tool_started`
- `tool_finished`
- `artifact_derived`
- `finding_created`
- `hypothesis_created`
- `candidate_created`
- `budget_updated`
- `action_failed`
- `action_skipped`
- `policy_denied`
- `user_decision`
- `run_completed`

### 7.3 Evidence graph

Core evidence types:

- Artifact
- Observation
- Finding
- Hypothesis
- Conclusion
- Flag candidate
- Credential
- Endpoint
- Encoding
- Symbol
- Timeline event
- Indicator
- Failure
- Recommendation

Suggested states:

- `observed`
- `inferred`
- `candidate`
- `confirmed`
- `disproved`
- `inconclusive`

### 7.4 Actions and workflows

Actions are narrow validated operations, such as `extract_strings`, `inspect_metadata`, `render_pdf`, `scan_ports`, or `decompile_function`.

Workflows compose actions:

```yaml
id: png-triage
version: 1
when:
  mime: image/png
steps:
  - action: validate_png
  - action: extract_metadata
  - action: inspect_appended_data
  - action: generate_bitplanes
  - action: scan_flag_candidates
```

Resolvers advertise capabilities:

```json
{
  "resolver": "png.steganography",
  "version": "1.0.0",
  "accepts": ["image/png"],
  "requires": ["exiftool", "zsteg"],
  "produces": ["metadata", "embedded_file", "flag_candidate"],
  "risk": "static",
  "network": "none",
  "cost": "low"
}
```

### 7.5 Vulnerability and CVE intelligence engine

CTF Resolver should maintain a continuously refreshed, locally searchable vulnerability knowledge base. It should be capable of indexing the complete public CVE corpus, newly published and modified records, vendor advisories, affected product/version ranges, exploit references, safe detection templates, and CTF-specific usage signals.

This must not be a fixed list embedded in source code. New vulnerabilities appear continuously, older records are modified or rejected, and CTF authors frequently reuse both classic and newly disclosed bugs.

The engine should:

1. Extract products, packages, versions, commits, banners, protocols, operating-system details, libraries, and build metadata from challenge evidence.
2. Normalize them into CPE, Package URL (purl), ecosystem package, commit, or vendor/product candidates.
3. Query an offline indexed catalog first.
4. Refresh authoritative sources incrementally when network policy permits.
5. Correlate the evidence with affected and fixed version ranges.
6. Rank candidate vulnerabilities using separate confidence, severity, exploitability, freshness, and CTF-relevance scores.
7. Locate available safe checks, Nuclei templates, Metasploit modules, SearchSploit entries, public proof-of-concept references, patches, and vulnerable-code diffs.
8. Prefer passive fingerprinting and non-destructive validation.
9. Run any active validation or proof of concept only inside the correct sandbox and against an explicitly scoped CTF target.
10. Record why a CVE matched, what evidence supports it, which source supplied each field, and whether validation succeeded.

Suggested local data layout:

```text
~/.ctf-resolver/vulnerabilities/
├── catalog.sqlite
├── sources.json
├── sync-state.json
├── curated-ctf.json
├── templates/
└── untrusted-pocs/
```

The catalog should store:

- CVE, GHSA, OSV, vendor, CERT, Exploit-DB, Metasploit, and template identifiers
- Published, modified, rejected, and withdrawn status
- CVE Record Format version
- Vendor, product, CPE, purl, package ecosystem, version and commit ranges
- CWE, CVSS v2/v3/v4, EPSS, SSVC, and CISA KEV data
- Authentication, privileges, user interaction, attack vector, and impact
- Known exploitation, public proof-of-concept, exploit maturity, and automation availability
- Vendor advisory, patch, vulnerable commit, fixed commit, and source-code diff
- Safe probe and active validation availability
- Applicable architecture, operating system, protocol, and service
- Source URL, retrieval time, content hash, license, and trust level
- CTF appearances, challenge/writeup references, first/last observed date, and CTF-relevance score

Severity and CTF relevance must remain distinct. A low-severity information disclosure or path traversal may be central to a CTF, while a critical enterprise vulnerability may be irrelevant to the challenge.

Suggested commands:

```text
ctf-resolver vulns sync
ctf-resolver vulns status
ctf-resolver vulns search <query>
ctf-resolver vulns show <CVE-or-advisory-id>
ctf-resolver vulns match <artifact-or-run-id>
ctf-resolver vulns recent --days 30
ctf-resolver vulns ctf-popular
ctf-resolver vulns verify <CVE-id> --run <run-id>
```

The matching pipeline should resemble:

```text
Observed evidence
  -> product/version/package/commit fingerprint
  -> normalized CPE/purl candidates
  -> affected-range correlation
  -> CVE candidates
  -> CTF relevance and exploitability ranking
  -> passive or safe validation
  -> explicitly authorized active validation
  -> confirmed/disproved/inconclusive finding
```

Proof-of-concept code, exploit modules, detection templates, and community writeups are untrusted inputs. They must never execute during catalog synchronization. Code-bearing Nuclei templates require signature/trust validation and an additional policy gate. Unknown GitHub proof-of-concept repositories must be cloned and inspected only in a disposable sandbox, pinned to a commit, hashed, and never compiled or run automatically.

---

## 8. Security Model

### 8.1 Trust boundaries

Treat all of the following as untrusted:

- Challenge files and filenames
- Archives and extracted files
- Decompiled source and strings
- Documents, images, audio, video, HTML, and SVG
- Tool stdout and stderr
- Web content and HTTP headers
- AI responses
- Third-party plugins
- Remote service results
- Community signatures and workflows

Only the trusted core and its signed policy/configuration are allowed to authorize actions.

### 8.2 Archive and parser defenses

Enforce:

- Compressed and expanded byte limits
- File-count and nesting limits
- Compression-ratio limits
- Per-file limits
- Time, CPU, memory, process, and disk quotas
- Path canonicalization
- Path traversal rejection
- Symlink, hard-link, device, FIFO, and socket rejection
- Recursive and duplicate archive detection
- Sandboxed extraction followed by safe re-ingestion

### 8.3 Isolation profiles

| Profile | Purpose | Required boundary |
|---|---|---|
| `safe-static` | Hashing, signatures, simple parsers | Trusted built-in or hardened rootless worker |
| `restricted` | Complex extraction, conversion, and rendering | Rootless container with no network and strict limits |
| `web` | Authorized HTTP/browser investigation | Separate network namespace with explicit scope |
| `hostile` | Running challenge binaries or suspected malware | Disposable VM or microVM, never just a normal host process |
| `offline` | Maximum privacy | No external network; local AI only |

Possible isolation technologies include Docker, Podman, bubblewrap, Firejail, nsjail, Landlock, seccomp, AppArmor, SELinux, Capsicum, pledge/unveil, Windows Sandbox, Windows AppContainer, Hyper-V, WSL2, QEMU/KVM, libvirt, VMware, VirtualBox, Firecracker, Cloud Hypervisor, Kata Containers, gVisor, and DRAKVUF.

Containers are useful but are not a sufficient default boundary for intentionally executing hostile binaries that may target the kernel or container runtime.

### 8.4 Web and network safety

- Deny network by default.
- Require explicit host, domain, CIDR, port, and protocol scope.
- Block loopback, host gateways, link-local, multicast, broadcast, and cloud metadata endpoints unless an isolated lab explicitly requires them.
- Resolve DNS in the worker and pin validated addresses.
- Revalidate every redirect.
- Defend against DNS rebinding and alternate IP representations.
- Ignore inherited proxy settings unless explicitly allowed.
- Cap requests, concurrency, response size, upload size, redirects, and runtime.
- Use disposable cookie jars and browser profiles.
- Store every response and download as a hostile artifact.
- Apply the same scope policy to Nmap, Gobuster, Hydra, browsers, and every other network tool.

### 8.5 Prompt injection

- Artifact text is data, never instruction.
- AI can request only schema-validated actions.
- No arbitrary shell action exists.
- AI cannot install software, reveal secrets, widen scope, change policy, or enable network access.
- Tool output is delimited and labeled by provenance.
- Secrets are excluded from prompts by default.
- Material claims require deterministic verification.

### 8.6 Secrets

- Use environment variables or OS credential stores.
- Never copy provider keys into sandboxes.
- Redact tokens, cookies, passwords, headers, and private paths.
- Prefer stdin or protected temporary files over process arguments.
- Separate challenge-derived credentials from application credentials.
- Encrypt stored secrets and apply retention limits.

---

## 9. Setup and Dependency Management

Installation of the core CLI must not silently install external tools.

On first use, run a mandatory setup wizard:

```text
CTF Resolver is not configured.

Detected:
  ✓ exiftool
  ✓ nmap
  ✗ zsteg
  ✗ binwalk

The following packages and sources are proposed:
  zsteg    RubyGems / official package
  binwalk  official package or repository

Continue? [y/N]
```

If the user rejects the plan, download and setup are cancelled. Safe commands such as `help`, `setup`, `doctor`, `tools`, and `providers` remain available.

Requirements:

- Detect existing executables and versions first.
- Show package source, version, license, checksum/signature, size when known, command, privilege requirements, and selected profile.
- Require explicit confirmation.
- Never silently elevate.
- Prefer official system package managers and official releases.
- Verify direct downloads.
- Never pipe a remote script directly into a shell.
- Install nothing merely because an AI response requested it.
- Validate capabilities after installation.
- Preserve setup logs.
- Support native, WSL2, container, and managed-tool-directory backends.

Suggested commands:

```text
ctf-resolver setup
ctf-resolver setup --profile reversing
ctf-resolver setup --profile forensics,steganography
ctf-resolver doctor
ctf-resolver tools list
ctf-resolver tools verify
ctf-resolver tools update
```

---

## 10. AI Providers and Model Catalog

### 10.1 Provider support

Potential direct or gateway adapters:

- OpenAI
- Anthropic
- Google Gemini / Google AI Studio
- Google Vertex AI
- OpenRouter
- DeepSeek
- Moonshot AI / Kimi
- Mistral AI
- Cohere
- xAI
- Groq
- Together AI
- Fireworks AI
- Cerebras
- SambaNova
- NVIDIA NIM
- Azure OpenAI
- Amazon Bedrock
- Cloudflare Workers AI
- Hugging Face Inference
- Replicate
- SiliconFlow
- Alibaba Cloud Model Studio / Qwen
- Zhipu AI / GLM
- Baidu Qianfan
- Tencent Hunyuan
- Generic OpenAI-compatible endpoint
- Ollama
- llama.cpp
- vLLM
- LocalAI
- LM Studio
- text-generation-inference

Provider and model identifiers must remain configuration, not hardcoded assumptions.

### 10.2 Model catalog

Ship a versioned seed catalog and maintain a refreshable local catalog:

```text
data/models.seed.json
data/models.schema.json
~/.ctf-resolver/models.catalog.json
~/.ctf-resolver/models.overrides.json
```

Record, where available:

- Provider and route
- Canonical model ID and aliases
- Status and deprecation date
- Context, maximum input, and maximum output
- Input, cached-input, cache-write, output, reasoning, image, audio, file, batch, and tool pricing
- Pricing unit and currency
- Tokenizer/counting method
- Text, vision, audio, file, tool-call, and structured-output capabilities
- Published rate limits
- Account-specific observed limits separately
- Geographic availability
- Source URL, retrieval time, effective date, and verification status

Pricing is time-sensitive. The resolver must not guess unknown prices. A stale or unknown price must warn, require confirmation, or block unattended execution according to policy.

Before a request, calculate a worst-case estimate. After a request, prefer provider-reported usage and clearly label calculated cost versus billed cost.

Useful commands:

```text
ctf-resolver models list
ctf-resolver models show <provider>/<model>
ctf-resolver models sync
ctf-resolver models verify
ctf-resolver models compare
ctf-resolver models override
```

### 10.3 AI privacy modes

- `metadata-only`: hashes, types, structured findings, and small approved excerpts
- `selected`: explicitly selected regions or derived text
- `full-artifact`: explicit opt-in for a named provider and artifact
- `offline`: local models only
- `no-ai`: deterministic operation only

Cloud upload must default to disabled.

---

## 11. Reporting and Reproducibility

Every run should produce:

```text
runs/<run-id>/
├── report.md
├── report.json
├── events.jsonl
├── manifest.json
├── artifacts/
└── tool-output/
```

The report must contain:

1. Challenge and input summary
2. Input and derived artifact hashes
3. Environment, platform, sandbox, and tool versions
4. Active policies and authorized scope
5. Resource and AI budgets
6. Executive result
7. Chronological investigation
8. Successful approaches
9. Failed, skipped, denied, and inconclusive approaches
10. Evidence graph and timeline
11. Flag candidates, confidence, and supporting evidence
12. Final conclusion
13. Exact reproduction steps
14. AI provider/model use, token usage, estimated and actual cost
15. Matched CVEs/advisories, affected-version evidence, validation results, and sources
16. Privacy-sensitive omissions and limitations

Raw stdout/stderr should be preserved separately. The readable report should quote only relevant excerpts and link them to event IDs.

Suggested commands:

```text
ctf-resolver inspect <run-id>
ctf-resolver report <run-id>
ctf-resolver replay <run-id> --verify-only
ctf-resolver replay <run-id> --from-step <n>
ctf-resolver export <run-id> --format jury-bundle
```

---

## 12. Comprehensive Tool Universe

This catalog is intentionally over-inclusive. Inclusion means “potentially useful as an adapter, optional integration, manual fallback, or research reference”; it does **not** mean the tool is safe, maintained, redistributable, cross-platform, or suitable for automatic installation.

No static document can literally enumerate every present and future security tool. Therefore, `tools.yaml` must be an extensible registry. Unknown tools can be added without changing the orchestrator.

### 12.1 Foundation, inspection, and data manipulation

- `file`, libmagic, TrID, Detect It Easy (DIE), `xdg-mime`
- `strings`, FLOSS, `rabin2 -zz`, `pestrings`, Sysinternals Strings
- `xxd`, `hexdump`, `od`, hexyl, dhex, Bless, wxHexEditor, Okteta
- ImHex, 010 Editor, HxD, Kaitai Struct, Synalysis
- `ripgrep`, grep, `fd`, find, `jq`, `yq`, Miller, `awk`, `sed`, Perl
- Python, IPython, Rust scripts, Ruby, Node.js, Java, PowerShell
- SQLite CLI, DB Browser for SQLite, DuckDB
- `diff`, `cmp`, `xxd` diffs, VBinDiff, Diaphora, BinDiff
- `base64`, `base32`, `openssl`, `iconv`, `xxd`, `bc`
- `curl`, wget, HTTPie
- 7-Zip, `unzip`, `zip`, unar, `tar`, gzip, bzip2, xz, zstd, lz4
- cabextract, unshield, innoextract, UniExtract2, msiextract, LessMSI
- ExifTool, Exiv2, MediaInfo, ffprobe
- YARA, YARA-X, ClamAV, LOKI, Thor Lite where licensing permits
- `hashdeep`/`md5deep`, `sha256sum`, `b3sum`, ssdeep, sdhash, TLSH
- `entr`, watchexec, GNU Parallel, `xargs`

### 12.2 Native binary reverse engineering

- [Ghidra](https://github.com/NationalSecurityAgency/ghidra), including headless analysis, PyGhidra, BSim, and Sleigh
- IDA Free / IDA Pro and IDAPython
- Binary Ninja and Binary Ninja headless/API
- radare2, r2pipe, iaito
- Rizin, rz-pipe, Cutter, rz-ghidra
- Hopper
- RetDec
- Snowman
- Boomerang
- angr and angr-management
- Miasm
- Triton dynamic binary analysis
- BAP (Binary Analysis Platform)
- McSema
- rev.ng
- Ghidra decompiler exports and p-code tooling
- Capstone disassembly engine
- Keystone assembler
- Unicorn emulator
- Qiling framework
- Speakeasy emulation
- Vivisect
- iced-x86, distorm, Zydis, BeaEngine
- LIEF
- Binary Analysis Next Generation (BANG)
- `objdump`, `readelf`, `elfutils`, `nm`, `strings`, `strip`
- `llvm-objdump`, `llvm-readobj`, `llvm-nm`
- `otool`, `dyldinfo`, `nm`, `codesign` on macOS
- GNU binutils and LLVM toolchains
- checksec, `hardening-check`, `paxctl`
- PE-bear, PEStudio, CFF Explorer, PEview, PPEE, PortEx
- `pefile`, `pypykatz`, `readpe`, pev, Manalyze
- MachOView, jtool2, ipsw tools
- Detect It Easy, Exeinfo PE, TrID
- UPX, unipacker, UniExtract2
- de4dot, NoFuserEx, deobfuscator tooling where applicable
- FLARE Obfuscated String Solver (FLOSS)
- capa
- BinDiff, Diaphora, DarunGrim, radiff2, bindiff-style function matching
- Lumina, Ghidra BSim, FunctionSimSearch, FLIRT signatures where licensed
- `demumble`, `c++filt`, rustfilt, Swift demanglers
- GoReSym, GoReTk, redress

### 12.3 Debugging, tracing, instrumentation, and emulation

- GDB
- pwndbg, GEF, PEDA, dashboard, Voltron
- LLDB
- WinDbg / WinDbg Preview
- x64dbg / x32dbg
- OllyDbg for legacy targets
- Immunity Debugger for legacy targets
- edb-debugger
- radare2/Rizin debugger
- rr
- Valgrind
- `strace`, `ltrace`, `ptrace` helpers
- `perf`, eBPF, bpftrace, SystemTap
- Frida
- DynamoRIO
- Intel Pin
- QBDI
- DTrace
- API Monitor
- Process Monitor, Process Explorer, Autoruns, TCPView, Handle
- Sysmon
- WinAPIOverride
- Cheat Engine
- Scylla, ScyllaHide, TitanHide, x64dbg plugins
- QEMU user/system emulation
- Unicorn and Qiling
- DOSBox-X
- Wine
- Box64/Box86
- Android Emulator, Genymotion
- INetSim and FakeNet-NG for isolated network simulation

### 12.4 Managed code, bytecode, scripts, and packaged applications

- dnSpyEx, ILSpy, dotPeek
- Mono.Cecil, dnlib, AsmResolver
- de4dot and .NET Reactor/ConfuserEx-oriented unpacking tools
- Java `javap`
- JADX
- apktool
- smali/baksmali
- dex2jar
- CFR, FernFlower, Procyon, Krakatau, JD-GUI, Bytecode Viewer
- Recaf
- JEB (commercial)
- MobSF
- Frida and Objection
- Androguard
- apkid
- `adb`, `fastboot`
- pyinstxtractor-ng
- uncompyle6, decompyle3, pycdc
- marshal and Python bytecode inspection
- `luac -l`, unluac
- Wasmtime, Wasmer, WABT (`wasm2wat`, `wasm-objdump`), Binaryen
- Electron ASAR tools
- `pkg`/Nexe extraction helpers
- JavaScript beautifiers and AST tools: Prettier, Babel parser, Esprima, Acorn
- de4js, js-beautify, source-map tools
- Webpack bundle analyzers
- SWF tools: JPEXS Free Flash Decompiler, RABCDAsm
- Erlang BEAM tools, Elixir disassembly
- Lua, PHP opcode, Ruby bytecode, and JVM language-specific tooling

### 12.5 Binary exploitation and fuzzing for future expansion

- pwntools
- ROPgadget, ropper, rp++, RopperGUI
- one_gadget
- seccomp-tools
- pwninit
- patchelf
- libc-database, libc.rip, debuginfod
- heaptrace, heaptrack, libheap, glibc source packages
- AFL++, libFuzzer, honggfuzz, WinAFL
- Jazzer, Jazzer.js
- cargo-fuzz
- go-fuzz
- boofuzz, Peach, Sulley
- Radamsa, zzuf
- American Fuzzy Lop QEMU mode
- AddressSanitizer, UndefinedBehaviorSanitizer, MemorySanitizer
- GDB exploitable plugin
- Metasploit Framework and msfvenom, only within explicit authorized scope
- shellcode tools: `nasm`, Keystone, pwntools shellcraft, sctest/libemu
- ROPium, angrop

### 12.6 Firmware, embedded systems, bootloaders, and filesystems

- binwalk
- FACT_core
- EMBA
- FirmAE, Firmadyne
- Firmware Analysis Toolkit
- firmware-mod-kit
- unblob
- sasquatch
- jefferson
- ubi_reader
- cramfs tools, squashfs-tools, unsquashfs
- `debugfs`, `e2tools`, `mtd-utils`
- UEFITool, UEFIExtract, CHIPSEC
- flashrom
- OpenOCD
- avrdude
- esptool
- Ghidra processor modules
- QEMU system emulation
- Renode
- Simics (commercial)
- JTAGulator
- sigrok/PulseView
- logic2 tooling
- binwalk entropy and signature plugins
- DeviceTree Compiler
- Android boot image tools, `magiskboot`, `unpackbootimg`
- `mkbootimg`, `simg2img`, `lpunpack`
- IPSW, IMG4, and iOS firmware utilities

### 12.7 Disk, filesystem, and file-carving forensics

- [The Sleuth Kit](https://www.sleuthkit.org/) and its tools: `fls`, `icat`, `mmls`, `fsstat`, `tsk_recover`, `blkls`, `img_stat`, `fiwalk`
- [Autopsy](https://www.autopsy.com/)
- FTK Imager
- Magnet AXIOM / AXIOM Process (commercial)
- EnCase (commercial)
- X-Ways Forensics (commercial)
- Belkasoft Evidence Center (commercial)
- OSForensics (commercial)
- Arsenal Image Mounter
- Guymager
- `dd`, dc3dd, dcfldd, GNU ddrescue, safecopy
- ewf-tools/libewf
- afflib
- xmount
- libyal family: libewf, libvmdk, libvhdi, libqcow, libbde, libfvde, libfsntfs, libfsext, libfsfat, libfsapfs, libpff, libesedb, libregf
- qemu-img
- OSFMount
- `mount`, `losetup`, `kpartx`, LVM tools
- TestDisk and PhotoRec
- foremost
- Scalpel
- bulk_extractor
- magicrescue
- recoverjpeg
- extundelete, ext4magic, ext3grep
- ntfs-3g utilities
- APFS and HFS inspection tools
- dislocker, bdeinfo, libbde
- VeraCrypt and TrueCrypt-compatible tooling
- Plaso/log2timeline
- Timesketch
- mac-robber
- hashdeep/md5deep
- ssdeep, sdhash, TLSH
- NSRL hash sets
- KAPE
- Velociraptor
- IPED
- Nuix (commercial)

### 12.8 Memory forensics and acquisition

- Volatility 3
- Volatility 2 for legacy profiles only
- MemProcFS
- Rekall for legacy cases
- LiME
- WinPmem
- AVML
- DumpIt
- Magnet RAM Capture
- Belkasoft RAM Capturer
- FTK Imager memory capture
- `gcore`
- `/proc/kcore`, crash, makedumpfile
- Microsoft dump tools and WinDbg
- pypykatz
- mimikatz only in authorized lab material
- YARA/YARA-X scanning
- strings/FLOSS
- DRAKVUF
- QEMU memory dumps
- VMware `.vmem`, VirtualBox, Hyper-V, and hibernation/pagefile conversion tools

### 12.9 Windows artifact forensics

- Eric Zimmerman's tools: MFTECmd, EvtxECmd, RECmd, Registry Explorer, Timeline Explorer, AmcacheParser, AppCompatCacheParser, LECmd, JLECmd, PECmd, SrumECmd, WxTCmd, RBCmd, RecentFileCacheParser, ShellBags Explorer
- KAPE
- RegRipper
- regrippy
- `reg.exe`, PowerShell registry tooling
- Chainsaw
- Hayabusa
- Zircolite
- EVTXtract
- python-evtx
- Sysinternals Suite
- Velociraptor
- LogParser / LogParser Studio
- Plaso
- Windows File Analyzer
- JumpList Explorer
- BrowserHistoryView and other NirSoft utilities where licensing permits
- USBDeview
- PECmd/Prefetch parsers
- NTFS Log Tracker
- MFT parsers
- Windows Timeline parsers
- SRUM parsers
- Recycle Bin parsers
- `esentutl`
- libesedb tools
- ESEDatabaseView

### 12.10 Linux and macOS artifact forensics

- journalctl and systemd journal parsers
- auditd/aureport/ausearch
- `last`, `lastlog`, `utmpdump`
- Plaso/log2timeline
- mac_apt
- APOLLO
- UnifiedLogReader
- macOS unified log tools
- `fs_usage`, `log show`, `spindump`, `sample`
- `sqlite3`, plist utilities, `plutil`
- biplist, ccl_bplist
- FSEvents parsers
- Spotlight metadata parsers
- QuarantineEvents and TCC database parsers
- APFS filesystem tools
- osquery
- Velociraptor
- chkrootkit, rkhunter, unhide
- `lsof`, `ss`, `netstat`, `ps`, `/proc` inspection

### 12.11 Mobile forensics

- ADB and Android platform tools
- libimobiledevice
- pymobiledevice3
- iLEAPP
- ALEAPP
- RLEAPP
- MVT (Mobile Verification Toolkit)
- Andriller
- Autopsy mobile modules
- MobSF
- Frida, Objection
- JADX, apktool, Androguard
- Cellebrite UFED/Physical Analyzer (commercial)
- Magnet AXIOM (commercial)
- Oxygen Forensic Detective (commercial)
- Elcomsoft Phone Breaker (commercial)
- SQLite, LevelDB, Realm, protobuf, plist, and backup parsers
- Android backup extractors
- iOS backup utilities

### 12.12 Network and packet forensics

- [Wireshark](https://www.wireshark.org/docs/) and tshark
- tcpdump/libpcap
- Zeek
- Suricata
- Snort
- NetworkMiner
- Arkime
- Zui/Brim
- Xplico
- tcpflow
- tcpick
- ngrep
- tcpxtract
- tcpreplay
- editcap, mergecap, capinfos, text2pcap
- pcapfix
- Scapy
- dpkt
- PyShark
- p0f
- JA3/JA4 tooling
- RITA
- BruteShark
- INetSim
- FakeNet-NG
- mitmproxy
- ssldump
- TLS key-log support
- `openssl s_client`
- DNS utilities: dig, drill, host, nslookup
- SIP/VoIP utilities: sngrep, rtpbreak, SIPVicious
- Network protocol decoders and file-carving scripts

### 12.13 Documents, PDFs, email, and structured files

- ExifTool
- oletools: olevba, oleid, rtfobj, oleobj, mraptor
- Didier Stevens Suite: pdfid, pdf-parser, oledump, emldump, zipdump, base64dump, strings scripts
- peepdf
- qpdf
- Poppler: pdftotext, pdfimages, pdfdetach, pdfinfo
- MuPDF: mutool
- pdfcpu
- Origami PDF
- pdfminer.six
- pypdf
- Ghostscript only inside a hardened sandbox
- LibreOffice headless only inside a hardened sandbox
- msoffcrypto-tool
- OfficeMalScanner
- ViperMonkey
- XLMMacroDeobfuscator
- Vba2Graph
- RTFScan
- 7-Zip and unzip for OOXML
- Apache Tika
- file/libmagic
- pst-utils/readpst
- libpff
- ripMIME, munpack, mailparser
- Thunderbird utilities
- MSG parsers
- EML parsers
- MBOX tools
- Protobuf tools
- Kaitai Struct
- jq/yq/XMLStarlet
- SQLite, LevelDB, RocksDB, ESE, MDB, and DBF utilities

### 12.14 Browser and application forensics

- Hindsight
- Browser History Examiner (commercial)
- DB Browser for SQLite
- SQLite CLI
- LevelDB tools
- Chrome/Chromium history, cookies, cache, sessions, downloads, and Login Data parsers
- Firefox `places.sqlite`, sessionstore, cache, and profile parsers
- Safari history, plist, and cache parsers
- Dumpzilla
- WebCacheV01/ESE parsers
- KAPE targets
- Autopsy modules
- NirSoft browser utilities where licensing permits
- Plaso
- Electron application ASAR and LevelDB tools
- Discord, Slack, Teams, Telegram, Signal, and other application artifact parsers where lawful and relevant

### 12.15 Steganography: images and general carriers

- zsteg
- steghide
- stegseek
- OpenStego
- OutGuess
- JSteg and jpseek
- stegdetect
- StegExpose
- StegSecret
- SilentEye
- Stegano Python library
- Cloakify/CloakifyFactory
- snow and whitespace-steganography tools
- Unicode steganography detectors
- ImageMagick
- GraphicsMagick
- GIMP
- Krita
- StegSolve
- CyberChef
- binwalk
- foremost
- Scalpel
- strings/FLOSS
- ExifTool, Exiv2
- pngcheck
- pngtools
- TweakPNG
- libpng utilities
- JPEGsnoop
- jpeginfo
- jpegtran
- JPEXS where Flash is the carrier
- OpenCV
- Pillow
- NumPy/SciPy
- bit-plane, palette, alpha, channel, XOR, histogram, entropy, and pixel-difference analyzers
- QR/barcode detection after channel and frame transformations

### 12.16 Audio, radio, and signal steganography

- FFmpeg/ffprobe
- SoX/soxi
- Audacity
- Sonic Visualiser
- Spek
- librosa
- SciPy signal tooling
- GNU Radio
- Universal Radio Hacker
- inspectrum
- rtl_433
- rtl-sdr tools
- multimon-ng
- minimodem
- fldigi
- Dire Wolf
- QSSTV
- MMSSTV
- DTMF decoders
- Morse decoders
- baudline
- `wav2png`/spectrogram tooling
- metadata and RIFF chunk inspectors
- steghide for supported audio containers
- audio phase, echo, spread-spectrum, and least-significant-bit research tools

### 12.17 Video, animation, OCR, and barcodes

- FFmpeg/ffprobe
- OpenCV
- ImageMagick
- MediaInfo
- MKVToolNix
- Bento4
- GPAC/MP4Box
- mp4v2
- Tesseract OCR
- EasyOCR
- PaddleOCR
- zbar
- ZXing
- libdmtx
- qrencode
- OpenCV QRCodeDetector
- frame extraction, optical flow, motion difference, alpha plane, subtitle, attachment, metadata, and thumbnail inspection
- GIF frame tools: gifsicle and ImageMagick
- subtitle tools and OCR

### 12.18 Cryptography, encodings, passwords, and constraint solving

- CyberChef
- OpenSSL
- GnuPG
- age
- hashcat
- John the Ripper Jumbo
- Hydra
- Medusa
- Ncrack
- Ophcrack
- RainbowCrack
- fcrackzip
- bkcrack
- pkcrack
- pdfcrack
- rar2john, zip2john, office2john, pdf2john, keepass2john and other John extractors
- RarCrack
- hashid, Name-That-Hash
- passlib
- SageMath
- SymPy
- PARI/GP
- Mathematica, Maple, MATLAB where licensed
- Z3
- CVC5
- Boolector
- CryptoMiniSat
- OR-Tools
- RsaCtfTool
- rsatool
- yafu
- msieve
- CADO-NFS
- ECM/GMP-ECM
- Lattice tools: fplll, SageMath
- pycryptodome, cryptography, OpenSSL bindings
- FeatherDuster
- xortool
- cribdrag
- Ciphey
- basecrack
- quipqiup-compatible substitution solvers
- frequency-analysis and classical-cipher solvers
- wordlists: SecLists, rockyou where legally available, CrackStation lists, custom challenge-derived lists

### 12.19 Web and API challenges for future expansion

- curl, wget, HTTPie
- Burp Suite Community/Professional
- OWASP ZAP
- mitmproxy
- Caido
- Fiddler Classic/Everywhere
- Charles Proxy
- Playwright
- Selenium
- Chrome DevTools Protocol
- Puppeteer
- Browser developer tools
- Nmap
- Masscan
- RustScan
- Naabu
- Netcat, Ncat, Socat
- Gobuster
- ffuf
- feroxbuster
- dirsearch
- dirb
- wfuzz
- Nikto
- WhatWeb
- Wappalyzer
- wafw00f
- Nuclei
- httpx
- Katana
- Hakrawler
- gau
- waybackurls
- ParamSpider
- Arjun
- LinkFinder
- SecretFinder
- trufflehog
- Gitleaks
- detect-secrets
- sqlmap
- commix
- Dalfox
- XSStrike
- kxss
- jwt_tool
- jwt-cracker utilities
- SAML Raider
- GraphQL Voyager, InQL, GraphQLmap
- Postman, Insomnia, Bruno
- grpcurl
- websocat
- testssl.sh
- SSLyze
- OpenSSL
- subfinder
- Amass
- assetfinder
- findomain
- dnsx
- dnsrecon
- dnsenum
- fierce
- dig, host, whois/RDAP
- Metasploit Framework
- SearchSploit/Exploit-DB
- CMS tools: WPScan, Droopescan, JoomScan
- cloud-bucket and source-map discovery tools
- template injection, deserialization, race-condition, cache-poisoning, and request-smuggling research utilities

All active web functionality must require explicit authorized scope and rate limits. Credential attacks must require a separate high-risk confirmation.

### 12.20 CVE, vulnerability, exploit, and CTF intelligence

#### Authoritative and structured vulnerability sources

- [CVE.org CVE List and CVE Record Format](https://www.cve.org/Downloads)
- [NIST National Vulnerability Database CVE API](https://nvd.nist.gov/developers/vulnerabilities)
- [NIST CPE dictionary and APIs](https://nvd.nist.gov/developers/products)
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [CISA Stakeholder-Specific Vulnerability Categorization](https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc)
- [FIRST Exploit Prediction Scoring System](https://www.first.org/epss/)
- [GitHub Advisory Database and API](https://docs.github.com/en/rest/security-advisories/global-advisories)
- [OSV.dev and its API](https://google.github.io/osv.dev/api/)
- Vendor security advisories and product-specific security bulletins
- CERT/CC Vulnerability Notes
- CERT-EU, national CERT, and CSIRT advisories
- Debian Security Tracker
- Ubuntu Security Notices and OVAL
- Red Hat Security Data
- SUSE security data
- Alpine security database
- Arch Linux security data
- Microsoft Security Response Center
- Apple security releases
- Android Security Bulletins
- Chrome and Chromium security advisories
- Mozilla Foundation Security Advisories
- GitHub, GitLab, Bitbucket, npm, PyPI, RubyGems, crates.io, Go, Maven, NuGet, Packagist, Hex, Swift, and other ecosystem advisories
- OpenSSF Malicious Packages and OSS-Fuzz records
- VulnCheck KEV where terms and access permit
- Vulners where terms and access permit

#### Detection, exploit, patch, and proof-of-concept references

- [Nuclei templates](https://github.com/projectdiscovery/nuclei-templates)
- Metasploit Framework module metadata
- Exploit-DB and SearchSploit
- Packet Storm
- Rapid7 vulnerability and module databases
- GitHub public repositories and code search
- GitLab public repositories
- AttackerKB
- Openwall
- oss-security mailing list
- Full Disclosure mailing list
- Seclists archives
- vendor proof-of-concept and test repositories
- Google Project Zero issue tracker and research
- ProjectDiscovery research and templates
- watchTowr Labs research
- Horizon3.ai research
- Assetnote research
- Qualys research
- Tenable research
- Rapid7 research
- Mandiant/Google Cloud threat research
- Unit 42 research
- Trend Micro Zero Day Initiative
- Zero Day Initiative advisories
- Patch-diff and binary-diff tooling
- Git vulnerable/fixed commit comparison
- `cve-bin-tool`
- `grype`, `trivy`, `osv-scanner`, `syft`
- Greenbone/OpenVAS
- Nessus where licensed
- Nexpose/InsightVM where licensed
- Nuclei, Nmap NSE, Nikto, and vendor-specific safe checks

Community exploit availability is evidence, not proof that a target is vulnerable. Proof-of-concept code may be malicious, incomplete, destructive, or intentionally backdoored.

#### CTF-specific discovery sources

- CTFtime event, task, and writeup metadata
- Official competition repositories and challenge source releases
- Public organizer-authored solutions
- Public contestant writeups
- Hack The Box, PortSwigger Web Security Academy, TryHackMe, VulnHub, Root Me, picoCTF, OverTheWire, PwnTillDawn, and similar authorized training platforms where their terms permit indexing
- GitHub/GitLab searches for challenge names plus CVE identifiers
- Search engine queries restricted to public CTF material
- Local user-imported writeup indexes

The resolver should store links, identifiers, tags, and small factual metadata rather than copying entire third-party writeups. It must respect licenses, robots policies, API terms, and competition rules.

#### CTF relevance scoring

A separate `ctf_relevance` score should consider:

- Frequency across independent CTF challenges and training labs
- Recency of appearances
- Presence in official challenge material or organizer solutions
- Availability of a deterministic vulnerable environment
- Match quality between the challenge fingerprint and affected versions
- Whether the exploit technique teaches a common CTF concept
- Availability of a safe check or reproducible proof of concept
- Architecture, operating-system, and protocol compatibility
- Whether prerequisites are satisfied
- Whether prior appearances are duplicates or copied writeups

Do not infer popularity merely from CVSS, EPSS, exploit count, GitHub stars, or CISA KEV inclusion.

#### Curated classic and frequently reusable CVE seed set

The project should ship a small curated seed for offline recognition while the complete catalog remains dynamically synchronized. Candidates commonly useful in CTF-style labs include, but are not limited to:

- CVE-2007-2447 — Samba username map script command execution
- CVE-2010-2075 — UnrealIRCd backdoor
- CVE-2011-2523 — vsftpd 2.3.4 backdoor
- CVE-2012-1823 — PHP-CGI query-string argument injection
- CVE-2014-0160 — Heartbleed
- CVE-2014-6271 and related Bash parser issues — Shellshock
- CVE-2014-3704 — Drupal SQL injection
- CVE-2015-1427 — Elasticsearch Groovy sandbox escape
- CVE-2015-3306 — ProFTPD `mod_copy`
- CVE-2016-5195 — Dirty COW
- CVE-2017-0144 — EternalBlue/SMB
- CVE-2017-5638 — Apache Struts Content-Type OGNL injection
- CVE-2017-7494 — SambaCry
- CVE-2017-1000117 — Git `ssh` URL command injection
- CVE-2018-7600 — Drupalgeddon 2
- CVE-2018-11776 — Apache Struts namespace handling
- CVE-2019-0193 — Apache Solr DataImportHandler command execution
- CVE-2019-0708 — BlueKeep
- CVE-2019-1003000 — Jenkins script-security sandbox bypass chain
- CVE-2019-11510 — Pulse Secure arbitrary file read
- CVE-2019-19781 — Citrix ADC path traversal/code execution
- CVE-2020-0796 — SMBGhost
- CVE-2020-1472 — Zerologon
- CVE-2020-1938 — Apache Tomcat Ghostcat
- CVE-2020-3452 — Cisco ASA/FTD path traversal
- CVE-2021-3156 — Sudo Baron Samedit
- CVE-2021-4034 — PwnKit
- CVE-2021-26084 — Atlassian Confluence OGNL injection
- CVE-2021-26855 and related Exchange chain — ProxyLogon
- CVE-2021-3129 — Laravel Ignition code execution
- CVE-2021-34473, CVE-2021-34523, and CVE-2021-31207 — ProxyShell
- CVE-2021-41773 and CVE-2021-42013 — Apache HTTP Server traversal/RCE
- CVE-2021-43798 — Grafana path traversal
- CVE-2021-44228 and related Log4j issues — Log4Shell family
- CVE-2021-22205 — GitLab ExifTool-assisted code execution
- CVE-2022-0847 — Dirty Pipe
- CVE-2022-1388 — F5 BIG-IP authentication bypass
- CVE-2022-22965 — Spring4Shell
- CVE-2022-26134 — Atlassian Confluence OGNL injection
- CVE-2022-30190 — Microsoft Support Diagnostic Tool/Follina
- CVE-2022-42889 — Apache Commons Text variable interpolation
- CVE-2023-22515 and CVE-2023-22518 — Atlassian Confluence authentication/authorization issues
- CVE-2023-27350 — PaperCut NG/MF authentication bypass/RCE
- CVE-2023-34362 — MOVEit Transfer SQL injection
- CVE-2023-46604 — Apache ActiveMQ deserialization/RCE
- CVE-2023-4911 — glibc `ld.so` Looney Tunables
- CVE-2023-4966 — Citrix Bleed
- CVE-2024-1709 — ConnectWise ScreenConnect authentication bypass
- CVE-2024-21762 — Fortinet FortiOS out-of-bounds write
- CVE-2024-23897 — Jenkins arbitrary file read
- CVE-2024-27198 — JetBrains TeamCity authentication bypass
- CVE-2024-3094 — XZ Utils supply-chain backdoor, especially for artifact and reversing challenges
- CVE-2024-3400 — PAN-OS GlobalProtect command injection
- CVE-2024-4577 — PHP-CGI argument injection on Windows
- CVE-2024-6387 — OpenSSH regreSSHion

This seed is a starting accelerator, not a completeness claim and not an instruction to try every exploit. Each entry must be verified against authoritative records during catalog generation. Newly published CVEs should flow into the catalog automatically through incremental source synchronization; they should enter the CTF-curated set only after evidence of CTF relevance or a user-maintained rule.

#### CVE-aware solving workflow

```text
Fingerprint service, package, binary, library, firmware, or source tree
  -> extract exact and approximate versions
  -> search full offline CVE/advisory catalog
  -> rank affected-range matches
  -> correlate CTF prevalence and available techniques
  -> inspect vendor advisory, patch, and vulnerable code
  -> run passive/safe check
  -> request approval for active validation
  -> execute only against scoped target in isolated worker
  -> journal result and derived artifacts
```

For reversing and forensics challenges, CVE knowledge is useful even without network exploitation. A challenge may contain a historically vulnerable binary, malicious document, packet trace, firmware image, dependency lockfile, patch diff, crash dump, exploit artifact, or log evidence. The resolver should recognize these and explain the vulnerable code path or exploitation evidence.

### 12.21 OSINT and internet research

- Standard search engines and advanced query operators
- Internet Archive Wayback Machine
- Common Crawl
- GitHub/GitLab/Bitbucket code search
- Sourcegraph
- crt.sh
- Certificate Transparency logs
- RDAP and WHOIS
- DNSDumpster
- SecurityTrails
- Robtex
- ViewDNS
- Shodan
- Censys
- ZoomEye
- FOFA
- Netlas
- BinaryEdge
- GreyNoise
- BuiltWith
- Wappalyzer
- urlscan.io
- PublicWWW
- Hunter.io
- Have I Been Pwned, subject to its terms and API policy
- Intelligence X
- SpiderFoot
- Maltego
- Recon-ng
- theHarvester
- Photon
- GHunt
- Sherlock
- Maigret
- ExifTool and geolocation metadata tools
- OpenStreetMap, Google Maps/Earth, Bing Maps, Mapillary, KartaView
- SunCalc
- reverse-image search providers
- OCR and translation providers

OSINT integrations must respect service terms, privacy, rate limits, and competition rules.

### 12.22 Cloud, container, repository, and software-supply-chain artifacts

- Git CLI, `git log`, `git fsck`, reflog, bundle, and object inspection
- git-dumper
- GitTools
- trufflehog
- Gitleaks
- detect-secrets
- ripgrep
- Docker/Podman
- skopeo
- dive
- Syft
- Grype
- Trivy
- Clair
- cosign
- notation
- ORAS
- crane
- regctl
- kubectl
- Helm
- kubeaudit
- kube-bench
- kube-hunter, only in an authorized lab
- ScoutSuite
- Prowler
- Pacu, only in an authorized lab
- CloudFox
- Steampipe
- Terraform, OpenTofu, Checkov, tfsec
- AWS, Azure, and Google Cloud CLIs
- Cloud log parsers
- SQLite, JSON, protobuf, and LevelDB tooling

### 12.23 Hardware, wireless, RFID, Bluetooth, and IoT for future expansion

- Wireshark
- aircrack-ng suite
- hcxdumptool/hcxtools
- Kismet
- bettercap
- BlueZ tools
- btlejack
- Ubertooth tools
- Nordic nRF Sniffer
- Proxmark3
- libnfc
- mfoc/mfcuk
- ChameleonMini/ChameleonUltra tooling
- GNU Radio
- Universal Radio Hacker
- rtl-sdr
- HackRF tools
- Yard Stick One tooling
- KillerBee
- Scapy-radio extensions
- sigrok/PulseView
- Saleae Logic tools
- OpenOCD
- JTAGulator
- flashrom
- esptool
- chip-specific UART/SPI/I2C utilities

These capabilities must never be enabled outside an explicitly authorized physical lab.

---

## 13. Online and Cloud Analysis Services

Online services can provide valuable enrichment, but submission may disclose the artifact, URL, hostname, hash, or challenge solution to the provider, its partners, or the public. The resolver must distinguish hash lookup from artifact upload and must show the privacy consequence before submission.

### 13.1 Malware, file, URL, and reputation services

- [VirusTotal](https://docs.virustotal.com/) — hash, file, URL, relationship, sandbox, and multi-engine intelligence
- Hybrid Analysis / CrowdStrike Falcon Sandbox
- ANY.RUN
- Joe Sandbox
- Hatching Triage
- Intezer Analyze
- MetaDefender Cloud
- Jotti
- PolySwarm
- ReversingLabs
- VMRay
- Lastline/VMware sandbox products where available
- FortiGuard sandbox services
- Palo Alto WildFire
- Microsoft Defender submission and intelligence portals
- Google Safe Browsing
- URLhaus
- MalwareBazaar
- ThreatFox
- Feodo Tracker
- CIRCL hashlookup
- MISP instances
- AlienVault OTX
- AbuseIPDB
- GreyNoise
- Spamhaus
- Cisco Talos Intelligence
- IBM X-Force Exchange
- ThreatMiner
- Pulsedive
- InQuest Labs
- UnpacMe
- FileScan.IO
- Valkyrie
- CAPE public/community instances
- Sandbox Analyzer services provided by security vendors

Default behavior should be hash-only lookup. Upload requires explicit per-artifact confirmation and a visible warning that a CTF flag or private sample may be disclosed.

### 13.2 Online steganography, transformation, and file inspection

- [Aperi'Solve](https://www.aperisolve.fr/)
- CyberChef web application
- Forensically
- FotoForensics
- StegOnline
- dCode
- Boxentriq
- Quipqiup
- FactorDB
- RsaCtfTool-compatible hosted helpers
- online barcode and QR decoders
- online OCR services
- online EXIF viewers
- online file-signature databases
- OnlineHashCrack and similar services, only with explicit disclosure and terms review

Prefer local equivalents. Never upload competition material automatically.

### 13.3 URL, domain, certificate, and historical-web services

- [urlscan.io](https://urlscan.io/docs/api/)
- Internet Archive Wayback Machine
- Common Crawl
- crt.sh
- Censys
- Shodan
- SecurityTrails
- GreyNoise
- DNSDumpster
- ViewDNS
- Robtex
- BuiltWith
- Wappalyzer
- VirusTotal domain/URL intelligence
- Google Safe Browsing
- PhishTank
- OpenPhish
- URLhaus
- RDAP registries
- Certificate Transparency APIs

Active URL submission may cause a third party to visit the challenge target. This must be treated as an active network action and require confirmation.

### 13.4 Hashes, symbols, signatures, and binary intelligence

- VirusTotal file intelligence
- MalwareBazaar
- CIRCL hashlookup
- NSRL
- Microsoft symbol servers
- Debian/Ubuntu/Fedora debug-symbol servers
- debuginfod
- libc.rip
- libc-database
- Winbindex
- RetDec service if available
- Binary Ninja Cloud features where applicable
- Ghidra BSim repositories
- FLIRT/Lumina services subject to license
- package repositories and software bill-of-material databases
- NVD, CVE.org, CISA KEV, GitHub Security Advisories, OSV
- Exploit-DB
- Packet Storm
- vendor advisories

### 13.5 Documentation and code knowledge

- Official project documentation
- Official source repositories
- GitHub code search
- GitLab and Bitbucket search
- Sourcegraph
- package registries: crates.io, PyPI, npm, Maven Central, RubyGems, Go package index, NuGet
- Compiler Explorer
- godbolt-compatible assembly exploration
- language and ABI references
- instruction-set manuals
- file-format specifications

Technical retrieval should prefer primary sources.

---

## 14. Tool Registry Metadata

Every tool or service entry should eventually support:

```yaml
id: exiftool
kind: local-executable
categories: [forensics, steganography, metadata]
trust: untrusted-parser
risk: static
homepage: https://exiftool.org/
license: Artistic-1.0-Perl
executables: [exiftool]
version_command: [exiftool, -ver]
supported_platforms: [windows, linux, macos]
requires_network: false
accepts_secrets: false
adapter_actions: [extract_metadata]
installers:
  apt: libimage-exiftool-perl
  brew: exiftool
  winget: OliverBetz.ExifTool
```

Additional fields:

- Maintenance state
- Official source and mirror policy
- Tested versions
- Checksums/signatures
- Redistribution permission
- Package size
- Dependencies
- Container image
- Parser and output schema
- Timeout defaults
- CPU/memory/disk recommendations
- Known unsafe input classes
- Whether results are deterministic
- Whether a license or API key is required
- Service privacy and retention behavior
- Rate limits and quotas
- Whether uploading makes data public

---

## 15. CLI Experience

Possible command surface:

```text
ctf-resolver setup
ctf-resolver doctor
ctf-resolver analyze <artifact-or-target>
ctf-resolver inspect <run-id>
ctf-resolver events <run-id> --follow
ctf-resolver pause <run-id>
ctf-resolver resume <run-id>
ctf-resolver retry <run-id> --failed
ctf-resolver report <run-id>
ctf-resolver replay <run-id>
ctf-resolver export <run-id>
ctf-resolver tools list
ctf-resolver tools verify
ctf-resolver providers list
ctf-resolver models list
ctf-resolver models sync
ctf-resolver policy show
ctf-resolver plugin new
ctf-resolver plugin validate
ctf-resolver plugin install
```

Representative analysis options:

```text
--category <name>
--depth quick|normal|deep
--provider <name>
--model <name>
--offline
--no-ai
--max-cost-usd <amount>
--max-runtime <duration>
--sandbox safe-static|restricted|web|hostile
--network none|public-only|ctf-lab
--scope <scope-file>
--output text|json|jsonl
--yes
```

Meaningful exit codes should distinguish:

- Confirmed flag found
- Analysis completed without confirmed flag
- Missing dependency
- Policy denial
- Budget exhaustion
- Tool failure
- Invalid artifact
- Interrupted run
- Internal error

---

## 16. Testing Strategy

Create a synthetic, redistributable corpus containing:

- PNG with appended ZIP
- PNG with LSB data
- JPEG metadata clue
- Audio spectrogram message
- Video with a one-frame QR code
- ELF and PE with encoded flags
- Managed-code sample
- Python-packaged sample
- Nested archive
- Archive traversal attempt
- Symlink archive
- Compression-bomb simulation with strict safe limits
- Corrupt PDF and PCAP
- Memory image fixture
- Disk image with deleted files
- Document containing prompt injection
- Tool output containing prompt injection
- Binary attempting host filesystem and network access
- Web target attempting SSRF, redirect abuse, DNS rebinding, and oversized responses
- Fake provider usage data
- Stale/unknown model prices
- Interrupted and resumed workflows

Tests should assert expected events, evidence, provenance, and policy decisions—not only whether a flag is found.

Required test layers:

- Unit tests
- Schema and migration tests
- Property-based tests
- Parser fuzzing
- Integration tests using fake tools
- Sandbox escape regression tests where safe
- Cross-platform CI
- Golden report tests
- Replay determinism tests
- Supply-chain checks
- Dependency/license audits

---

## 17. Phased Roadmap

### Phase 0 — Decisions and skeleton

- Architecture decision records
- Rust workspace
- CLI skeleton
- Versioned schemas
- Error and exit-code conventions
- Configuration layering
- Logging and secret redaction
- CI, formatting, linting, audits, and tests

### Phase 1 — Secure deterministic foundation

- Setup wizard
- Tool manifest and doctor
- Immutable artifact store
- Event journal
- Evidence types
- Policy engine
- Static sandbox worker
- File detection, hashing, strings, recursive safe extraction
- Configurable flag scanning
- Markdown/JSON reports
- Pause, resume, and replay foundations
- Versioned schema and read-only storage foundation for vulnerability intelligence

### Phase 2 — Initial challenge families

- Reverse-engineering triage
- PE/ELF/Mach-O adapters
- Ghidra headless integration
- Digital-forensics triage
- Disk, document, PCAP, and timeline adapters
- Image/audio/video steganography workflows
- Derived artifact correlation
- Offline CVE/advisory matching for binaries, packages, dependencies, documents, firmware, and forensic evidence
- Curated classic CTF vulnerability seed with authoritative-source verification

### Phase 3 — AI layer

- Provider-neutral interface
- One native provider and one OpenAI-compatible adapter
- Model schema, seed catalog, sync, and cost ledger
- Structured action proposals
- Prompt-injection defenses
- Offline/local model support
- AI-generated but evidence-linked explanations

### Phase 4 — Strong isolation and dynamic analysis

- Disposable VM backend
- Network simulation
- Dynamic binary tracing
- Hostile document rendering
- Malware-sandbox integrations

### Phase 5 — Broader CTF categories

- Web and API
- Incrementally synchronized full CVE catalog and CTF relevance index
- Safe vulnerability fingerprinting and validation workflows
- Strictly scoped exploit and detection-template adapters
- Cryptography
- Binary exploitation
- Mobile
- Firmware
- OSINT
- Cloud/container
- Hardware/radio

### Phase 6 — Ecosystem

- Stable plugin SDK
- Signed workflow/tool catalogs
- Community resolver packs
- Optional user interface consuming the same event API
- Collaborative and remote worker modes

---

## 18. Key Risks

- **Host compromise:** mitigate with strict trust boundaries and VMs for hostile execution.
- **Parser vulnerabilities:** isolate complex parsers and converters.
- **Prompt injection:** AI proposes typed actions only.
- **Unexpected cost:** sourced model catalog, preflight estimates, hard budgets, actual usage ledger.
- **Private sample disclosure:** local-first behavior and explicit upload confirmation.
- **Target scope escape:** shared central scope enforcement for every network adapter.
- **Supply-chain compromise:** official sources, hashes/signatures, lockfiles, SBOMs, and audits.
- **Tool abandonment:** maintenance metadata and replaceable adapters.
- **License conflicts:** do not redistribute tools without permission.
- **Unmaintainable core:** capability-based extensions and versioned protocols.
- **False confidence:** separate observation, hypothesis, and confirmation.
- **Non-reproducible results:** immutable inputs, exact versions, raw output, and replay.

---

## 19. Reference Starting Points

- [Kali Linux tool catalog](https://www.kali.org/tools/all-tools/) — broad discovery reference, not an automatic install list
- [Ghidra official repository](https://github.com/NationalSecurityAgency/ghidra)
- [The Sleuth Kit](https://www.sleuthkit.org/)
- [Autopsy](https://www.autopsy.com/)
- [Wireshark documentation](https://www.wireshark.org/docs/)
- [VirusTotal API documentation](https://docs.virustotal.com/)
- [urlscan.io API documentation](https://urlscan.io/docs/api/)
- [Aperi'Solve](https://www.aperisolve.fr/)
- [CAPE Sandbox](https://github.com/kevoreilly/CAPEv2)
- [Stegseek](https://github.com/RickdeJager/StegSeek)
- [CVE.org downloads and canonical records](https://www.cve.org/Downloads)
- [NIST NVD vulnerability API](https://nvd.nist.gov/developers/vulnerabilities)
- [CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [OSV vulnerability API](https://google.github.io/osv.dev/api/)
- [GitHub Global Security Advisories API](https://docs.github.com/en/rest/security-advisories/global-advisories)
- [ProjectDiscovery Nuclei templates](https://github.com/projectdiscovery/nuclei-templates)

These links are discovery and verification sources. Each production adapter must point to its own official documentation, license, source, and version policy.

---

## 20. Final Design Statement

CTF Resolver should grow into a trustworthy investigation operating system for CTF work: broad enough to coordinate almost any useful analyzer, strict enough to protect the user’s machine and budget, and transparent enough to defend every conclusion before a jury.

Its most important feature is not the number of tools it can call. It is the discipline with which it decides, isolates, records, verifies, and explains those calls.

---

## 21. Prompt for ChatGPT to Start Implementing the Project

Copy the prompt below into a new ChatGPT/Codex development task with access to the repository.

```text
You are the lead engineer for “CTF Resolver,” a secure, extensible, AI-assisted
command-line system for authorized Capture the Flag challenges.

Before writing code:

1. Read PROJECT_VISION.md completely.
2. Inspect the entire repository, including hidden files and any AGENTS.md files.
3. Report the current repository state and identify existing user changes that must
   be preserved.
4. Create a short implementation plan for Phase 0 and the smallest useful portion
   of Phase 1. Do not attempt the entire vision in one change.
5. Record major architectural choices as concise Architecture Decision Records.

Primary implementation direction:

- Use Rust for the trusted CLI and control plane.
- Use a Cargo workspace with small crates or clearly separated modules.
- Keep third-party resolvers and experimental code out of the trusted process.
- Define versioned schemas for events, evidence, tool manifests, configuration,
  and plugin messages.
- Prefer pure, testable policy and validation functions.
- Treat challenge artifacts, filenames, archives, tool output, AI output, plugins,
  and web content as hostile.

First implementation milestone:

1. Create the Rust workspace and CLI skeleton.
2. Add commands:
   - ctf-resolver setup
   - ctf-resolver doctor
   - ctf-resolver tools list
   - ctf-resolver analyze <path> --no-ai
3. Define tools.yaml and its versioned schema.
4. Implement read-only tool discovery and version detection.
5. Implement a setup planner that displays missing tools and proposed official
   installation sources, but does not install anything until the user gives
   explicit confirmation.
6. Do not silently elevate privileges, pipe remote scripts into a shell, or let
   artifacts/AI responses select installation commands.
7. Implement streamed SHA-256 artifact ingestion into a content-addressed run
   directory. Never use an uploaded filename as an internal path.
8. Add a minimal append-only JSON Lines event journal.
9. Add basic deterministic analysis:
   - file size and hash
   - file-type detection
   - safe printable-string extraction
   - configurable flag-pattern scanning
10. Generate initial report.md and report.json files derived from journaled data.
11. Redact secrets and avoid logging sensitive environment values.
12. Add stable exit codes and actionable error messages.
13. Define, but do not yet populate, a versioned vulnerability-record schema and
    source-provenance schema that can later ingest CVE.org, NVD, CISA KEV, OSV,
    GitHub advisories, vendor advisories, and CTF relevance metadata.

Security requirements:

- Do not execute challenge binaries.
- Do not open challenge documents or media in host applications.
- Do not make network requests from analysis.
- Do not upload artifacts to AI or cloud services.
- Do not perform archive extraction until a quota-enforcing sandboxed extractor
  is implemented.
- Do not give a model or plugin arbitrary shell access.
- Make all filesystem destinations explicit and validated.
- Preserve originals as immutable artifacts.
- Use time, memory, file-size, and output-size limits when subprocess execution is
  introduced.
- If a security boundary is not yet implemented, fail closed with a clear message.

Engineering requirements:

- Preserve unrelated user changes.
- Use rustfmt and Clippy.
- Avoid unsafe Rust unless there is a documented, reviewed necessity.
- Add unit and integration tests for every security-relevant validation rule.
- Include adversarial tests for traversal filenames, oversized inputs, malformed
  manifests, command argument injection, secret redaction, and interrupted writes.
- Use atomic file replacement where corruption is possible.
- Pin dependencies with Cargo.lock.
- Add dependency, license, and vulnerability auditing configuration where practical.
- Keep stdout suitable for requested machine-readable output and send interactive
  progress to stderr.
- Do not hardcode current AI model names or prices.
- Do not hardcode a claim that a fixed CVE list is complete. Keep the curated CTF
  seed separate from the synchronized vulnerability corpus.

Process:

- Make small, reviewable changes.
- Explain any deviation from PROJECT_VISION.md before implementing it.
- Run the relevant formatter, linter, tests, and security checks.
- Inspect generated reports and artifacts.
- At completion, summarize:
  1. What was implemented
  2. Files changed
  3. Tests and checks run
  4. Known limitations
  5. Security properties achieved
  6. The next smallest recommended milestone

Do not claim completion merely because the project compiles. The milestone is
complete only when the CLI behavior, tests, error handling, journal, and generated
reports have been verified.
```
