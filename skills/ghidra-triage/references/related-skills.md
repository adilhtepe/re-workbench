# Related reverse-engineering skills (optional, not bundled)

re-workbench provides the Ghidra and lief tooling. For technique depth on one
kind of artifact, other skill collections go further. None of them ships with
this plugin and they may not be installed: use one only if its name appears in
the list of available skills in this session, and never tell the user a skill
exists on their machine without seeing it there. If a useful one is missing,
name it as something they could install and carry on with the tools you have.

The names below come from the `anthropic-cybersecurity-skills` collection and
the `reverse-engineering` plugin (marked "plugin").

## Malware
- `reverse-engineering-malware-with-ghidra` — Ghidra workflow for samples
- `analyzing-golang-malware-with-ghidra` — Go runtime, string recovery
- `reverse-engineering-rust-malware` — Rust binaries
- `reverse-engineering-dotnet-malware-with-dnspy` — .NET / IL (Ghidra is the
  wrong tool for managed code)
- `reverse-engineering-ransomware-encryption-routine` — crypto-routine review
- `analyzing-cobalt-strike-beacon-configuration`, `extracting-config-from-agent-tesla-rat`
  — configuration extraction
- `analyzing-linux-elf-malware`, `performing-static-malware-analysis-with-pe-studio`
- `analyzing-bootkit-and-rootkit-samples`, `analyzing-uefi-bootkit-persistence`
- `performing-malware-triage-with-yara`

## Unpacking and deobfuscation
- `analyzing-packed-malware-with-upx-unpacker` — when `triage` reports
  `packer_indicators`
- `analyzing-malware-sandbox-evasion-techniques`; (plugin) `anti-reversing-techniques`
- `deobfuscating-javascript-malware`, `deobfuscating-powershell-obfuscated-malware`
- `analyzing-macro-malware-in-office-documents`, `analyzing-pdf-malware-with-pdfid`

## Firmware and embedded
- `performing-firmware-extraction-with-binwalk` — when binwalk is installed
- `performing-firmware-malware-analysis` — embedded backdoors
- `performing-plc-firmware-security-analysis` — PLC / ICS
- `auditing-uefi-firmware-with-chipsec` — SPI flash and UEFI configuration

## Mobile
- `reverse-engineering-android-malware-with-jadx`, `analyzing-android-malware-with-apktool`
- `performing-android-app-static-analysis-with-mobsf`
- `reverse-engineering-ios-app-with-frida`, `analyzing-ios-app-security-with-objection`

## Memory forensics
- `analyzing-memory-dumps-with-volatility`, `performing-memory-forensics-with-volatility3`
- `extracting-credentials-from-memory-dump`, `analyzing-linux-kernel-rootkits`
- (plugin) `memory-forensics`

## Protocols and exploitation analysis
- (plugin) `protocol-reverse-engineering` — proprietary protocol dissection
- `analyzing-network-traffic-of-malware`, `analyzing-network-covert-channels-in-malware`
- `performing-binary-exploitation-analysis`, `analyzing-heap-spray-exploitation`

## Dynamic analysis
- `performing-automated-malware-analysis-with-cape`,
  `analyzing-malware-behavior-with-cuckoo-sandbox`,
  `performing-dynamic-analysis-with-any-run` — re-workbench is static only;
  these cover running the sample
