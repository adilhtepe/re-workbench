---
name: firmware-recon
description: Reconnaissance, unpacking and secret-hunting on firmware images, flash dumps and unknown blobs with the re-workbench tools (validated signature scan, entropy map, carving with in-process decompression, crypto-constant detection). Use this whenever the user hands over a firmware image, router/camera/IoT update file, flash or SPI dump, .bin/.img/.rom/.trx/.chk, or any blob of unknown format and wants to know what is inside, to unpack it, or to find hardcoded keys, passwords or endpoints — even if they only say "what's in this .bin", "unpack this image", "extract the filesystem", "is this encrypted", or "find the credentials".
---

# Firmware Recon

Map a firmware image, get its contents onto disk, and find what matters in it.
The re-workbench MCP server does the scanning and carving in pure Python, so
this works without binwalk; you read the map and decide where to cut.

All tools take an absolute `path`. Offsets are byte offsets into the file and
are accepted as hex (`0x1a0000`) or decimal.

## Workflow

1. **`scan_firmware(path)`** — the layout in one call.
   - `verdict`: plaintext, compressed, or encrypted, with the reasoning.
   - `signature_hits`: embedded objects by offset — squashfs, jffs2, cramfs,
     ubifs, ext, cpio, gzip/xz/lzma/bzip2/zlib, uImage, device trees, TRX,
     ELF, PEM keys and certificates — each with the size its own header
     declares when it has one. Hits are validated against the header, not just
     the magic bytes, so a hit is worth acting on. `type_counts` gives the
     totals and `hits_omitted` says how many repeats of a type were left out:
     a firmware full of gzip members still shows you its one squashfs.
   - `high_entropy_regions`: merged runs of compressed or encrypted data.
     `entropy_profile` is the whole image in 32 slices.

2. **Sketch the layout by offset.** The usual shape is
   `[bootloader] [kernel: uImage + compressed payload] [rootfs] [config/nvram]`.
   Put the hits on that model; gaps and a low-entropy start are worth a
   `hexdump(path, offset)` to see what the header says.

3. **`carve(path, offset)`** each object. The size comes from the object's
   header where there is one, the piece is written to `<image>.extracted/`,
   and compressed streams are decompressed for you and identified
   (`looks_like`) — a kernel that turns out to hold a cpio initramfs shows up
   here. For a filesystem the result carries `extract_commands`: the exact
   command for whichever extractor is installed (unsquashfs, jefferson, 7z,
   unblob, binwalk). Run it in the shell; if none is installed, tell the user
   which one to install rather than guessing at the format by hand.

4. **Strings, filtered** — on the image and on every carved piece.
   `list_strings(path, kind="interesting")` first, then `pattern=` for what you
   are hunting:
   - credentials: `(?i)passw|admin|root:|telnet|login`
   - keys and tokens: `BEGIN|(?i)secret|token|api[_-]?key`
   - endpoints: `https?://|mqtt|\b\d+\.\d+\.\d+\.\d+\b`
   - boot config: `bootargs|bootcmd|console=|mtdparts`
   On a large image, run these on the carved pieces rather than the whole
   file: the results are smaller and each hit already belongs to a component.
   `find_crypto(path)` names the algorithms present by their constants (AES
   S-boxes, SHA/MD5 initializers, CRC tables…) — on a bootloader it tells you
   how the rest of the image is protected.

5. **Take the ELF binaries from the extracted root filesystem to
   `ghidra-triage`** — the web server (`httpd`, `lighttpd`, `goahead`, `uhttpd`)
   and the vendor's own daemons first. That is where the exploitable logic and
   the hardcoded secrets that strings alone did not show live.

## Reading the result

- **Encrypted verdict, no hits.** The whole image is encrypted or
  vendor-packed. The filesystem is not reachable from here; the route is the
  code that decrypts it — a plaintext first-stage loader at the start of this
  image, or the updater in an older, unencrypted release of the same firmware.
  Say this plainly instead of carving noise.
- **Entropy dips inside a high-entropy run** usually mark boundaries between
  concatenated compressed sections — good offsets to try.
- **A hit without a size** (raw gzip, lzma) is carved to end of file; the
  decompressor stops at the end of the stream, so the decompressed output is
  what to trust, not the carved length.
- **A raw-architecture blob** (no ELF header) can still go to Ghidra:
  `analyze(path, language="ARM:LE:32:v7", base_address="0x80000000")`. The load
  address is often in the uImage header that `scan_firmware` reported.

## Reporting

```
# <image> — firmware recon
Size / verdict: ... (plaintext | compressed | encrypted — why)
Layout (by offset):
  0x0        <bootloader?>
  0x<off>    uImage (kernel, <compression>)
  0x<off>    squashfs (rootfs, <size>)   -> extracted to <dir>
Secrets found: <credentials / keys / URLs, each with file and offset>
Crypto in use: ...
Binaries to reverse next: <paths inside the rootfs, and why each>
Not done / blocked: <e.g. no extractor installed, region encrypted>
```

## Scope

For firmware the user owns or is authorized to assess: their own device, a
client engagement, published research targets, CTFs. Extracting and reading is
analysis. If real secrets turn up — live keys, credentials for someone else's
fleet — tell the user to rotate or report them, and do not use them against
live systems.
