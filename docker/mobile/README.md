# Mobile RE toolbox image

The Android tools behind `mobile_manifest`, `mobile_resources` and
`mobile_unpack`, also usable on their own from a shell.

## Build

```
docker pull blacktop/ghidra@sha256:206756a6efabd18a4acc9e3c424ede3efe87abc0839e8fc1cbdc070d81ed2696
docker pull opensecurity/mobile-security-framework-mobsf@sha256:03343c048aa9991b264ecb6ebe702ef3fece00f17a080001e4371639947cc1c0
docker build --network none -t re-workbench-mobile:1 docker/mobile
```

Run from the repository root. About 2.2 GB on disk, of which the Ghidra base is
1.9 GB. linux/amd64 only.

| tool | version | taken from |
| --- | --- | --- |
| Ghidra (`analyzeHeadless`), Temurin JDK | 12.2, 25 | `blacktop/ghidra` (base image) |
| jadx | 1.5.6 | MobSF |
| apktool, and `aapt2` from inside it | 3.0.3 | MobSF |
| baksmali | 3.0.8-dev | MobSF |
| bundletool | 1.17.2 | MobSF |
| apksigner | 0.9 | MobSF |
| python3 (standard library only), unzip | 3.13, 6.0 | MobSF |

### Why assemble from two images

Both are digest-pinned, so the build is reproducible and needs no network and no
list of download URLs and checksums to maintain. Starting from the MobSF image
instead would ship its whole web application (2.6 GB) plus Ghidra on top.

### Not included

`dexdump`, `dex2jar` and androguard: neither source image ships them. jadx
covers DEX to Java, baksmali covers DEX disassembly, and apktool with aapt2
covers the manifest and resources.

## Use

The container has no default access to your files: mount a directory that holds
a copy of the sample, and keep it off the network.

```
mkdir work && cp app.apk work/
alias remobile='docker run --rm --network none --cap-drop ALL --user "$(id -u):$(id -g)" -v "$PWD/work:/work" re-workbench-mobile:1'

remobile                                   # versions
remobile jadx -d jadx app.apk
remobile apktool d -p /tmp/fw -o apktool app.apk
remobile aapt2 dump badging app.apk
remobile apksigner verify -v --print-certs app.apk
remobile baksmali d app.apk -o smali
remobile analyzeHeadless /tmp p -import lib.so -deleteProject
```

## Smoke test

No downloaded sample is needed: apktool in the image can build a
tiny APK from a manifest and a smali class you write yourself
(`apktool b <dir>`, with `usesFramework: {ids: [1]}` in `apktool.yml` and
`-p /tmp/fw`), and `keytool` plus `apksigner` sign it. Run the five `mobile_*`
tools on the result.
