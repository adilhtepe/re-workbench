# re-workbench mobile toolbox: static analysis of APK / AAB / IPA content.
#
# Assembled entirely from two digest-pinned images, with no downloads at build
# time, so it builds with --network none once both are pulled:
#
#   docker pull blacktop/ghidra@sha256:206756a6efabd18a4acc9e3c424ede3efe87abc0839e8fc1cbdc070d81ed2696
#   docker pull opensecurity/mobile-security-framework-mobsf@sha256:03343c048aa9991b264ecb6ebe702ef3fece00f17a080001e4371639947cc1c0
#   docker build --network none -t re-workbench-mobile:1 docker/mobile
#
# Versions: Ghidra 12.2 and Temurin JDK 25 (from blacktop/ghidra); jadx 1.5.6,
# apktool 3.0.3 (with its bundled aapt2), baksmali 3.0.8-dev, bundletool
# 1.17.2, apksigner, unzip 6.0 and CPython 3.13 (from MobSF).

FROM opensecurity/mobile-security-framework-mobsf@sha256:03343c048aa9991b264ecb6ebe702ef3fece00f17a080001e4371639947cc1c0 AS mobsf
# Gather everything into /stage here, so the final image gets only what it needs.
# Tool paths are relative to the MobSF image's WORKDIR and its mobsf user.
USER root
RUN ["python3", "-c", "import os,shutil,zipfile;\
T='mobsf/StaticAnalyzer/tools/';\
os.makedirs('/stage/opt/mobile');os.makedirs('/stage/usr/local/bin');os.makedirs('/stage/usr/local/lib');\
[shutil.copy(T+s,'/stage/opt/mobile/'+d) for s,d in (('apktool_3.0.3.jar','apktool.jar'),('baksmali-3.0.8-dev-fat.jar','baksmali.jar'),('bundletool-all-1.17.2.jar','bundletool.jar'),('apksigner.jar','apksigner.jar'))];\
shutil.copytree(os.path.expanduser('~mobsf/.MobSF/tools/jadx/jadx-1.5.6'),'/stage/opt/jadx');\
open('/stage/usr/local/bin/aapt2','wb').write(zipfile.ZipFile(T+'apktool_3.0.3.jar').read('prebuilt/linux/aapt2'));\
shutil.copy('/usr/bin/unzip','/stage/usr/local/bin/unzip');\
shutil.copy('/usr/local/bin/python3.13','/stage/usr/local/bin/python3.13');\
shutil.copy('/usr/local/lib/libpython3.13.so.1.0','/stage/usr/local/lib/');\
shutil.copytree('/usr/local/lib/python3.13','/stage/usr/local/lib/python3.13',ignore=shutil.ignore_patterns('site-packages','__pycache__','test','idlelib','tkinter','ensurepip'))"]

FROM blacktop/ghidra@sha256:206756a6efabd18a4acc9e3c424ede3efe87abc0839e8fc1cbdc070d81ed2696

COPY --from=mobsf /stage/ /
COPY tool.sh /opt/mobile/tool.sh
COPY entrypoint.sh /usr/local/bin/re-mobile

RUN set -eu; \
    ldconfig; ln -s python3.13 /usr/local/bin/python3; \
    chmod 0755 /opt/mobile/tool.sh /usr/local/bin/re-mobile /usr/local/bin/aapt2 /usr/local/bin/unzip /opt/jadx/bin/jadx; \
    for t in apktool baksmali bundletool apksigner; do ln -s /opt/mobile/tool.sh /usr/local/bin/$t; done; \
    ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx; \
    ln -s /ghidra/support/analyzeHeadless /usr/local/bin/analyzeHeadless; \
    aapt2 version; jadx --version; apktool --version; unzip -v >/dev/null; \
    python3 -c 'import zipfile, plistlib, hashlib, ssl, json'

# Java takes user.home from passwd, not $HOME: point both at the writable /tmp.
ENV HOME=/tmp JAVA_TOOL_OPTIONS=-Duser.home=/tmp
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/re-mobile"]
CMD ["versions"]
