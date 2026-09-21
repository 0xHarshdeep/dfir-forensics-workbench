# Volatility 3 triage runbook (memory.vmem / .raw)
# Install: pip install volatility3 | Image profile: `vol -f mem.raw windows.info`

# 1. OS + processes (find unlinked/hollowed)
vol -f mem.raw windows.info
vol -f mem.raw windows.pslist        # compare with psscan for hidden
vol -f mem.raw windows.psscan
vol -f mem.raw windows.malfind       # T1055 DLL injection / hollowed regions
vol -f mem.raw windows.dlllist --pid <PID>

# 2. C2 channels
vol -f mem.raw windows.netscan       # ESTABLISHED to external IP = C2 suspect
vol -f mem.raw windows.netstat

# 3. Credentials / persistence
vol -f mem.raw windows.hashdump      # SAM hashes (lab only, authorized)
vol -f mem.raw windows.lsadump
vol -f mem.raw windows.autoruns

# 4. Timeline + strings for IOC extractor
vol -f mem.raw windows.timeliner --create-bodyfile > bodyfile.txt
strings mem.raw > strings.txt
python3 ../tools/ioc_extractor.py --input strings.txt --vt-key $VT_KEY

# 5. YARA sweep across processes
vol -f mem.raw windows.vadyarascan --yara-file ../yara/malware_detect.yar
yara ../yara/malware_detect.yar /mnt/disk-image/ -r
