# Fortinet-Decryptor
Decrypt and Encrypt rootfs.gz for fortinet research

Randorisec wrote a tool for this at the same time I was, but I can finally releasing mine.
https://blog.randorisec.fr/fortigate-rootfs-decryption/

Following on from Bishop Fox's adventures (https://bishopfox.com/blog/further-adventures-in-fortinet-decryption) fortinet decided to change their decryption a little bit.

These tools provide functionality to decrypt and encrypt a rootfs.gz file for further research.
Currently works on all versions (That use signature validation encryption) upto 7.6.4


Key things to know:

1. aes_decrypt needs a start/stop address for decompiling. There are a lot more sha256_updates overall, so find out the address from a decomipilation in ghidra. Provide a range that covers sha256_update and chacha_docrypt but don't include the sha256_update that checks the for signature validation.

2. This code supports different key/IV positions in the signature (I noticed 7.2.11 kernel had key/IV position flipped from 7.6.2) So the default values when asked are likely to be:
AES_KEY = 64 and AES_IV = 96 (For 7.6.x) or 
AES_KEY = 96 and AES_IV = 32 (For 7.2.x)

You will still need to skip over or null out the signature checks when you re-encrypt rootfs.gz
Oh and don't forget when you're modifying files on the image base that they may be protected with immutable attributes if you're code isn't being applied properly!
