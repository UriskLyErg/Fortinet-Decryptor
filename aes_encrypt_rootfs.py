LMAO


#!/usr/bin/env python3

from hashlib import sha256
from lief import ELF
from Crypto.Cipher import ChaCha20
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
import subprocess, sys
import base64
import struct
import asn1


if len(sys.argv)!=5:
    print("Usage: {} <root_to_encrypt> <AES_key> <AES_IV> <SIGNATURE>".format(sys.argv[0]))
    exit()
rootfs_in=sys.argv[1]
AES_key=sys.argv[2]
AES_IV=sys.argv[3]
signature=bytes.fromhex(sys.argv[4])

rootfs_encrypted=open(rootfs_in,"rb").read()

print("\nDecoded Decrypt Key:")
AES_key = bytes.fromhex(AES_key)
print(AES_key.hex())
print(len(AES_key))

print("\nIV:")
AES_IV = bytes.fromhex(AES_IV)
print(AES_IV.hex())
print(len(AES_IV))

#print("\nPosition Start:")
#print(hex_res[-82:])

#Code solution - extract IV, prep for AES ENC blk individual - RCX seems to increase each time by 12, not sure why (its pulled from)

rax_inc = 0

print("\nAES Increment Counter:")
for byte in AES_IV:
    byte = int(byte)
    high, low = byte >> 4, byte & 0x0F
    rax_inc = rax_inc ^ high
    rax_inc = rax_inc ^ low

if rax_inc == 0:
    rax_inc = 1

print(rax_inc)

outfile = open("{}_rootfs_decrypted.gz".format(rootfs_in),"wb")
i=0

while i <= len(rootfs_encrypted):
    cipher = AES.new(AES_key, AES.MODE_OFB, iv=AES_IV)
    out_cipher = cipher.decrypt(rootfs_encrypted[i:i+16])
    outfile.write(out_cipher)
    #print(out_cipher.hex())

    tmp_AES_IV = struct.pack('<Q',(struct.unpack('>Q',AES_IV[-8:])[0]))
    #print(tmp_AES_IV.hex())
    tmp_AES_IV = struct.unpack('>Q',tmp_AES_IV)[0]
    #print(tmp_AES_IV)
    tmp_AES_IV += rax_inc
    #print(tmp_AES_IV)
    tmp_AES_IV =  struct.pack('<Q',tmp_AES_IV)
    AES_IV = AES_IV[:8] + tmp_AES_IV
    #print(AES_IV.hex())

    #print("Second Enc:")
    i+=16

print("\nFinished With:")
remaining_len = len(rootfs_encrypted) - i
cipher = AES.new(AES_key, AES.MODE_OFB, iv=AES_IV)
print("Full AES_Enc:")
print(i)
print("Final IV:")
print(AES_IV.hex())
print("Last Bits Encrypted:")
last_part = rootfs_encrypted[i:]
print(last_part.hex())
print("Remaining Length:")
print(remaining_len)
out_cipher = cipher.decrypt(last_part)
outfile.write(out_cipher[:remaining_len])
print("Out Cipher Remaining Len:")
print(out_cipher[:remaining_len].hex())
print("Out Cipher:")
print(out_cipher.hex())

outfile.write(signature)

