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
    print("Usage: {} <flatkc.elf> <rootfs.gz> <0xstartaddr> <0xstopaddr>".format(sys.argv[0]))
    exit()
filename=sys.argv[1]
rootfs_in=sys.argv[2]
start_addr=sys.argv[3]
stop_addr=sys.argv[4]
rootfs_out='rootfs_decrypted.gz'

e=ELF.parse(filename)
print(filename)
cmd="objdump -Mintel -d --start-address={} --stop-address={} --insn-width=8 {} |grep -B3 '_update'|grep -v rdi|grep -v call|grep :|cut -d'\t' -f3".format(start_addr,stop_addr,filename)
lines=subprocess.check_output(cmd, shell=True)
print("SHA256:")
print(lines)
lines = lines.decode().split("\n")
groups=zip(*[iter(lines)]*2)
data=[]
for i in groups:
    vals={}
    for j in i:
        print(j, i)
        if "edx" in j:
            vals["edx"]=int(j.split(",")[-1],16)
        elif "rsi" in j:
            vals["rsi"]=int(j.split(",")[-1],16)
        else:
            print("Unexpected instruction!")
            exit(1)
    if "edx" in vals and "rsi" in vals:
        data.append(vals)
    else:
        print("Failed to find instructions")
        exit(2)

assert len(data)>=4, "failed to find all values"
sha=sha256()
print(hex(data[0]['rsi']), hex(data[0]['edx']))
print(hex(data[1]['rsi']), hex(data[1]['edx']))
print(hex(data[2]['rsi']), hex(data[2]['edx']))
print(hex(data[3]['rsi']), hex(data[3]['edx']))
sha.update(bytes(e.get_content_from_virtual_address(data[0]['rsi'], data[0]['edx'])))
sha.update(bytes(e.get_content_from_virtual_address(data[1]['rsi'], data[1]['edx'])))
key=sha.digest()
sha=sha256()
sha.update(bytes(e.get_content_from_virtual_address(data[2]['rsi'], data[2]['edx'])))
sha.update(bytes(e.get_content_from_virtual_address(data[3]['rsi'], data[3]['edx'])))
iv=sha.digest()

print("Key: "+key.hex())
print("IV: "+iv.hex())

cmd="objdump -Mintel -d --start-address={} --stop-address={} --insn-width=8 {} |grep -B4 '_docrypt'|grep -v rsi|grep -v rdi|grep -v call|grep :|cut -d'\t' -f3".format(start_addr,stop_addr,filename)
lines=subprocess.check_output(cmd, shell=True)
print("PUBKEY LOCATION:")
print(lines)
lines = lines.decode().split("\n")
groups=zip(*[iter(lines)]*2)
data=[]
for i in groups:
    vals={}
    for j in i:
        print(j, i)
        if "ecx" in j:
            vals["edx"]=int(j.split(",")[-1],16)
        elif "rdx" in j:
            vals["rsi"]=int(j.split(",")[-1],16)
        else:
            print("Unexpected instruction!")
            exit(1)
    if "edx" in vals and "rsi" in vals:
        data.append(vals)
    else:
        print("Failed to find instructions")
        exit(2)
#bytes(e.get_content_from_virtual_address(pubkey_loc, num Bytes))

assert len(data)>=1, "failed to find all values"
pubkey = bytes(e.get_content_from_virtual_address(data[0]['rsi'], data[0]['edx']))

shortiv=iv[:16]
print("Short IV: "+shortiv.hex())

chacha=ChaCha20.new(key=key, nonce=shortiv[4:])
counter=int.from_bytes(shortiv[:4],'little')
chacha.seek(counter*64)

ciphertext=open(rootfs_in,"rb").read()
signature=ciphertext[-256:]
print("\nSignature")
print(signature.hex())

print("\nRootFS Hash")
rootfs_encrypted = ciphertext[:-256]
sha=sha256()
sha.update(rootfs_encrypted)
rootfs_hash = sha.digest()

print(rootfs_hash.hex())

print("\nPubkey")
plainkey = chacha.decrypt(pubkey)
#print("\nHexKey")
#print(pubkey.hex())
#print("\nDecodedHex Key")
#print(plainkey.hex())
#print("\nDecoded PubKey")
print(base64.b64encode(plainkey))


decoder = asn1.Decoder()
decoder.start(plainkey)
tag, value = decoder.read()
decoder.start(value)
tag, nonce = decoder.read()
print("Nonce:")
print(nonce)
tag, exponent = decoder.read()
print("Exponent:")
print(exponent)

# Nonce extracted from PubKey - To do, work out a parser for this automatically.
#nonce = 19567759977523839728610443059870184185030944223924693091324996338909594794674894683381921609974286638192702968192154477262177853276114057200601073481879715484551822118459224586587641874362491302308395419607622798113422370348051430651718764295665186734056952250678507351674435148996271150369897926458080953124666761262398544491694523252035509617293418319537402941648217984885508560091111409346258142723319056512915285794141179782412368294440886652888115821378641930532018873802157117698477383749570070752708779258943142825839838152050369825880106850619777611159307352193801938423959662181104613905463973915274153504893

#exponent = 0x10001

res = pow(int.from_bytes(signature), exponent, nonce)
hex_res = hex(res)
print("\nDecoded Signature:")
print(hex_res)


#print("\nStarting Bytes:")
#print(rootfs_encrypted[:32].hex())

# - 96 is -0x31 from the end of the file. We're pulling back "49" positions but times 2 because I converted from numbers into a hex string/array hence 64 chars = 32 bytes of hex'
print("\nDecoded Decrypt Key:")
key_pos = len(hex_res) - int(input("Enter KEY Position: "))
print(key_pos)
AES_key = bytes.fromhex(hex_res[key_pos:(key_pos+64)])
print(AES_key.hex())
print(len(AES_key))

print("\nIV:")
iv_pos = len(hex_res) - int(input("Enter IV Position: "))
print(iv_pos)
AES_IV = bytes.fromhex(hex_res[iv_pos:(iv_pos+32)])
print(AES_IV.hex())
print(len(AES_IV))

#print("\nPosition Start:")
#print(hex_res[-82:])

#Code solution - extract IV, prep for AES ENC blk individual - RCX seems to increase each time by 12, not sure why (its pulled from)

rax_inc = 0

print("\nAES Counter:")
for byte in AES_IV:
    byte = int(byte)
    high, low = byte >> 4, byte & 0x0F
    rax_inc = rax_inc ^ high
    rax_inc = rax_inc ^ low

if rax_inc == 0:
    rax_inc = 1

print(rax_inc)

outfile = open("{}_rootfs_encrypted.gz".format(filename),"wb")
i=0

#not fully sure where this comesfrom, but seems to be counter increase for AES
#rax_inc = 12
while i <= len(rootfs_encrypted):
    cipher = AES.new(AES_key, AES.MODE_OFB, iv=AES_IV)
    out_cipher = cipher.encrypt(rootfs_encrypted[i:i+16])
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
out_cipher = cipher.encrypt(last_part)
outfile.write(out_cipher[:remaining_len])
print("Out Cipher Remaining Len:")
print(out_cipher[:remaining_len].hex())
print("Out Cipher:")
print(out_cipher.hex())

