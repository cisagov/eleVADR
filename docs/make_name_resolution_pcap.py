import struct, ipaddress, sys
def mac(s): return bytes(int(x,16) for x in s.split(":"))
def csum(b):
    if len(b)%2: b+=b"\0"
    t=sum(struct.unpack("!%dH"%(len(b)//2),b)); t=(t&0xffff)+(t>>16); t=(t&0xffff)+(t>>16); return (~t)&0xffff
def ipv4(src,dst,payload,ident):
    h=struct.pack("!BBHHHBBH4s4s",0x45,0,20+len(payload),ident&0xffff,0,64,17,0,ipaddress.ip_address(src).packed,ipaddress.ip_address(dst).packed)
    h=h[:10]+struct.pack("!H",csum(h))+h[12:]; return h+payload
def udp(sp,dp,data): return struct.pack("!HHHH",sp,dp,8+len(data),0)+data
def eth(dst,src,p): return mac(dst)+mac(src)+struct.pack("!H",0x0800)+p
def dns_name(n): return b"".join(bytes([len(p)])+p.encode() for p in n.split("."))+b"\0"
def dns_q(n,tx,flags=0x0000): return struct.pack("!HHHHHH",tx,flags,1,0,0,0)+dns_name(n)+struct.pack("!HH",1,1)
def dns_r(n,tx,ip,flags=0x8400):
    return struct.pack("!HHHHHH",tx,flags,1,1,0,0)+dns_name(n)+struct.pack("!HH",1,1)+b"\xc0\x0c"+struct.pack("!HHIH",1,1,30,4)+ipaddress.ip_address(ip).packed
def nb_enc(n):
    n=(n.upper()+" "*16)[:15]+"\x20"; return b"\x20"+b"".join(bytes([0x41+(c>>4),0x41+(c&15)]) for c in n.encode())+b"\0"
def nbns_q(n,tx): return struct.pack("!HHHHHH",tx,0x0110,1,0,0,0)+nb_enc(n)+struct.pack("!HH",0x20,1)
def nbns_r(n,tx,ip): return struct.pack("!HHHHHH",tx,0x8500,0,1,0,0)+nb_enc(n)+struct.pack("!HHIH",0x20,1,300,6)+struct.pack("!H",0)+ipaddress.ip_address(ip).packed
V=[("10.9.0.10","02:00:00:00:09:10"),("10.9.0.11","02:00:00:00:09:11")]
ATT=("10.9.0.66","02:00:00:00:09:66"); LEG=("10.9.0.20","02:00:00:00:09:20")
pk=[]; t=1000.0; ident=1; tx=100
def add(src,sm,dst,dm,sp,dp,data):
    global t,ident
    pk.append((t,eth(dm,sm,ipv4(src,dst,udp(sp,dp,data),ident)))); t+=0.05; ident+=1
names=["fileshare","backup","printer","wpad","hr-server","payroll"]
for i,n in enumerate(names):
    v=V[i%2]; tx+=1; vp=50000+i
    # LLMNR (victim -> multicast 5355; responder unicasts back from 5355)
    add(v[0],v[1],"224.0.0.252","01:00:5e:00:00:fc",vp,5355,dns_q(n,tx))
    add(ATT[0],ATT[1],v[0],v[1],5355,vp,dns_r(n,tx,ATT[0]))
    if i==0: add(LEG[0],LEG[1],v[0],v[1],5355,vp,dns_r(n,tx,LEG[0]))      # second responder, same name
    # NBT-NS (victim broadcasts from 137 -> 137; responder replies 137 -> 137)
    tx+=1
    add(v[0],v[1],"10.9.0.255","ff:ff:ff:ff:ff:ff",137,137,nbns_q(n,tx))
    add(ATT[0],ATT[1],v[0],v[1],137,137,nbns_r(n,tx,ATT[0]))
    if i==0: add(LEG[0],LEG[1],v[0],v[1],137,137,nbns_r(n,tx,LEG[0]))
    # mDNS (query to 224.0.0.251:5353; response multicast from 5353)
    tx+=1
    add(v[0],v[1],"224.0.0.251","01:00:5e:00:00:fb",5353,5353,dns_q(n+".local",tx))
    add(ATT[0],ATT[1],"224.0.0.251","01:00:5e:00:00:fb",5353,5353,dns_r(n+".local",tx,ATT[0]))
with open(sys.argv[1],"wb") as f:
    f.write(struct.pack("<IHHiIII",0xa1b2c3d4,2,4,0,0,65535,1))
    for ts,d in pk: f.write(struct.pack("<IIII",int(ts),int((ts%1)*1e6),len(d),len(d)))+f.write(d) if False else (f.write(struct.pack("<IIII",int(ts),int((ts%1)*1e6),len(d),len(d))),f.write(d))
print(len(pk),"packets")
