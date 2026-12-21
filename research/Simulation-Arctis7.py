"""Test V4 hors ligne, Python 3.10+. Exécuter avec python Simulation-Arctis7.py
Lecture du fichier officiel de GG. Aucun accès USB ni enregistrement de firmware.
Interprétation expérimentale de fragments de code. Les mesures sont injectées.
"""
from pathlib import Path
import hashlib
if not __debug__:
 raise SystemExit("Exécuter sans l'option -O pour activer les contrôles.")
source=Path(r"C:\Program Files\SteelSeries\GG\apps\engine\firmware\272110254\firmware-arctis-7-2018-rx-v1.19.0.ef")
raw=source.read_bytes()
if hashlib.sha256(raw).hexdigest()!="9266d571986de83b0fcb16b63169c39cf2707852a9ece416eed28e6bdf5e724e":
 raise SystemExit("Version du fichier différente de la version étudiée.")
stock=bytes(int(line[:2],16) for line in raw.splitlines())
def run(fw,start,end,m,val):
 r=[0]*8;r[5]=val
 z=c=None
 pc=start
 for _ in range(100):
  if pc==end:return
  x=fw[pc]; k=x&7; pc+=1
  n=fw[pc];addr=n+fw[pc+1]*256
  if x==0xbc:pc=addr-0xadf9;continue
  if x in (0x90,0x91,0x98,0x99):
   cond=c if x in (0x99,0x91) else z
   assert cond!=None
   pc+=1+((n if n<128 else n-256) if cond==(x>=0x98) else 0);continue
  if x in range(0xc8,0xd0):m[addr]=r[k];pc+=2;continue
  if x in range(0xe0,0xe8):r[k]=n;pc+=1
  elif x in range(0xe8,0xf0):r[k]=m[addr];pc+=2
  elif x<=7:r[k]=(r[k]+1)&255
  else:
   if x==0x51:r[0]=(r[0]+r[1])&255
   elif x==0x10:pass
   elif x==0x19:r[0]|=r[1]
   elif x in (0x29,0x2b):r[0]^=r[k]
   elif x==0x28:r[0]=0
   elif x in (0x79,0x7a):c=r[0]>=r[k];z=r[0]==r[k];continue
   elif x==0x4c:v=r[0]-r[4]-(not c);r[0]=v&255
   elif x in (0x15,):r[0]=r[k]
   elif x==0x74:r[4]=r[0]
   else:raise Exception(hex(pc-1),hex(x))
   k=0
  z=r[k]==0
 raise TimeoutError
def measure(fw,m,guess,plugged):
 m[0xeed7]=plugged
 run(fw,0x24ec,0x2559,m,guess)
 return m[0xedec]

fw=bytearray(stock)
assert stock[0x2960:0x297a].hex()=='e9ecede0ff29e9eded79980ae0ff c8ededc8eced900428c8eded'.replace(' ','')
fw[0x2960:0x297a]=bytes.fromhex("e1 65 e8 ec ed 79 99 07 e9 ed ed 51 00 98 05 e0 ff c8 ec ed c8 ed ed bc 73 d7")
fw[0x24ec:0x24fd]=bytes.fromhex("e1 65 15 79 99 67 e8 6f ed 90 24 e8 ed ed 90 1f 10")
assert len(stock)==len(fw) and fw[0x2559:0x255c].hex()=='8e8fb9'
def init(a,b,first):
 m={0xedec:a,0xeded:b,0xed6f:first,0xee49:7}
 run(fw,0x2960,0x297a,m,0)
 return m
# Les deux fonctions suivantes modélisent les sorties souhaitées en Python.
# Le protocole HID et la mémoire persistante ne sont pas émulés.
def display(m):
 return m[0xedec] if m[0xeded]==0 and m[0xedec]<=100 else None
def save(m):
 v=display(m)
 return None if v is None else (v,255-v)
for a in range(256):
 for b in range(256):
  m=init(a,b,1)
  good=a<=100 and a+b==255
  assert display(m)==(a if good else None)
  assert save(m)==((a,b) if good else None)
  if not good:assert m[0xedec]==m[0xeded]==255
print('65 536 paires vérifiées')
for old in [*range(101),255]:
 for flag in [0,1]:
  for mode in [0,1]:
   m=init(old,255-old,flag)
   for val in range(101,256):
    before=m.copy()
    measure(fw,m,val,mode)
    assert m==before|{0xeed7:mode}
   for v in range(101):
    n=m.copy()
    got=measure(fw,n,v,mode)
    expected=v if flag or old==255 else (max if mode else min)(v,old)
    assert got==expected and display(n)==expected and n[0xed6f]==0
    assert n[0xee49]==(1 if expected>=50 else 3 if expected>=20 else 2)
    assert display(init(*save(n),1))==expected
    if not flag and old!=255:
     orig=m.copy(); measure(stock,orig,v,mode);assert orig==n
print('63 240 lectures hors plage et 41 208 mesures valides vérifiées')
print('Sauvegarde | Indicateur | Mesure | Affichage | Écriture simulée')
for a,b,flag in [(18,18,1),(255,0,0),(18,237,1),(18,237,0)]:
 m=init(a,b,flag)
 for v in [255,101,79,78]:
  measure(fw,m,v,0)
  print((a,b),'|',flag,'|',v,'|',display(m) if display(m)!=None else 'inconnu','|',save(m) or 'aucune')
