#!/usr/bin/env python3
"""Exercise the actual PE machine code in Unicorn, with simulated CE APIs.
No OEM binaries and no real device access. This models behavior, not a CE OS.
"""
import pathlib,struct,json
import pefile
from unicorn import Uc,UC_ARCH_MIPS,UC_MODE_MIPS32,UC_MODE_LITTLE_ENDIAN,UC_HOOK_CODE
from unicorn.mips_const import *
import build as B
P=lambda *a:struct.pack('<'+'I'*len(a),*a)
PE=pathlib.Path(__file__).parent/'dist'/'XpLoiD_AVN.exe'
STUB=0x100000;STACK=0x200000;STOP=0x101f00
class CE:
 def __init__(self,width=800,height=480,answer=1,timer_ok=True,client=(740,406),register=True):
  self.u=Uc(UC_ARCH_MIPS,UC_MODE_MIPS32|UC_MODE_LITTLE_ENDIAN)
  self.u.mem_map(B.BASE,0x10000);self.u.mem_map(STUB,0x2000);self.u.mem_map(STACK,0x20000)
  pe=pefile.PE(str(PE));self.u.mem_write(B.BASE,pe.get_memory_mapped_image())
  self.stubs={}
  for ix,(name,ord_) in enumerate(B.API.items()):
   ea=STUB+ix*16;self.stubs[ea]=name
   self.u.mem_write(B.d.get('iat')+ix*4,P(ea))
   # actual MIPS jr ra ; nop
   self.u.mem_write(ea,P(0x03e00008,0))
  self.u.hook_add(UC_HOOK_CODE,self.hook)
  self.width=width;self.height=height;self.answer=answer;self.timer_ok=timer_ok;self.client=client;self.register=register
  self.calls=[];self.drawn=[];self.attrs=[];self.resources=set();self.quit=False;self.destroyed=False;self.next_handle=100
  self.window=0x8123;self.pending=[];self.wndproc=0;self.select=77;self.buf=""
 def reg(self,n):return self.u.reg_read(n)
 def set(self,n,x):self.u.reg_write(n,x&0xffffffff)
 def str(self,p):
  r=bytearray()
  if not p:return ''
  for i in range(600):
   c=self.u.mem_read(p+2*i,2)
   if c==b'\0\0':return r.decode('utf-16le')
   r+=c
  raise AssertionError('unbounded string')
 def word(self,addr):return struct.unpack('<I',self.u.mem_read(addr,4))[0]
 def new(self):
  self.next_handle+=1;self.resources.add(self.next_handle);return self.next_handle
 def hook(self,u,pc,size,user):
  if pc==STOP:u.emu_stop();return
  if pc not in self.stubs:return
  name=self.stubs[pc];g=[self.reg(x) for x in (UC_MIPS_REG_A0,UC_MIPS_REG_A1,UC_MIPS_REG_A2,UC_MIPS_REG_A3)]
  sp=self.reg(UC_MIPS_REG_SP);g.extend(self.word(sp+4*i) for i in range(4,12))
  self.calls.append((name,g[:]))
  ret=1
  if name=='GetSystemMetrics':ret=self.width if g[0]==0 else self.height
  elif name=='MessageBoxW':self.buf=self.str(g[1]);ret=self.answer
  elif name=='GetModuleHandleW':ret=B.BASE
  elif name in ('CreateSolidBrush','CreateFontIndirectW'):ret=self.new()
  elif name=='RegisterClassW':
   assert g[0]==B.d.get('wc')
   self.wndproc=self.word(g[0]+4);assert self.wndproc==B.a.labels['wndproc']
   assert self.word(g[0]+16)==B.BASE
   assert self.str(self.word(g[0]+36))=='XpLoiD_AVN_SAFE_01'
   ret=int(self.register)
  elif name=='CreateWindowExW':
   assert g[0]==0 and g[2]==B.d.get('title') and not(g[3]&0x80000000)
   assert g[4:8]==[17,8,756,434] and g[8]==0 and g[10]==B.BASE
   ret=self.window
  elif name=='GetClientRect':u.mem_write(g[1],P(0,0,*self.client))
  elif name=='SetTimer':assert g[:4]==[self.window,1,180000,0];ret=int(self.timer_ok)
  elif name=='GetMessageW':ret=0 # top-level loop exit simulated; test procedure separately
  elif name=='BeginPaint':assert g[0]==self.window;ret=0x66
  elif name=='DrawTextW':
   assert g[0]==0x66 and g[2]==0xffffffff
   x,y,xr,yr=struct.unpack('<4I',u.mem_read(g[3],16))
   assert 0<=x<xr<=740 and 0<=y<yr<=405
   self.drawn.append((self.str(g[1]),(x,y,xr,yr)))
  elif name=='GetFileAttributesW':
   s=self.str(g[0]);self.attrs.append(s)
   ret=0x10 if s==r'\MD' else (0x80 if s==r'\Storage Card3\CorePlayer\wolfNCU.exe' else 0xffffffff)
  elif name=='SelectObject':ret=self.select;self.select=g[1]
  elif name=='DeleteObject':
   assert g[0] in self.resources
   self.resources.remove(g[0])
  elif name=='DestroyWindow':assert g[0]==self.window;self.destroyed=True
  elif name=='PostQuitMessage':self.quit=True
  elif name in ('InvalidateRect','EndPaint','KillTimer','ShowWindow','UpdateWindow','DefWindowProcW'):assert g[0]==self.window
  self.set(UC_MIPS_REG_V0,ret)
 def run(self,fn,args=()):
  self.set(UC_MIPS_REG_SP,STACK+0x10000);self.set(UC_MIPS_REG_RA,STOP)
  for r,v in zip((UC_MIPS_REG_A0,UC_MIPS_REG_A1,UC_MIPS_REG_A2,UC_MIPS_REG_A3),args):self.set(r,v)
  self.u.emu_start(B.a.labels[fn],STOP+4,count=3000000)
  assert self.reg(UC_MIPS_REG_PC)==STOP,'function did not return'
  assert self.reg(UC_MIPS_REG_SP)==STACK+0x10000
 def event(self,msg,w=0,l=0):self.run('wndproc',(self.window,msg,w,l))
 def paint(self):self.drawn=[];self.attrs=[];self.event(0xf);return [s for s,_ in self.drawn]
 def tap(self,x,y):self.event(0x202,0,(y<<16)|x)
 def page(self):return self.word(B.d.get('page'))

def main():
 results=[]
 def ok(s):results.append(s);print('PASS',s)
 pe=pefile.PE(str(PE));assert pe.FILE_HEADER.Machine==0x166 and pe.OPTIONAL_HEADER.Subsystem==9
 actual={e.ordinal for i in pe.DIRECTORY_ENTRY_IMPORT for e in i.imports}
 assert actual==set(B.API.values());assert len(pe.DIRECTORY_ENTRY_IMPORT)==1
 assert all(not (s.Characteristics&0x20000000 and s.Characteristics&0x80000000) for s in pe.sections)
 assert not any(x in B.API for x in ('WriteFile','CreateFileW','CreateProcessW','RegSetValueExW','DeviceIoControl','LoadLibraryW','SetWindowsHookExW','VirtualProtect'))
 ok('PE MIPS/CE, exact read-only/UI API allowlist, no RWX section')
 ce=CE(answer=2);ce.run('entry');assert not any(n=='CreateWindowExW' for n,_ in ce.calls);ok('Cancel exits before opening a window')
 ce=CE(width=640);ce.run('entry');assert not any(n=='RegisterClassW' for n,_ in ce.calls);ok('Smaller display refuses to open')
 ce=CE(timer_ok=False);ce.run('entry');assert ce.destroyed and not ce.resources and not any(n=='ShowWindow' for n,_ in ce.calls);ok('Timer failure closes without displaying UI')
 ce=CE(client=(680,390));ce.run('entry');assert ce.destroyed and not ce.resources;ok('Too-small client area fails closed')
 ce=CE(register=False);ce.run('entry');assert not ce.resources;ok('Registration failure frees GDI resources')
 ce=CE();ce.run('entry');assert not ce.resources;ok('Entry creates normal non-topmost window, timer and event loop')
 # Instantiate simulated GDI resources for window callbacks during mock event-loop tests.
 for name in ['fontBig','fontMed','fontSmall','brushBg','brushCard','brushBlue','brushRule']:
  ce.u.mem_write(B.d.get(name),P(ce.new()))
 txt=ce.paint();assert 'XpLoiD AVN' in txt and 'Независимая оболочка' in txt;assert not ce.attrs;ok('Home paint displays actual Russian text')
 ce.tap(29,200);assert ce.page()==1;txt=ce.paint();assert '\\MD' in txt and len(ce.attrs)==6 and txt.count('Найден')==1 and txt.count('Не найден')==5
 ce.tap(560,130);assert ce.calls[-1][0]=='InvalidateRect';ok('USB tile, path checking, statuses, refresh')
 ce.tap(380,74);assert ce.page()==2;txt=ce.paint();assert 'WolfNCU' in txt and txt.count('Найден')==1 and txt.count('Не найден')==1 and len(ce.attrs)==2
 ok('Media page checks fixed paths only; no app starts')
 ce.tap(570,74);assert ce.page()==3;txt=ce.paint();assert 'CarPlay / Android Auto' in txt and 'Bluetooth HD' in txt and not ce.attrs
 ok('Project page is explicitly planned, not simulated hardware support')
 ce.tap(723,350);assert ce.page()==3;ok('Touch outside controls does nothing')
 ce.event(0x113,2);assert not ce.destroyed;ce.event(0x113,1);assert ce.destroyed
 ce.event(2);assert ce.quit;ok('Timer and destroy return control to the shell')
 ce.destroyed=False;ce.tap(625,22);assert ce.destroyed;ok('Exit button closes own window only')
 return results
if __name__=='__main__':
 results=main()
 (PE.parent/'TEST_RESULTS.txt').write_text('Machine-code emulation with simulated WinCE API (not real hardware)\n'+'\n'.join('PASS: '+x for x in results)+'\n',encoding='utf-8')
