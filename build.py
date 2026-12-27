#!/usr/bin/env python3
"""Build a standalone, fixed-base Windows CE 6 MIPS GUI without an SDK.
Only original code and documented Win32 calls. COREDLL ordinals cross-checked
against the user's local LAN1100EKTF map/import tables; no OEM files required.
"""
import struct, pathlib, hashlib, json
from datetime import datetime
OUT=pathlib.Path(__file__).parent/'dist'
BASE=0x10000
TEXT=0x1000
DATA=0x9000
R={'z':0,'v0':2,'v1':3,'a0':4,'a1':5,'a2':6,'a3':7,'t0':8,'t1':9,'t2':10,'t3':11,'t4':12,'t5':13,'t6':14,'t7':15,'s0':16,'s1':17,'s2':18,'s3':19,'s4':20,'s5':21,'s6':22,'s7':23,'t8':24,'t9':25,'sp':29,'ra':31}
API={'GetModuleHandleW':1177,'RegisterClassW':95,'CreateWindowExW':246,'ShowWindow':266,'UpdateWindow':267,'GetMessageW':861,'TranslateMessage':870,'DispatchMessageW':859,'DefWindowProcW':264,'PostQuitMessage':866,'DestroyWindow':265,'GetSystemMetrics':885,'MessageBoxW':858,'GetFileAttributesW':166,'SetTimer':875,'KillTimer':876,'CreateSolidBrush':931,'BeginPaint':260,'EndPaint':261,'FillRect':935,'SetBkMode':923,'SetTextColor':924,'DrawTextW':945,'SelectObject':921,'DeleteObject':912,'CreateFontIndirectW':895,'InvalidateRect':250,'GetClientRect':249}
P=lambda *a:struct.pack('<'+'I'*len(a),*a)
H=lambda *a:struct.pack('<'+'H'*len(a),*a)
align=lambda x,n:(x+n-1)//n*n
def color(h): return int(h[0:2],16)|(int(h[2:4],16)<<8)|(int(h[4:6],16)<<16)
class Data:
 def __init__(self):self.b=bytearray();self.labels={};self.pointers=[]
 def add(self,n,b):
  self.b.extend(b'\0'*(-len(self.b)%4)); self.labels[n]=BASE+DATA+len(self.b); self.b.extend(b); return n
 def space(self,n,size):return self.add(n,b'\0'*size)
 def string(self,n,s):return self.add(n,s.encode('utf-16le')+b'\0\0')
 def rect(self,n,x,y,w,h):return self.add(n,P(x,y,x+w,y+h))
 def get(self,n):return self.labels[n]
 def patch(self,n,off,value):struct.pack_into('<I',self.b,self.get(n)-BASE-DATA+off,value)
d=Data()
for n,k in [('page',4),('hinst',4),('hwnd',4),('wc',40),('msg',32),('paint',80),('client',16),('brushBg',4),('brushCard',4),('brushBlue',4),('brushRule',4),('fontBig',4),('fontSmall',4),('fontMed',4)]: d.space(n,k)
# CE LOGFONTW: five LONGs, eight BYTEs, 32 WCHAR face name.
for name,size,weight in [('lfBig',29,700),('lfMed',21,600),('lfSmall',17,400)]:
 d.add(name,struct.pack('<5i8B',-size,0,0,0,weight,0,0,0,1,0,0,0,0)+'Tahoma'.encode('utf-16le').ljust(64,b'\0'))
d.string('class','XpLoiD_AVN_SAFE_01');d.string('title','XpLoiD AVN | USB Safe')
d.string('small_display','Экран меньше 780 x 440. Приложение закрыто.')
d.string('fail','Не удалось открыть безопасное окно. Изменений нет.')
d.string('warn','Только на стоящем автомобиле. Программа не управляет магнитолой. Закроется автоматически через 3 минуты.')
d.string('timerfail','Не удалось создать таймер безопасности. Окно закрывается.')
d.string('present','Найден');d.string('absent','Не найден')
tabs=[('Главная',0),('USB',1),('Медиа',2),('Проект',3)]
for i,(s,_) in enumerate(tabs):d.string('tab'+str(i),s)
d.string('exit','ВЫХОД')
paths=[('MD',r'\MD'),('MD2',r'\MD2'),('USB Disk',r'\USB Disk'),('USB Disk2',r'\USB Disk2'),('Hard Disk',r'\Hard Disk'),('DiskB',r'\DiskB')]
apps=[('WolfNCU',r'\Storage Card3\CorePlayer\wolfNCU.exe'),('CorePlayer',r'\Storage Card3\CorePlayer\CorePlayer.exe')]
for i,(name,path) in enumerate(paths+apps):
 d.string('path'+str(i),path)
 d.string('pathlabel'+str(i),name)
# UI drawing specs used for original preview and actual executable
screens={0:[],1:[],2:[],3:[]}
COMMON=[]
def fill(items,x,y,w,h,brush='brushCard'):items.append(('fill',x,y,w,h,brush))
def label(items,s,x,y,w,h,size='fontSmall',c='dce7f1',center=False):items.append(('text',x,y,w,h,s,size,c,center))
fill(COMMON,0,0,740,405,'brushBg')
label(COMMON,'XpLoiD AVN',18,8,325,42,'fontBig','74c3ff')
label(COMMON,'SAFE USB  •  v0.1',325,10,250,37,'fontSmall','8fa8be')
fill(COMMON,596,10,120,38,'brushBlue');label(COMMON,'ВЫХОД',596,10,120,38,'fontMed','ffffff',True)
fill(COMMON,16,101,700,1,'brushRule')
for p in range(4):
 for i,(name,_) in enumerate(tabs):
  x=16+i*175
  fill(screens[p],x,55,164,37,'brushBlue' if p==i else 'brushCard')
  label(screens[p],name,x,55,164,37,'fontMed','ffffff',True)
 fill(screens[p],16,365,700,1,'brushRule')
 label(screens[p],'Только на стоянке • Автовыход через 3 мин • Без записи в память',16,371,700,25,'fontSmall','8fa8be',True)
s=screens[0]
label(s,'Независимая оболочка',18,111,680,33,'fontMed','ffffff')
label(s,'Штатные файлы и настройки не изменяются.',18,145,680,27,'fontSmall','8fa8be')
for x,title,sub,extra in [(18,'USB','Пути накопителей','Открыть список'),(255,'Медиа','Наличие плееров','Открыть каталог'),(492,'Проект','CarPlay и аудио HD','Открыть план')]:
 fill(s,x,190,224,142)
 label(s,title,x+12,199,200,40,'fontBig','74c3ff')
 label(s,sub,x+12,244,200,31,'fontSmall','dce7f1')
 label(s,extra,x+12,290,200,29,'fontSmall','8fa8be')
s=screens[1]
label(s,'USB и точки подключения',18,112,510,32,'fontMed','ffffff')
fill(s,552,111,164,36,'brushBlue');label(s,'Обновить',552,111,164,36,'fontSmall','ffffff',True)
label(s,'Проверка путей, а не определение USB-устройств.',18,148,680,25,'fontSmall','8fa8be')
for i,(name,_) in enumerate(paths):
 x=18+(i%2)*352;y=181+(i//2)*54
 fill(s,x,y,340,46);label(s,'\\'+name,x+10,y,190,46,'fontMed')
 s.append(('check',x+203,y,125,46,i,True))
s=screens[2]
label(s,'Мультимедиа',18,112,510,32,'fontMed','ffffff')
fill(s,552,111,164,36,'brushBlue');label(s,'Обновить',552,111,164,36,'fontSmall','ffffff',True)
for i,(name,path) in enumerate(apps):
 y=162+i*77;fill(s,18,y,698,67)
 label(s,name,30,y+1,430,33,'fontMed','74c3ff');label(s,path,30,y+33,520,27,'fontSmall','8fa8be')
 s.append(('check',570,y+1,130,33,6+i,False))
label(s,'Запуск плееров отключён до проверки звука и выхода.',18,324,695,29,'fontSmall','8fa8be')
s=screens[3]
label(s,'Следующие модули',18,112,690,32,'fontMed','ffffff')
for i,(name,sub) in enumerate([('CarPlay / Android Auto','Нужен драйвер адаптера и проверка видеодекодирования'),('Bluetooth HD','Нужны VID:PID адаптера, драйвер и кодеки'),('FLAC / PEQ / Infinity','Нужно проверить путь PCM и управление громкостью')]):
 y=157+i*61;fill(s,18,y,698,54)
 label(s,name,30,y+1,670,26,'fontMed','74c3ff');label(s,sub,30,y+27,670,25,'fontSmall','dce7f1')
# Compile data for drawing commands
counter=0
def prepare(items):
 global counter
 res=[]
 for item in items:
  op,x,y,w,h,*extra=item; n='r'+str(counter);d.rect(n,x,y,w,h);counter+=1
  if op=='text':
   t='t'+str(counter);d.string(t,extra[0]);res.append((op,n,t,*extra[1:]))
  else:res.append((op,n,*extra))
 return res
ui_common=prepare(COMMON);ui={p:prepare(items) for p,items in screens.items()}
# Import descriptor, original thunk table, loader fills separate IAT.
d.space('importDesc',40);d.add('dll',b'COREDLL.dll\x00')
ordinals=list(API.items())
d.add('ilt',P(*[0x80000000|o for _,o in ordinals],0))
d.add('iat',P(*[0x80000000|o for _,o in ordinals],0))
for off,n in [(0,'ilt'),(12,'dll'),(16,'iat')]:d.patch('importDesc',off,d.get(n)-BASE)
class Asm:
 def __init__(self):self.code=[];self.labels={};self.fix=[]
 def lab(self,n):assert n not in self.labels,n;self.labels[n]=BASE+TEXT+4*len(self.code)
 def word(self,w):self.code.append(w&0xffffffff)
 def i(self,op,rs,rt,imm):self.word(op<<26|R[rs]<<21|R[rt]<<16|(imm&65535))
 def r(self,rs,rt,rd,fun,sh=0):self.word(R[rs]<<21|R[rt]<<16|R[rd]<<11|sh<<6|fun)
 def nop(self):self.word(0)
 def li(self,r,x):
  x&=0xffffffff
  if x<=32767 or x>=0xffff8000:self.i(9,'z',r,x)
  else:self.i(15,'z',r,x>>16);self.i(13,r,r,x)
 def addr(self,r,n):
  if n in d.labels:self.li(r,d.get(n))
  else:
   self.fix.append(('addr',len(self.code),n,r));self.i(15,'z',r,0);self.i(13,r,r,0)
 def mov(self,r,s):self.r(s,'z',r,0x21)
 def lw(self,r,base,off):self.i(35,base,r,off)
 def sw(self,r,base,off):self.i(43,base,r,off)
 def addi(self,r,s,off):self.i(9,s,r,off)
 def andi(self,r,s,val):self.i(12,s,r,val)
 def srl(self,r,s,bits):self.r('z',s,r,2,bits)
 def sltiu(self,r,s,val):self.i(11,s,r,val)
 def branch(self,op,r,s,label):self.fix.append(('branch',len(self.code),label,(op,r,s)));self.i(op,r,s,0);self.nop()
 def beq(self,r,s,label):self.branch(4,r,s,label)
 def bne(self,r,s,label):self.branch(5,r,s,label)
 def b(self,n):self.beq('z','z',n)
 def load(self,r,n):self.addr('t8',n);self.lw(r,'t8',0)
 def store(self,r,n):self.addr('t8',n);self.sw(r,'t8',0)
 def put(self,r,n,off):self.addr('t8',n);self.sw(r,'t8',off)
 def call(self,n,*args):
  # args: int, register name, or ('ptr', data/code label)
  for i,val in enumerate(args):
   r='a'+str(i) if i<4 else 't0'
   if isinstance(val,int):self.li(r,val)
   elif isinstance(val,tuple):self.addr(r,val[1])
   else:self.mov(r,val)
   if i>=4:self.sw(r,'sp',i*4)
  a=d.get('iat')+4*list(API).index(n)
  self.li('t9',a);self.lw('t9','t9',0);self.r('t9','z','ra',9);self.nop()
 def begin(self,regs):
  self.addi('sp','sp',-112);self.sw('ra','sp',108)
  for i,s in enumerate(regs):self.sw(s,'sp',104-4*i)
 def end(self,regs):
  for i,s in enumerate(regs):self.lw(s,'sp',104-4*i)
  self.lw('ra','sp',108);self.addi('sp','sp',112);self.r('ra','z','z',8);self.nop()
 def finish(self):
  for typ,i,n,arg in self.fix:
   v=self.labels[n]
   if typ=='addr':
    self.code[i]=15<<26|R[arg]<<16|(v>>16)
    self.code[i+1]=13<<26|R[arg]<<21|R[arg]<<16|(v&65535)
   else:
    op,r,s=arg;delta=(v-(BASE+TEXT+4*i+4))//4
    assert -32768<=delta<=32767
    self.code[i]=op<<26|R[r]<<21|R[s]<<16|(delta&65535)
  return P(*self.code)
a=Asm();ptr=lambda n:('ptr',n)
a.lab('entry');a.begin(['s0','s1'])
# If user explicitly starts the app, show safety reminder; no autorun.
a.call('GetSystemMetrics',0);a.sltiu('t1','v0',780);a.bne('t1','z','toosmall')
a.call('GetSystemMetrics',1);a.sltiu('t1','v0',440);a.bne('t1','z','toosmall')
a.call('MessageBoxW',0,ptr('warn'),ptr('title'),1|0x100|0x30);a.li('t1',1);a.bne('v0','t1','return')
a.call('GetModuleHandleW',0);a.store('v0','hinst');a.beq('v0','z','failure')
for name,col in [('brushBg','101b27'),('brushCard','1b2b3d'),('brushBlue','205986'),('brushRule','354a60')]:
 a.call('CreateSolidBrush',color(col));a.store('v0',name);a.beq('v0','z','failure')
for name,lf in [('fontBig','lfBig'),('fontMed','lfMed'),('fontSmall','lfSmall')]:
 a.call('CreateFontIndirectW',ptr(lf));a.store('v0',name);a.beq('v0','z','failure')
a.addr('t0','wndproc');a.put('t0','wc',4);a.load('t0','hinst');a.put('t0','wc',16)
# No class brush: paint background ourselves, avoid global GDI state.
a.addr('t0','class');a.put('t0','wc',36)
a.call('RegisterClassW',ptr('wc'));a.beq('v0','z','failure')
a.load('s0','hinst')
a.call('CreateWindowExW',0,ptr('class'),ptr('title'),0x00c80000,17,8,756,434,0,0,'s0',0)
a.store('v0','hwnd');a.beq('v0','z','failure');a.mov('s0','v0')
# Ensure no clipped controls, even on a different CE window manager.
a.call('GetClientRect','s0',ptr('client'));a.beq('v0','z','windowfail')
a.addr('t8','client');a.lw('t0','t8',8);a.sltiu('t1','t0',724);a.bne('t1','z','windowfail')
a.lw('t0','t8',12);a.sltiu('t1','t0',396);a.bne('t1','z','windowfail')
a.call('SetTimer','s0',1,180000,0);a.beq('v0','z','timerfail')
a.call('ShowWindow','s0',5);a.call('UpdateWindow','s0')
a.lab('loop');a.call('GetMessageW',ptr('msg'),0,0,0)
# 0 = quit, -1 = error
a.beq('v0','z','cleanup');a.li('t1',-1);a.beq('v0','t1','looperror')
a.call('TranslateMessage',ptr('msg'));a.call('DispatchMessageW',ptr('msg'));a.b('loop')
a.lab('looperror');a.call('DestroyWindow','s0');a.b('cleanup')
a.lab('toosmall');a.call('MessageBoxW',0,ptr('small_display'),ptr('title'),0x30);a.b('return')
a.lab('timerfail');a.call('MessageBoxW','s0',ptr('timerfail'),ptr('title'),0x30);a.call('DestroyWindow','s0');a.b('cleanup')
a.lab('windowfail');a.call('DestroyWindow','s0');a.b('failure')
a.lab('failure');a.call('MessageBoxW',0,ptr('fail'),ptr('title'),0x30)
a.lab('cleanup')
for n in ['fontBig','fontMed','fontSmall','brushBg','brushCard','brushBlue','brushRule']:
 a.load('s1',n);a.beq('s1','z','skip'+n);a.call('DeleteObject','s1');a.lab('skip'+n)
a.lab('return');a.li('v0',0);a.end(['s0','s1'])

# Window procedure. No communication with any other process or window.
a.lab('wndproc');a.begin(['s0','s1','s2','s3','s4'])
for s,r in [('s0','a0'),('s1','a1'),('s2','a2'),('s3','a3')]:a.mov(s,r)
for k,n in [(0x000f,'paint'),(0x0202,'tap'),(0x0010,'close'),(0x0002,'destroy'),(0x0113,'timer')]:
 a.li('t0',k);a.beq('s1','t0',n)
a.call('DefWindowProcW','s0','s1','s2','s3');a.b('wndret')
a.lab('timer');a.li('t0',1);a.bne('s2','t0','zero')
a.lab('close');a.call('DestroyWindow','s0');a.b('zero')
a.lab('destroy');a.call('KillTimer','s0',1);a.call('PostQuitMessage',0);a.b('zero')
# Touch hit test: half-open rectangles and no callbacks outside own window.
def hitbox(x,y,w,h,target,nextlabel):
 for r,lower,upper in [('t2',x,x+w),('t3',y,y+h)]:
  a.sltiu('t1',r,lower);a.bne('t1','z',nextlabel);a.sltiu('t1',r,upper);a.beq('t1','z',nextlabel)
 a.b(target);a.lab(nextlabel)
a.lab('tap');a.andi('t2','s3',65535);a.srl('t3','s3',16)
hitbox(596,10,120,38,'close','hitTab0')
for i in range(4):hitbox(16+i*175,55,164,37,'select'+str(i),'hitTab'+str(i+1))
a.load('t0','page');a.beq('t0','z','homeTap');a.li('t1',1);a.beq('t0','t1','refreshTap');a.li('t1',2);a.beq('t0','t1','refreshTap');a.b('zero')
a.lab('homeTap')
for i,x in enumerate([18,255,492]):hitbox(x,190,224,142,'select'+str(i+1),'homeHit'+str(i))
a.b('zero')
a.lab('refreshTap');hitbox(552,111,164,36,'invalidate','noRefresh');a.b('zero')
for i in range(4):
 a.lab('select'+str(i));a.li('t0',i);a.store('t0','page');a.b('invalidate')
a.lab('invalidate');a.call('InvalidateRect','s0',0,0);a.b('zero')
# Draw. Keep original DC font and restore it before EndPaint.
def draw(items):
 for item in items:
  op,rect,*args=item
  if op=='fill':
   a.load('s4',args[0]);a.call('FillRect','s1',ptr(rect),'s4')
  elif op=='text':
   name,font,fg,center=args
   a.load('s4',font);a.call('SelectObject','s1','s4')
   a.call('SetTextColor','s1',color(fg));a.call('DrawTextW','s1',ptr(name),-1,ptr(rect),0x24|(1 if center else 0))
  else:
   i,directory=args
   a.call('GetFileAttributesW',ptr('path'+str(i)));a.li('t1',-1)
   unavailable='missing_'+rect;done='checked_'+rect
   a.beq('v0','t1',unavailable);a.andi('t1','v0',16)
   if directory:a.beq('t1','z',unavailable)
   else:a.bne('t1','z',unavailable)
   a.load('s4','fontSmall');a.call('SelectObject','s1','s4');a.call('SetTextColor','s1',color('6fe1ae'))
   a.call('DrawTextW','s1',ptr('present'),-1,ptr(rect),0x24);a.b(done)
   a.lab(unavailable);a.load('s4','fontSmall');a.call('SelectObject','s1','s4');a.call('SetTextColor','s1',color('9ba9b8'))
   a.call('DrawTextW','s1',ptr('absent'),-1,ptr(rect),0x24)
   a.lab(done)
a.lab('paint');a.call('BeginPaint','s0',ptr('paint'));a.mov('s1','v0');a.beq('s1','z','zero')
a.load('s4','fontSmall');a.call('SelectObject','s1','s4');a.mov('s2','v0')
a.call('SetBkMode','s1',1);a.load('s4','brushBg');a.call('FillRect','s1',ptr('client'),'s4');draw(ui_common)
a.load('t0','page')
for i in range(3):a.li('t1',i);a.beq('t0','t1','page'+str(i))
a.b('page3')
for i in range(4):a.lab('page'+str(i));draw(ui[i]);a.b('paintend')
a.lab('paintend');a.beq('s2','z','noOriginal');a.call('SelectObject','s1','s2')
a.lab('noOriginal');a.call('EndPaint','s0',ptr('paint'))
a.lab('zero');a.li('v0',0)
a.lab('wndret');a.end(['s0','s1','s2','s3','s4'])
code=a.finish()
assert len(code)<DATA-TEXT,(len(code),DATA-TEXT)
def make_pe():
 # Ordinary 32-bit Windows CE EXE, fixed 0x10000 (same as OEM EXEs).
 sections=[(b'.text',TEXT,code,0x60000020),(b'.data',DATA,bytes(d.b),0xc0000040)]
 dos=bytearray(0x80);dos[:2]=b'MZ';struct.pack_into('<I',dos,60,0x80)
 filehdr=struct.pack('<HHIIIHH',0x166,2,0,0,0,224,0x0103)
 opt=bytearray(224)
 def o16(x,v):struct.pack_into('<H',opt,x,v)
 def o32(x,v):struct.pack_into('<I',opt,x,v)
 o16(0,0x10b);opt[2]=8
 o32(4,align(len(code),512));o32(8,align(len(d.b),512));o32(16,TEXT);o32(20,TEXT);o32(24,DATA)
 o32(28,BASE);o32(32,4096);o32(36,512);o16(40,6);o16(48,6)
 o32(56,align(DATA+len(d.b),4096));o32(60,512);o16(68,9)
 o32(72,0x100000);o32(76,0x10000);o32(80,0x100000);o32(84,0x1000);o32(92,16)
 o32(104,d.get('importDesc')-BASE);o32(108,40)
 o32(192,d.get('iat')-BASE);o32(196,4*(len(API)+1))
 out=bytes(dos)+b'PE\x00\x00'+filehdr+bytes(opt)
 raw=512;raws=[]
 for s,rva,body,flags in sections:
  sz=align(len(body),512)
  out+=struct.pack('<8s6I2HI',s,len(body),rva,sz,raw,0,0,0,0,flags)
  raws.append(body.ljust(sz,b'\0'));raw+=sz
 assert len(out)<=512
 return out.ljust(512,b'\0')+b''.join(raws)
def build():
 OUT.mkdir(exist_ok=True)
 p=OUT/'XpLoiD_AVN.exe';b=make_pe();p.write_bytes(b)
 print(f'{p.name}: {len(b)} bytes, SHA256 {hashlib.sha256(b).hexdigest()}')
 (OUT/'SHA256.txt').write_text(hashlib.sha256(b).hexdigest()+'  XpLoiD_AVN.exe\n')
if __name__=='__main__':build()
