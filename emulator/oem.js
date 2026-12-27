/* Local OEM firmware lab: read-only ZIP/BIN/PE analysis and bounded MIPS startup probe.
 * No host execution, device or network access. No OEM bytes are bundled.
 */
(function(root,factory){const lib=factory();if(typeof module==='object'&&module.exports)module.exports=lib;else root.AVNOem=lib;})(typeof globalThis!=='undefined'?globalThis:this,function(){
'use strict';
const h=x=>'0x'+(x>>>0).toString(16).padStart(8,'0'), fail=s=>{throw new Error(s)}, u=x=>x>>>0, sx=x=>(x<<16)>>16;
const MAX_ARCHIVE=128*1024*1024,MAX_ITEM=64*1024*1024;
function view(bytes){return new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength)}
function crc32(bytes){let c=0xffffffff;for(const b of bytes){c^=b;for(let i=0;i<8;i++)c=(c>>>1)^((c&1)?0xedb88320:0)}return (c^0xffffffff)>>>0}
class Archive{
 constructor(input){
  this.bytes=new Uint8Array(input);const b=this.bytes,d=view(b);if(b.length<22||b.length>MAX_ARCHIVE)fail('ZIP: неверный размер');
  let end=-1;for(let i=b.length-22;i>=Math.max(0,b.length-65557);i--)if(d.getUint32(i,true)===0x06054b50&&i+22+d.getUint16(i+20,true)===b.length){end=i;break}
  if(end<0||d.getUint16(end+4,true)||d.getUint16(end+6,true))fail('ZIP: нет центрального каталога или многотомный архив');
  const count=d.getUint16(end+10,true),size=d.getUint32(end+12,true),offset=d.getUint32(end+16,true);
  if(count>4000||d.getUint16(end+8,true)!==count||offset+size>end)fail('ZIP: неподдерживаемый каталог');
  let p=offset;this.entries=[];const decoder=new TextDecoder('utf-8');
  for(let i=0;i<count;i++){
   if(p+46>offset+size||d.getUint32(p,true)!==0x02014b50)fail('ZIP: повреждён элемент');
   const flags=d.getUint16(p+8,true),method=d.getUint16(p+10,true),crc=d.getUint32(p+16,true),compressed=d.getUint32(p+20,true),uncompressed=d.getUint32(p+24,true),nl=d.getUint16(p+28,true),el=d.getUint16(p+30,true),cl=d.getUint16(p+32,true),local=d.getUint32(p+42,true);
   if(p+46+nl+el+cl>offset+size||local+30>offset)fail('ZIP: повреждён адрес файла');
   const rawName=b.subarray(p+46,p+46+nl);let name=decoder.decode(rawName);
   // Info-ZIP Unicode Path (0x7075) is validated against the original filename CRC.
   if(!(flags&0x800)){
    for(let q=p+46+nl,qe=q+el;q+4<=qe;){const tag=d.getUint16(q,true),len=d.getUint16(q+2,true);q+=4;if(q+len>qe)break;
     if(tag===0x7075&&len>=5&&b[q]===1&&d.getUint32(q+1,true)===crc32(rawName)){name=decoder.decode(b.subarray(q+5,q+len));break}q+=len;
    }
   }
   p+=46+nl+el+cl;
   if(!name||name.includes('\0')||name.split(/[\\/]/).includes('..'))fail('ZIP: недопустимое имя файла');
   if(!name.endsWith('/'))this.entries.push({name,flags,method,crc,compressed,size:uncompressed,local});
  }
  if(p!==offset+size)fail('ZIP: размер каталога не совпадает');
  this.offset=offset;
 }
 async read(e){
  if(!this.entries.includes(e)||e.flags&1||e.size>MAX_ITEM||e.compressed>MAX_ITEM)fail('ZIP: файл зашифрован или превышает предел');
  const d=view(this.bytes),p=e.local;if(d.getUint32(p,true)!==0x04034b50)fail('ZIP: нет локального заголовка');
  if(d.getUint16(p+8,true)!==e.method||(d.getUint16(p+6,true)&1))fail('ZIP: несовместимый заголовок');
  const start=p+30+d.getUint16(p+26,true)+d.getUint16(p+28,true),end=start+e.compressed;
  if(end>this.offset)fail('ZIP: неверный размер сжатого файла');
  const data=this.bytes.subarray(start,end);let out;
  if(e.method===0){out=data.slice()}
  else if(e.method===8){
   if(typeof DecompressionStream!=='function')fail('Нужен современный Chrome / Edge с поддержкой deflate-raw');
   const reader=new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
   const chunks=[];let total=0;
   while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>e.size||total>MAX_ITEM){await reader.cancel();fail('ZIP: превышен заявленный размер');}chunks.push(value)}
   out=new Uint8Array(total);let at=0;for(const chunk of chunks){out.set(chunk,at);at+=chunk.length}
  }else fail('ZIP: неподдерживаемый метод '+e.method);
  if(out.length!==e.size||crc32(out)!==e.crc)fail('ZIP: размер или CRC32 не совпадают');
  return out;
 }
}
function parseBin(input){
 const b=new Uint8Array(input),d=view(b);if(b.length<27||b.length>MAX_ITEM||String.fromCharCode(...b.subarray(0,7))!=='B000FF\n')fail('Ожидается образ WinCE BIN (B000FF)');
 const start=d.getUint32(7,true),span=d.getUint32(11,true);if(!span||span>MAX_ITEM||start+span>0x100000000)fail('BIN: неподдерживаемый диапазон');
 let p=15,entry=null,records=[],sumBytes=0;
 while(p+12<=b.length){
  const addr=d.getUint32(p,true),n=d.getUint32(p+4,true),check=d.getUint32(p+8,true);p+=12;
  if(addr===0){if(check||p!==b.length)fail('BIN: повреждён терминатор');entry=n;break}
  if(!n||records.length>=10000||p+n>b.length||addr<start||addr+n>start+span)fail('BIN: неверная запись '+h(addr));
  const data=b.subarray(p,p+n);p+=n;let sum=0;for(const v of data)sum=(sum+v)>>>0;
  if(sum!==check)fail('BIN: неверная контрольная сумма '+h(addr));
  records.push({addr,data});sumBytes+=n;
 }
 if(entry===null||!records.some(r=>entry>=r.addr&&entry+4<=r.addr+r.data.length))fail('BIN: нет корректной точки входа');
 const sorted=records.slice().sort((a,b)=>a.addr-b.addr);
 for(let i=1;i<sorted.length;i++)if(sorted[i-1].addr+sorted[i-1].data.length>sorted[i].addr)fail('BIN: перекрывающиеся записи');
 return {start,span,entry,records,sumBytes,size:b.length};
}
function parsePE(input){
 const b=new Uint8Array(input),d=view(b);function need(p,n){if(!Number.isInteger(p)||p<0||p+n>b.length)fail('PE: выход за предел файла')}
 const w=(p)=>{need(p,2);return d.getUint16(p,true)},l=(p)=>{need(p,4);return d.getUint32(p,true)};
 if(w(0)!==0x5a4d)fail('PE: нет MZ');const p=l(60);if(l(p)!==0x4550)fail('PE: нет PE');
 const machine=w(p+4),num=w(p+6),opts=w(p+20),o=p+24,flags=w(p+22);if(num<1||num>96||opts<96||w(o)!==0x10b)fail('PE: нужен PE32');
 need(o,opts);const base=l(o+28),entryRva=l(o+16),imageSize=l(o+56),headers=l(o+60),subsystem=w(o+68);if(!imageSize||imageSize>MAX_ITEM||base+imageSize>0x100000000||headers>b.length||headers>imageSize)fail('PE: неподдерживаемый диапазон');
 const sections=[];
 for(let i=0;i<num;i++){const s=o+opts+i*40;need(s,40);const name=String.fromCharCode(...b.subarray(s,s+8)).replace(/\0.*/,'');const vs=l(s+8),rva=l(s+12),rs=l(s+16),raw=l(s+20),f=l(s+36),size=Math.max(vs,rs);if(rva+size>imageSize||raw+rs>b.length)fail('PE: повреждённая секция '+name);sections.push({name,vs,rva,rs,raw,flags:f,size})}
 const rvaOff=(r,n=1)=>{if(r+n<=headers){need(r,n);return r}const s=sections.find(s=>r>=s.rva&&r+n<=s.rva+s.rs);if(!s)fail('PE: RVA не в файле '+h(r));return s.raw+r-s.rva}
 const str=r=>{let s='';for(let i=0;i<512;i++){const c=b[rvaOff(r+i)];if(!c)return s;s+=String.fromCharCode(c)}fail('PE: строка слишком длинная')};
 let imports=[];const nd=l(o+92);if(nd>1&&opts>=112&&l(o+104)){
  const ir=l(o+104),is=l(o+108);if(!is||ir+is>imageSize)fail('PE: повреждён каталог импорта');
  let terminated=false;
  for(let j=0;j<256;j++){const q=rvaOff(ir+j*20,20),oft=l(q),nr=l(q+12),iat=l(q+16);if(!oft&&!nr&&!iat){terminated=true;break}if(!nr||!iat)fail('PE: некорректный импорт');
   const dll=str(nr),items=[];let done=false;for(let k=0;k<8192;k++){const a=l(rvaOff((oft||iat)+k*4,4));if(!a){done=true;break}const rva=iat+k*4;if(rva+4>imageSize)fail('PE: ошибочный IAT');items.push({name:a&0x80000000?'#'+(a&0xffff):str(a+2),rva})}if(!done)fail('PE: длинный IAT');imports.push({dll,items});
  }if(!terminated)fail('PE: нет конца импорта');
 }
 return {bytes:b,machine,subsystem,base,entry:u(base+entryRva),entryRva,imageSize,headers,flags,sections,imports};
}
// An explicitly approximate Au13xx CPU profile. Family ID is documented;
// revision 0 and Config0/Config1 geometry are assumptions, not measured hardware.
// 32 dual-entry TLB and 16 KiB I/D caches are documented by RMI; 4-way/32-byte
// geometry is an inherited Au1-family assumption. Cache timing is not modeled.
const AU13XX=Object.freeze({id:'au13xx-lab',name:'Alchemy Au13xx (эксперимент)',prid:0x800c8000,config0:0x80000083,config1:((31<<25)|(1<<22)|(4<<19)|(3<<16)|(1<<13)|(4<<10)|(3<<7))>>>0,tlbEntries:32,cpuPll:50,powerCtrl:0});
class TlbFault extends Error{constructor(kind,addr,write){super(kind+' '+h(addr));this.kind=kind;this.addr=u(addr);this.write=write}}
class MMU{
 constructor(profile=AU13XX){this.profile=profile;this.tlb=Array(profile.tlbEntries).fill(null);this.writes=0;this.translations=0;this.probes=0}
 match(v,asid,e){if(!e)return false;const pairMask=e.mask|0x1fff;return u(v&~pairMask)===u(e.hi&~pairMask)&&(((e.lo0&e.lo1)&1)!==0||(e.hi&255)===asid)}
 translate(v,asid,write=false){
  v=u(v);if(v>=0x80000000&&v<0xc0000000)return v&0x1fffffff;
  const hits=this.tlb.filter(e=>this.match(v,asid,e));if(hits.length>1)fail('Несколько совпадений TLB '+h(v));if(!hits.length)throw new TlbFault('TLB miss',v,write);
  const e=hits[0],pairMask=e.mask|0x1fff,pageSize=(pairMask+1)/2,offset=v&(pageSize-1);
  const lo=(v&pageSize)?e.lo1:e.lo0;if(!(lo&2))throw new TlbFault('TLB invalid',v,write);if(write&&!(lo&4))throw new TlbFault('TLB modified',v,true);
  const base=(lo>>>6)*4096;if(base>0xffffffff)fail('Физический адрес TLB выше 32 бит');
  this.translations++;return u((base&~(pageSize-1))+offset)
 }
 entry(cp0){
  const mask=(cp0.get('5:0')||0)&0x01ffe000;if(![0,0x6000,0x1e000,0x7e000,0x1fe000,0x7fe000,0x1ffe000].includes(mask))fail('Неподдерживаемая маска страниц TLB '+h(mask));
  return {mask,hi:cp0.get('10:0')||0,lo0:cp0.get('2:0')||0,lo1:cp0.get('3:0')||0};
 }
 index(cp0){const ix=(cp0.get('0:0')||0)&0x3f;if(ix>=this.tlb.length)fail('Индекс TLB вне диапазона '+ix);return ix}
 random(cp0,steps){const wired=(cp0.get('6:0')||0)&0x3f;if(wired>=this.tlb.length)fail('Нет незакреплённых TLB');return this.tlb.length-1-(steps%(this.tlb.length-wired))}
 op(fn,cp0,steps){
  if(fn===2||fn===6){const ix=fn===2?this.index(cp0):this.random(cp0,steps);this.tlb[ix]=this.entry(cp0);this.writes++;return 'TLB write #'+ix}
  if(fn===1){const ix=this.index(cp0),e=this.tlb[ix];if(!e)fail('TLB read: начальная запись неизвестна #'+ix);cp0.set('5:0',e.mask);cp0.set('10:0',e.hi);cp0.set('2:0',e.lo0);cp0.set('3:0',e.lo1);return 'TLB read #'+ix}
  if(fn===8){const hi=cp0.get('10:0')||0,idx=this.tlb.findIndex(e=>this.match(hi,hi&255,e));cp0.set('0:0',idx<0?0x80000000:idx);this.probes++;return 'TLB probe '+(idx<0?'miss':'#'+idx)}
  fail('Требуется обработка исключений CP0: '+fn)
 }
}
// Inferred external 16550-compatible debug UART: 16-bit accesses at stride 2.
// Its register pattern is corroborated by the supplied init routine. No physical
// serial port is opened; TX is only stored in a bounded in-memory log.
class UART16550{
 constructor(base=0x18000010){this.base=base;this.lcr=0;this.ier=0;this.mcr=0;this.scr=0;this.dll=0;this.dlm=0;this.fcr=0;this.rx=[];this.tx=[];this.writes=0;this.reads=0;this.threPending=true}
 accepts(a,n){return a>=this.base&&a<this.base+16&&((a-this.base)&1)===0&&(n===1||n===2)}
 read(a,n){
  if(!this.accepts(a,n))fail('UART: ошибка адреса '+h(a));this.reads++;const reg=(a-this.base)>>>1,dlab=!!(this.lcr&128);
  switch(reg){
   case 0:return dlab?this.dll:(this.rx.shift()||0);
   case 1:return dlab?this.dlm:this.ier;
   case 2:{let id=this.rx.length&&(this.ier&1)?4:this.threPending&&(this.ier&2)?2:1;if(id===2)this.threPending=false;return id|((this.fcr&1)?0xc0:0)}
   case 3:return this.lcr;
   case 4:return this.mcr;
   case 5:return 0x60|(this.rx.length?1:0);
   case 6:return this.mcr&0x10?((this.mcr&2)<<3)|((this.mcr&1)<<5)|((this.mcr&4)<<4)|((this.mcr&8)<<4):0;
   case 7:return this.scr;
  }
 }
 write(a,n,v){
  if(!this.accepts(a,n))fail('UART: ошибка адреса '+h(a));this.writes++;v&=255;const reg=(a-this.base)>>>1,dlab=!!(this.lcr&128);
  switch(reg){
   case 0:if(dlab)this.dll=v;else{if(this.mcr&0x10){if(this.rx.length<16)this.rx.push(v)}else{this.tx.push(v);if(this.tx.length>65536)this.tx.shift()}this.threPending=true}break;
   case 1:if(dlab)this.dlm=v;else{this.ier=v&15;if(this.ier&2)this.threPending=true}break;
   case 2:this.fcr=v&0xc9;if(v&2)this.rx=[];if(v&4)this.threPending=true;break;
   case 3:this.lcr=v;break;
   case 4:this.mcr=v&31;break;
   case 5:case 6:break; // read-only status registers
   case 7:this.scr=v;break;
  }
 }
 text(){return new TextDecoder('utf-8',{fatal:false}).decode(Uint8Array.from(this.tx))}
}
// GPIC register storage and mask/clear semantics for initial configuration.
// No interrupt delivery, GPIO input levels or DMA routing are simulated.
class GPIC{
 constructor(base=0x10200000){this.base=base;this.enabled=new Uint32Array(4);this.pending=new Uint32Array(4);this.dev=new Uint32Array(4);this.output=new Uint32Array(4);this.cfg=new Uint32Array(128);this.cfgKnown=new Uint8Array(128);this.dma=null;this.reads=0;this.writes=0}
 accepts(a,n){const o=a-this.base;return n===4&&o>=0&&(o&3)===0&&(o<0xb0||(o>=0x1000&&o<0x1200))}
 read(a,n){
  if(!this.accepts(a,n))fail('GPIC: недопустимый регистр '+h(a));this.reads++;const o=a-this.base,bank=(o&15)>>>2,group=o&~15;
  if(o>=0x1000){const pin=(o-0x1000)>>>2;if(!this.cfgKnown[pin]){ // reset pin mux assumed GPIO input in detached lab
   return 0
  }return this.cfg[pin]}
  switch(group){case 0x20:return this.pending[bank];case 0x40:return this.enabled[bank];case 0x80:return this.dev[bank];case 0x60:if(o===0x60&&this.dma!==null)return this.dma;break}
  fail('GPIC: ещё не определена модель чтения '+h(a));
 }
 write(a,n,v){
  if(!this.accepts(a,n))fail('GPIC: недопустимый регистр '+h(a));this.writes++;v=u(v);const o=a-this.base,bank=(o&15)>>>2,group=o&~15;
  if(o>=0x1000){const pin=(o-0x1000)>>>2;this.cfg[pin]=v;this.cfgKnown[pin]=1;return}
  switch(group){case 0x00:this.output[bank]|=v;return;case 0x10:this.output[bank]&=~v;return;case 0x20:this.pending[bank]&=~v;return;case 0x40:this.enabled[bank]|=v;return;case 0x50:this.enabled[bank]&=~v;return;case 0x80:this.dev[bank]|=v;return;case 0x90:this.dev[bank]&=~v;return;case 0x60:if(o===0x60){this.dma=v;return}break}
  fail('GPIC: ещё не определена модель записи '+h(a));
 }
}
// Deterministic 32.768-kHz counter model. Timing is an assumption: one retired
// instruction is one CPU cycle, 12 MHz reference × configured PLL. MMIO busy
// latency and real interrupt delivery are not implemented.
class SystemControl{
 constructor(profile){this.profile=profile;this.ctrl=0x100;this.scratch=new Uint32Array(2);this.trim=[0,0];this.values=[0,0];this.frac=[0,0];this.match=[Array(3).fill(null),Array(3).fill(null)];this.last=0;this.reads=0;this.writes=0}
 offset(a,n){if(n!==4||a&3)return -1;for(const b of [0x10900000,0x11900000])if(a>=b&&a<b+0x100)return a-b;return -1}
 accepts(a,n){return [0,4,8,12,16,20,24,28,0x3c,0x40,0x44,0x48,0x4c,0x50,0x54,0x58,0x60].includes(this.offset(a,n))}
 advance(steps){
  const delta=Math.max(0,steps-this.last);this.last=steps;if(!(this.ctrl&0x100))return;
  for(let k=0;k<2;k++)if(this.ctrl&(k?0x2000:0x800)){
   const hz=32768/(this.trim[k]+1),total=this.frac[k]+delta*hz/(12000000*this.profile.cpuPll),add=Math.floor(total);this.frac[k]=total-add;
   if(add){const prev=this.values[k],next=u(prev+add);this.values[k]=next;for(const m of this.match[k])if(m!==null){const distance=u(m-prev);if(distance!==0&&distance<=add)fail('Требуется доставка прерывания таймера '+k+' (совпадение '+h(m)+')')}}
  }
 }
 read(a,n,steps){this.advance(steps);this.reads++;const o=this.offset(a,n);
  if(o===0x14)return this.ctrl|((this.ctrl&0x100)?0x20:0);
  if(o===0x18||o===0x1c)return this.scratch[(o-0x18)/4];
  if(o===0x3c)return this.profile.powerCtrl;if(o===0x60)return this.profile.cpuPll;
  if(o===0x40)return this.values[0];if(o===0x58)return this.values[1];if(o===0||o===0x44)return this.trim[o===0?0:1];
  if(o>=8&&o<=16)return this.match[0][(o-8)/4]??0;if(o>=0x4c&&o<=0x54)return this.match[1][(o-0x4c)/4]??0;
  fail('SYS: неподдерживаемое чтение '+h(a))
 }
 write(a,n,v,steps){this.advance(steps);this.writes++;v=u(v);const o=this.offset(a,n);
  if(o===0x14){this.ctrl=v&(0x100|0x800|0x2000|0x4000|0x1000|0x400);return}
  if(o===0x18||o===0x1c){this.scratch[(o-0x18)/4]=v;return}
  if(o===0||o===0x44){this.trim[o===0?0:1]=v&0xffff;return}
  if(o===4||o===0x48){const k=o===4?0:1;this.values[k]=v;this.frac[k]=0;return}
  if(o>=8&&o<=16){this.match[0][(o-8)/4]=v;return}
  if(o>=0x4c&&o<=0x54){this.match[1][(o-0x4c)/4]=v;return}
  fail('SYS: неподдерживаемая запись '+h(a))
 }
}
class Probe{
 constructor(mode,profile=null){
  this.mode=mode;this.profile=profile;this.mmu=profile?new MMU(profile):null;this.uart=profile?new UART16550():null;this.gpic=profile?new GPIC():null;this.sys=profile?new SystemControl(profile):null;this.countBase=0;this.cacheOps=0;this.exceptions=0;this.pages=new Map();this.r=new Uint32Array(32);this.cp0=new Map();this.pc=0;this.delay=null;this.steps=0;this.trace=[];this.stopped=null;this.hi=0;this.lo=0;this.imports=new Map();this.exec=[];
  if(profile){this.cp0.set('15:0',profile.prid);this.cp0.set('16:0',profile.config0);this.cp0.set('16:1',profile.config1);this.cp0.set('5:0',0);this.cp0.set('6:0',0);this.cp0.set('10:0',0);}
 }
 physical(addr,write=false){addr=u(addr);if(this.mode==='kernel'&&this.mmu)return this.mmu.translate(addr,(this.cp0.get('10:0')||0)&255,write);if(this.mode==='kernel'&&addr>=0x80000000&&addr<0xc0000000)return addr&0x1fffffff;return addr}
 page(addr,create=false){const key=addr>>>12;let p=this.pages.get(key);if(!p&&create){if(this.pages.size>=65536)fail('Лимит виртуальной RAM (256 МиБ адресуемых страниц)');p={b:null,v:null,s:new Map()};this.pages.set(key,p)}return p}
 dense(p){if(!p.b){p.b=new Uint8Array(4096);p.v=new Uint8Array(512);for(const [off,v] of p.s){p.b[off]=v;p.v[off>>>3]|=1<<(off&7)}p.s=null}return p}
 byte(p,off){if(!p)return undefined;if(p.b)return p.v[off>>>3]&(1<<(off&7))?p.b[off]:undefined;return p.s.get(off)}
 put(p,off,v){if(!p.b){p.s.set(off,v);if(p.s.size<128)return;this.dense(p)}p.b[off]=v;p.v[off>>>3]|=1<<(off&7)}
 map(addr,bytes){for(let i=0;i<bytes.length;){const a=this.physical(u(addr+i)),p=this.dense(this.page(a,true)),off=a&4095,n=Math.min(4096-off,bytes.length-i);p.b.set(bytes.subarray(i,i+n),off);if(off===0&&n===4096)p.v.fill(255);else for(let j=off;j<off+n;j++)p.v[j>>>3]|=1<<(j&7);i+=n}}
 read(addr,n,fetch=false){addr=u(addr);if(n>1&&addr%n)fail('Невыровненный доступ '+h(addr));let v=0;
  if(this.uart&&!fetch){const a=this.physical(addr);if(this.uart.accepts(a,n))return this.uart.read(a,n);if(this.gpic.accepts(a,n))return this.gpic.read(a,n);if(this.sys.accepts(a,n))return this.sys.read(a,n,this.steps)}
  for(let i=0;i<n;i++){let a=this.physical(u(addr+i)),val=this.byte(this.page(a),a&4095);if(val===undefined)fail((fetch?'Нет кода':this.mode==='kernel'&&a>=0x10000000?'Нет модели MMIO / устройства':'Неинициализированная память')+' '+h(addr));v|=val<<(i*8)}return u(v)}
 write(addr,n,v){addr=u(addr);if(n>1&&addr%n)fail('Невыровненная запись '+h(addr));if(this.uart){const a=this.physical(addr,true);if(this.uart.accepts(a,n)){this.uart.write(a,n,v);return}if(this.gpic.accepts(a,n)){this.gpic.write(a,n,v);return}if(this.sys.accepts(a,n)){this.sys.write(a,n,v,this.steps);return}}for(let i=0;i<n;i++){const a=this.physical(u(addr+i),true);if(this.mode==='kernel'?((!this.mmu&&addr>=0xc0000000)||a>=0x10000000):!this.writeRanges.some(([s,e])=>a>=s&&a<e))fail((this.mode==='kernel'?'Нет модели MMIO / устройства':'Запись вне виртуального процесса')+' '+h(addr));const p=this.page(a,true);this.put(p,a&4095,(v>>>(i*8))&255)}}
 static kernel(bin,profile=null,options={}){const p=new Probe('kernel',profile);for(const r of bin.records)p.map(r.addr,r.data);p.bootArgs='not-supplied';if(profile&&options.emptyBootArgs){if(bin.records.some(r=>r.addr<0x80100000&&r.addr+r.data.length>0x800ffc00))fail('BIN пересекает экспериментальный BOOTARGS');p.map(0xa00ffc00,new Uint8Array(1024));p.bootArgs='synthetic-empty-invalid-signature'}p.pc=bin.entry;return p}
 static app(pe){if(pe.machine!==0x166||pe.subsystem!==9||pe.flags&0x2000)fail('Пробный запуск поддерживает только WinCE MIPS EXE');if(pe.base+pe.imageSize>0x30000000||!pe.sections.some(s=>(s.flags&0x20000000)&&pe.entryRva>=s.rva&&pe.entryRva<s.rva+s.size))fail('PE: неверная точка входа');
  const p=new Probe('app'),stack=0x3e000000;
  p.writeRanges=[[pe.base,pe.base+pe.imageSize],[stack,stack+0x10000]];
  p.map(pe.base,pe.bytes.subarray(0,pe.headers));
  for(const s of pe.sections){p.map(pe.base+s.rva,new Uint8Array(s.size));p.map(pe.base+s.rva,pe.bytes.subarray(s.raw,s.raw+s.rs));if(s.flags&0x20000000)p.exec.push([pe.base+s.rva,pe.base+s.rva+s.size]);}
  p.map(stack,new Uint8Array(0x10000));p.r[29]=stack+0xff00;p.r[31]=0x3f000000;p.pc=pe.entry;
  let idx=0;for(const d of pe.imports)for(const item of d.items){const stub=0x3f000010+idx++*4;p.imports.set(stub,d.dll+'!'+item.name);p.write(pe.base+item.rva,4,stub)}
  return p;
 }
 cp0op(i,rs,rt,rd,rr,tr){
  if(this.mode!=='kernel')fail('Привилегированная инструкция CP0');
  const sel=i&7,k=rd+':'+sel;
  if(this.mmu){
   if(rs===16){tr.note=this.mmu.op(i&63,this.cp0,this.steps);return}
   if(rs===4&&sel===0&&[0,2,3,4,5,6,9,10,11,12,13,14,16,20,22,23,24,28,29,30,31].includes(rd)){
    let value=rr[rt];if(rd===16)value=u((this.cp0.get(k)&~7)|(value&7));if(rd===9)this.countBase=u(value-this.steps);if(rd===5)value&=0x01ffe000;
    this.cp0.set(k,value);tr.note='CP0 '+k+' ← '+h(value);return
   }
   if(rs===0){let v;if(rd===9&&sel===0)v=u(this.countBase+this.steps);else if(rd===1&&sel===0)v=this.mmu.random(this.cp0,this.steps);else if(this.cp0.has(k))v=this.cp0.get(k);else fail('Требуется модель CP0 '+k+' / MMU: '+h(i));rr[rt]=v;tr.note='CP0 '+k+' → '+h(v);return}
  }
  if(rs===4&&sel===0&&[0,2,3,4,5,6,9,10,11,12,13,14,20].includes(rd)){this.cp0.set(k,rr[rt]);tr.note='CP0 '+k+' ← '+h(rr[rt])+' (регистр модели)'}
  else if(rs===0&&this.cp0.has(k)&&![9,11,12,13,14].includes(rd)){rr[rt]=this.cp0.get(k)}
  else fail('Требуется модель CP0 / MMU: '+h(i));
 }
 exception(e,pc,delayOnEntry){
  const sr=this.cp0.get('12:0')||0,exl=!!(sr&2),bev=!!(sr&0x00400000),cause=this.cp0.get('13:0')||0;
  if(sr&4)fail('TLB fault при ERL: '+e.message);
  const excCode=e.kind==='TLB modified'?1:e.write?3:2;
  this.cp0.set('8:0',e.addr);
  const context=this.cp0.get('4:0')||0;this.cp0.set('4:0',u((context&0xff800000)|((e.addr>>>9)&0x007ffff0)));
  this.cp0.set('10:0',u((e.addr&0xffffe000)|((this.cp0.get('10:0')||0)&255)));
  if(!exl){this.cp0.set('14:0',u(delayOnEntry!==null?pc-4:pc));this.cp0.set('13:0',u((cause&~0x8000007c)|(excCode<<2)|(delayOnEntry!==null?0x80000000:0)))}
  else this.cp0.set('13:0',u((cause&~0x7c)|(excCode<<2)));
  this.cp0.set('12:0',u(sr|2));const refill=!exl&&e.kind==='TLB miss';
  const vector=bev?(refill?0xbfc00200:0xbfc00380):(refill?0x80000000:0x80000180);
  this.read(vector,4,true);this.pc=vector;this.delay=null;this.exceptions++;
  this.trace.push({pc:h(pc),opcode:'EXCEPTION',note:e.message+' → '+h(vector)});if(this.trace.length>200)this.trace.shift();
 }
 step(){
  if(this.stopped)return false;
  const pc=this.pc,delayOnEntry=this.delay;
  try{
   if(this.mode==='app'){if(pc===0x3f000000)fail('Точка входа вернулась');if(this.imports.has(pc))fail('Требуется реализация WinCE API '+this.imports.get(pc));if(!this.exec.some(([s,e])=>pc>=s&&pc+4<=e))fail('PC вне исполняемой секции '+h(pc))}
   const i=this.read(pc,4,true),op=i>>>26,rs=i>>>21&31,rt=i>>>16&31,rd=i>>>11&31,sh=i>>>6&31,fn=i&63,imm=i&65535,rr=this.r;
   const prev=this.delay;this.delay=null;let target=null,next=u(pc+4);const branch=cond=>{target=cond?u(pc+4+(sx(imm)<<2)):u(pc+8)};const ea=()=>u(rr[rs]+sx(imm));
   const tr={pc:h(pc),opcode:h(i)};this.trace.push(tr);if(this.trace.length>200)this.trace.shift();
   if(op===0){
    switch(fn){case 0:rr[rd]=rr[rt]<<sh;break;case 2:rr[rd]=rr[rt]>>>sh;break;case 3:rr[rd]=rr[rt]>>sh;break;case 4:rr[rd]=rr[rt]<<(rr[rs]&31);break;case 6:rr[rd]=rr[rt]>>>(rr[rs]&31);break;case 7:rr[rd]=rr[rt]>>(rr[rs]&31);break;
     case 8:target=rr[rs];break;case 9:target=rr[rs];rr[rd]=u(pc+8);break;case 10:if(!rr[rt])rr[rd]=rr[rs];break;case 11:if(rr[rt])rr[rd]=rr[rs];break;
     case 15:if(!this.mmu)fail('SYNC требует модель');break;case 16:rr[rd]=this.hi;break;case 17:this.hi=rr[rs];break;case 18:rr[rd]=this.lo;break;case 19:this.lo=rr[rs];break;
     case 24:case 25:{const a=BigInt(fn===24?rr[rs]|0:rr[rs]),b=BigInt(fn===24?rr[rt]|0:rr[rt]),v=BigInt.asUintN(64,a*b);this.lo=Number(v&0xffffffffn);this.hi=Number(v>>32n);break}
     case 26:case 27:{const a=fn===26?rr[rs]|0:rr[rs],b=fn===26?rr[rt]|0:rr[rt];if(!b)fail('Деление на ноль');this.lo=Math.trunc(a/b)>>>0;this.hi=(a%b)>>>0;break}
     case 32:case 34:{const v=fn===32?(rr[rs]|0)+(rr[rt]|0):(rr[rs]|0)-(rr[rt]|0);if(v>2147483647||v< -2147483648)fail('MIPS overflow');rr[rd]=v;break}case 33:rr[rd]=rr[rs]+rr[rt];break;case 35:rr[rd]=rr[rs]-rr[rt];break;case 36:rr[rd]=rr[rs]&rr[rt];break;case 37:rr[rd]=rr[rs]|rr[rt];break;case 38:rr[rd]=rr[rs]^rr[rt];break;case 39:rr[rd]=~(rr[rs]|rr[rt]);break;case 42:rr[rd]=(rr[rs]|0)<(rr[rt]|0)?1:0;break;case 43:rr[rd]=rr[rs]<rr[rt]?1:0;break;
     default:fail('Не реализована инструкция SPECIAL '+h(i));}
   }else switch(op){
    case 1:if(rt===0)branch((rr[rs]|0)<0);else if(rt===1)branch((rr[rs]|0)>=0);else fail('Не реализован REGIMM '+h(i));break;
    case 2:case 3:if(op===3)rr[31]=u(pc+8);target=u(((pc+4)&0xf0000000)|((i&0x03ffffff)<<2));break;
    case 4:branch(rr[rs]===rr[rt]);break;case 5:branch(rr[rs]!==rr[rt]);break;case 6:branch((rr[rs]|0)<=0);break;case 7:branch((rr[rs]|0)>0);break;
    case 8:{const v=(rr[rs]|0)+sx(imm);if(v>2147483647||v< -2147483648)fail('MIPS overflow');rr[rt]=v;break}case 9:rr[rt]=rr[rs]+sx(imm);break;
    case 10:rr[rt]=(rr[rs]|0)<sx(imm)?1:0;break;case 11:rr[rt]=rr[rs]<u(sx(imm))?1:0;break;case 12:rr[rt]=rr[rs]&imm;break;case 13:rr[rt]=rr[rs]|imm;break;case 14:rr[rt]=rr[rs]^imm;break;case 15:rr[rt]=imm<<16;break;
    case 16:if(this.mmu&&i===0x42000018){if(prev!==null)fail('ERET в delay slot');const sr=this.cp0.get('12:0')||0,reg=(sr&4)?'30:0':'14:0';if(!this.cp0.has(reg))fail('Нет EPC для ERET');next=this.cp0.get(reg);this.cp0.set('12:0',u(sr&~((sr&4)?4:2)));tr.note='ERET → '+h(next)}else this.cp0op(i,rs,rt,rd,rr,tr);break;
    case 34:case 38:{const addr=ea(),k=addr&3,b=u(addr&~3);let v=rr[rt];if(op===34){for(let j=0;j<=k;j++){const pos=3-k+j;v=u((v&~(255<<(8*pos)))|(this.read(b+j,1)<<(8*pos)))}}else{for(let j=k;j<4;j++){const pos=j-k;v=u((v&~(255<<(8*pos)))|(this.read(b+j,1)<<(8*pos)))}}rr[rt]=v;break}
    case 42:case 46:{const addr=ea(),k=addr&3,b=u(addr&~3),v=rr[rt];if(op===42){for(let j=0;j<=k;j++)this.write(b+j,1,(v>>>(8*(3-k+j)))&255)}else{for(let j=k;j<4;j++)this.write(b+j,1,(v>>>(8*(j-k)))&255)}break}
    case 32:rr[rt]=(this.read(ea(),1)<<24)>>24;break;case 33:rr[rt]=(this.read(ea(),2)<<16)>>16;break;case 35:rr[rt]=this.read(ea(),4);break;case 36:rr[rt]=this.read(ea(),1);break;case 37:rr[rt]=this.read(ea(),2);break;
    case 40:this.write(ea(),1,rr[rt]);break;case 41:this.write(ea(),2,rr[rt]);break;case 43:this.write(ea(),4,rr[rt]);break;case 47:if(!this.mmu||![0,1,16,17,21,25].includes(rt))fail('Требуется модель cache '+h(i));if(rt>=16)this.physical(ea());this.cacheOps++;tr.note='CACHE: единая когерентная RAM (без модели задержек)';break;default:fail('Не реализована MIPS-инструкция '+h(i));
   }
   rr[0]=0;if(prev!==null){if(target!==null)fail('Ветвление в delay slot');next=prev}else if(target!==null)this.delay=target;
   this.pc=u(next);this.steps++;return true;
  }catch(e){if(this.mmu&&e instanceof TlbFault){try{this.exception(e,pc,delayOnEntry);return true}catch(f){this.stopped=e.message+' → '+f.message+' @ '+h(pc);this.pc=pc;return false}}this.stopped=e.message+' @ '+h(pc);this.pc=pc;return false;}
 }
 run(budget=10000){const limit=Math.min(100000,Math.max(1,budget|0));for(let i=0;i<limit&&!this.stopped;i++)this.step();return this.status()}
 status(){return {mode:this.mode,profile:this.profile?.id||'strict',bootArgs:this.bootArgs||null,profileConfig:this.profile?{...this.profile}:null,pc:h(this.pc),steps:this.steps,stopped:this.stopped,pages:this.pages.size,tlbWrites:this.mmu?.writes||0,tlbTranslations:this.mmu?.translations||0,exceptions:this.exceptions,cacheOps:this.cacheOps,uartReads:this.uart?.reads||0,uartWrites:this.uart?.writes||0,uartText:this.uart?.text()||'',gpicReads:this.gpic?.reads||0,gpicWrites:this.gpic?.writes||0,sysReads:this.sys?.reads||0,sysWrites:this.sys?.writes||0,registers:Array.from(this.r,h),trace:this.trace.slice()}}
}
return {Archive,parseBin,parsePE,Probe,MMU,UART16550,GPIC,SystemControl,AU13XX,crc32,h};
});
