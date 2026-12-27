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
class Probe{
 constructor(mode){
  this.mode=mode;this.pages=new Map();this.r=new Uint32Array(32);this.cp0=new Map();this.pc=0;this.delay=null;this.steps=0;this.trace=[];this.stopped=null;this.hi=0;this.lo=0;this.imports=new Map();this.exec=[];
 }
 physical(addr){addr=u(addr);if(this.mode==='kernel'&&addr>=0x80000000&&addr<0xc0000000)return addr&0x1fffffff;return addr}
 page(addr,create=false){const key=addr>>>12;let p=this.pages.get(key);if(!p&&create){if(this.pages.size>=16384)fail('Лимит виртуальной RAM');p={b:new Uint8Array(4096),v:new Uint8Array(4096)};this.pages.set(key,p)}return p}
 map(addr,bytes){for(let i=0;i<bytes.length;){const a=this.physical(u(addr+i)),p=this.page(a,true),off=a&4095,n=Math.min(4096-off,bytes.length-i);p.b.set(bytes.subarray(i,i+n),off);p.v.fill(1,off,off+n);i+=n}}
 read(addr,n,fetch=false){addr=u(addr);if(n>1&&addr%n)fail('Невыровненный доступ '+h(addr));let v=0;
  for(let i=0;i<n;i++){let a=this.physical(u(addr+i)),p=this.page(a);if(!p||!p.v[a&4095])fail((fetch?'Нет кода':this.mode==='kernel'&&a>=0x10000000?'Нет модели MMIO / устройства':'Неинициализированная память')+' '+h(addr));v|=p.b[a&4095]<<(i*8)}return u(v)}
 write(addr,n,v){addr=u(addr);if(n>1&&addr%n)fail('Невыровненная запись '+h(addr));for(let i=0;i<n;i++){const a=this.physical(u(addr+i));if(this.mode==='kernel'?(addr>=0xc0000000||a>=0x10000000):!this.writeRanges.some(([s,e])=>a>=s&&a<e))fail((this.mode==='kernel'?'Нет модели MMIO / устройства':'Запись вне виртуального процесса')+' '+h(addr));const p=this.page(a,true);p.b[a&4095]=(v>>>(i*8))&255;p.v[a&4095]=1}}
 static kernel(bin){const p=new Probe('kernel');for(const r of bin.records)p.map(r.addr,r.data);p.pc=bin.entry;return p}
 static app(pe){if(pe.machine!==0x166||pe.subsystem!==9||pe.flags&0x2000)fail('Пробный запуск поддерживает только WinCE MIPS EXE');if(pe.base+pe.imageSize>0x30000000||!pe.sections.some(s=>(s.flags&0x20000000)&&pe.entryRva>=s.rva&&pe.entryRva<s.rva+s.size))fail('PE: неверная точка входа');
  const p=new Probe('app'),stack=0x3e000000;
  p.writeRanges=[[pe.base,pe.base+pe.imageSize],[stack,stack+0x10000]];
  p.map(pe.base,pe.bytes.subarray(0,pe.headers));
  for(const s of pe.sections){p.map(pe.base+s.rva,new Uint8Array(s.size));p.map(pe.base+s.rva,pe.bytes.subarray(s.raw,s.raw+s.rs));if(s.flags&0x20000000)p.exec.push([pe.base+s.rva,pe.base+s.rva+s.size]);}
  p.map(stack,new Uint8Array(0x10000));p.r[29]=stack+0xff00;p.r[31]=0x3f000000;p.pc=pe.entry;
  let idx=0;for(const d of pe.imports)for(const item of d.items){const stub=0x3f000010+idx++*4;p.imports.set(stub,d.dll+'!'+item.name);p.write(pe.base+item.rva,4,stub)}
  return p;
 }
 step(){
  if(this.stopped)return false;
  const pc=this.pc;
  try{
   if(this.mode==='app'){if(pc===0x3f000000)fail('Точка входа вернулась');if(this.imports.has(pc))fail('Требуется реализация WinCE API '+this.imports.get(pc));if(!this.exec.some(([s,e])=>pc>=s&&pc+4<=e))fail('PC вне исполняемой секции '+h(pc))}
   const i=this.read(pc,4,true),op=i>>>26,rs=i>>>21&31,rt=i>>>16&31,rd=i>>>11&31,sh=i>>>6&31,fn=i&63,imm=i&65535,rr=this.r;
   const prev=this.delay;this.delay=null;let target=null,next=u(pc+4);const branch=cond=>{target=cond?u(pc+4+(sx(imm)<<2)):u(pc+8)};const ea=()=>u(rr[rs]+sx(imm));
   const tr={pc:h(pc),opcode:h(i)};this.trace.push(tr);if(this.trace.length>200)this.trace.shift();
   if(op===0){
    switch(fn){case 0:rr[rd]=rr[rt]<<sh;break;case 2:rr[rd]=rr[rt]>>>sh;break;case 3:rr[rd]=rr[rt]>>sh;break;case 4:rr[rd]=rr[rt]<<(rr[rs]&31);break;case 6:rr[rd]=rr[rt]>>>(rr[rs]&31);break;case 7:rr[rd]=rr[rt]>>(rr[rs]&31);break;
     case 8:target=rr[rs];break;case 9:target=rr[rs];rr[rd]=u(pc+8);break;case 10:if(!rr[rt])rr[rd]=rr[rs];break;case 11:if(rr[rt])rr[rd]=rr[rs];break;
     case 16:rr[rd]=this.hi;break;case 17:this.hi=rr[rs];break;case 18:rr[rd]=this.lo;break;case 19:this.lo=rr[rs];break;
     case 24:case 25:{const a=BigInt(fn===24?rr[rs]|0:rr[rs]),b=BigInt(fn===24?rr[rt]|0:rr[rt]),v=BigInt.asUintN(64,a*b);this.lo=Number(v&0xffffffffn);this.hi=Number(v>>32n);break}
     case 26:case 27:{const a=fn===26?rr[rs]|0:rr[rs],b=fn===26?rr[rt]|0:rr[rt];if(!b)fail('Деление на ноль');this.lo=Math.trunc(a/b)>>>0;this.hi=(a%b)>>>0;break}
     case 33:rr[rd]=rr[rs]+rr[rt];break;case 35:rr[rd]=rr[rs]-rr[rt];break;case 36:rr[rd]=rr[rs]&rr[rt];break;case 37:rr[rd]=rr[rs]|rr[rt];break;case 38:rr[rd]=rr[rs]^rr[rt];break;case 39:rr[rd]=~(rr[rs]|rr[rt]);break;case 42:rr[rd]=(rr[rs]|0)<(rr[rt]|0)?1:0;break;case 43:rr[rd]=rr[rs]<rr[rt]?1:0;break;
     default:fail('Не реализована инструкция SPECIAL '+h(i));}
   }else switch(op){
    case 1:if(rt===0)branch((rr[rs]|0)<0);else if(rt===1)branch((rr[rs]|0)>=0);else fail('Не реализован REGIMM '+h(i));break;
    case 2:case 3:if(op===3)rr[31]=u(pc+8);target=u(((pc+4)&0xf0000000)|((i&0x03ffffff)<<2));break;
    case 4:branch(rr[rs]===rr[rt]);break;case 5:branch(rr[rs]!==rr[rt]);break;case 6:branch((rr[rs]|0)<=0);break;case 7:branch((rr[rs]|0)>0);break;
    case 8:{const v=(rr[rs]|0)+sx(imm);if(v>2147483647||v< -2147483648)fail('MIPS overflow');rr[rt]=v;break}case 9:rr[rt]=rr[rs]+sx(imm);break;
    case 10:rr[rt]=(rr[rs]|0)<sx(imm)?1:0;break;case 11:rr[rt]=rr[rs]<u(sx(imm))?1:0;break;case 12:rr[rt]=rr[rs]&imm;break;case 13:rr[rt]=rr[rs]|imm;break;case 14:rr[rt]=rr[rs]^imm;break;case 15:rr[rt]=imm<<16;break;
    case 16:{if(this.mode!=='kernel')fail('Привилегированная инструкция CP0');const sel=i&7,k=rd+':'+sel;if(rs===4&&sel===0&&[0,2,3,4,5,6,9,10,11,12,13,14,20].includes(rd)){this.cp0.set(k,rr[rt]);tr.note='CP0 '+k+' ← '+h(rr[rt])+' (регистр модели)'}else if(rs===0&&this.cp0.has(k)&&![9,11,12,13,14].includes(rd)){rr[rt]=this.cp0.get(k)}else fail('Требуется модель CP0 / MMU: '+h(i));break}
    case 32:rr[rt]=(this.read(ea(),1)<<24)>>24;break;case 33:rr[rt]=(this.read(ea(),2)<<16)>>16;break;case 35:rr[rt]=this.read(ea(),4);break;case 36:rr[rt]=this.read(ea(),1);break;case 37:rr[rt]=this.read(ea(),2);break;
    case 40:this.write(ea(),1,rr[rt]);break;case 41:this.write(ea(),2,rr[rt]);break;case 43:this.write(ea(),4,rr[rt]);break;default:fail('Не реализована MIPS-инструкция '+h(i));
   }
   rr[0]=0;if(prev!==null){if(target!==null)fail('Ветвление в delay slot');next=prev}else if(target!==null)this.delay=target;
   this.pc=u(next);this.steps++;return true;
  }catch(e){this.stopped=e.message+' @ '+h(pc);this.pc=pc;return false;}
 }
 run(budget=10000){const limit=Math.min(100000,Math.max(1,budget|0));for(let i=0;i<limit&&!this.stopped;i++)this.step();return this.status()}
 status(){return {mode:this.mode,pc:h(this.pc),steps:this.steps,stopped:this.stopped,pages:this.pages.size,registers:Array.from(this.r,h),trace:this.trace.slice()}}
}
return {Archive,parseBin,parsePE,Probe,crc32,h};
});
