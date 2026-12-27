/* XpLoiD AVN offline machine-code test bench.
 * Limited MIPS32 little-endian interpreter + modeled WinCE 6 APIs.
 * Does not execute host code, access physical devices, network or filesystem.
 */
(function(root,factory){const lib=factory();if(typeof module==='object'&&module.exports)module.exports=lib;else root.XpAVN=lib;})(typeof globalThis!=='undefined'?globalThis:this,function(){
'use strict';
const API={1177:'GetModuleHandleW',95:'RegisterClassW',246:'CreateWindowExW',266:'ShowWindow',267:'UpdateWindow',861:'GetMessageW',870:'TranslateMessage',859:'DispatchMessageW',264:'DefWindowProcW',866:'PostQuitMessage',265:'DestroyWindow',885:'GetSystemMetrics',858:'MessageBoxW',166:'GetFileAttributesW',875:'SetTimer',876:'KillTimer',931:'CreateSolidBrush',260:'BeginPaint',261:'EndPaint',935:'FillRect',923:'SetBkMode',924:'SetTextColor',945:'DrawTextW',921:'SelectObject',912:'DeleteObject',895:'CreateFontIndirectW',250:'InvalidateRect',249:'GetClientRect'};
const MEM=0x400000,STUB=0x200000,STACK=0x310000,STOP=0x20fff0,CALLBACK=0x20ffe0;
const unsigned=x=>x>>>0, sign16=x=>(x<<16)>>16, signed=x=>x|0;
const hex=x=>'0x'+(x>>>0).toString(16).padStart(8,'0');
const rgb=x=>'#'+[x&255,(x>>>8)&255,(x>>>16)&255].map(n=>n.toString(16).padStart(2,'0')).join('');
class Bench{
 constructor(bytes,options={},onEvent=()=>{}){
  this.bytes=new Uint8Array(bytes);this.opt={width:800,height:480,clientW:740,clientH:406,timerFail:false,windowFail:false,registerFail:false,devicePaths:{'\\MD':16,'\\Storage Card3\\CorePlayer\\wolfNCU.exe':128},...options};
  this.emit=onEvent;this.mem=new Uint8Array(MEM);this.dv=new DataView(this.mem.buffer);this.r=new Uint32Array(32);this.pc=0;this.delay=null;this.steps=0;this.apiCalls=0;this.queue=[];this.wait=null;this.frames=[];this.calls=[];this.log=[];this.pathReads=[];this.gdi=new Map();this.next=100;this.dc={font:0,color:'#fff',background:1};this.draw=[];this.painting=false;this.window=null;this.visible=false;this.quit=false;this.terminated=false;this.activeCallback=null;this.timer=null;this.stopReason='';this.stubs=new Map();this.load();
 }
 fail(s){throw new Error(s);}
 bounds(p,n){if(!Number.isInteger(p)||p<0||p+n>MEM) this.fail('Недоступная память '+hex(p));}
 u16(p){this.bounds(p,2);return this.dv.getUint16(p,true);}
 u32(p){this.bounds(p,4);return this.dv.getUint32(p,true);}
 w32(p,v){this.bounds(p,4);this.dv.setUint32(p,v>>>0,true);}
 ascii(p){let s='';for(let i=0;i<512;i++){this.bounds(p+i,1);const c=this.mem[p+i];if(!c)return s;s+=String.fromCharCode(c);}this.fail('Незавершённая строка ASCII');}
 str(p){if(!p)return '';let s='';for(let i=0;i<4096;i+=2){const c=this.u16(p+i);if(!c)return s;s+=String.fromCharCode(c);}this.fail('Незавершённая строка WCHAR');}
 load(){
  const b=this.bytes;if(b.length<512||b.length>2*1024*1024)this.fail('Неверный размер PE');const d=new DataView(b.buffer,b.byteOffset,b.byteLength);
  const u16=i=>d.getUint16(i,true),u32=i=>d.getUint32(i,true);
  if(u16(0)!==0x5a4d)this.fail('Не MZ/PE');const pe=u32(60);
  if(pe> b.length-248||u32(pe)!==0x4550||u16(pe+4)!==0x166)this.fail('Поддерживается только PE32 MIPS R4000');
  const n=u16(pe+6),o=pe+24,opts=u16(pe+20);if(n<1||n>16||opts<224||u16(o)!==0x10b||u16(o+68)!==9)this.fail('Ожидается Windows CE GUI PE32');
  this.base=u32(o+28);const imsize=u32(o+56),hdr=u32(o+60),entry=u32(o+16);
  if(this.base!==0x10000||!imsize||imsize>0x180000||hdr>b.length||this.base+imsize>=STUB)this.fail('Неподдерживаемая раскладка PE');
  this.mem.set(b.subarray(0,hdr),this.base);let executable=false;this.sections=[];
  for(let i=0;i<n;i++){
   let p=o+opts+40*i;if(p+40>b.length)this.fail('Повреждённая таблица секций');
   let name=String.fromCharCode(...b.subarray(p,p+8)).replace(/\0.*/,'');
   const vs=u32(p+8),rva=u32(p+12),rs=u32(p+16),raw=u32(p+20),flags=u32(p+36);
   if(rva+Math.max(vs,rs)>imsize||raw+rs>b.length)this.fail('Повреждённая секция '+name);
   this.mem.set(b.subarray(raw,raw+rs),this.base+rva);
   if((flags&0x20000000)&&entry>=rva&&entry<rva+Math.max(vs,rs))executable=true;
   this.sections.push({name,rva,size:vs,flags});
  }
  if(!executable)this.fail('Точка входа вне кода');
  const dir=u32(o+104);if(!dir)this.fail('Отсутствует таблица импорта');
  let desc=this.base+dir,count=0;this.imports=[];
  for(let j=0;j<16;j++,desc+=20){
   const oft=this.u32(desc),name=this.u32(desc+12),iat=this.u32(desc+16);
   if(!oft&&!name&&!iat)break;
   if(!name||!iat||this.ascii(this.base+name).toLowerCase()!=='coredll.dll')this.fail('DLL не поддерживается моделью');
   let from=this.base+(oft||iat),to=this.base+iat;
   for(let k=0;k<256;k++,from+=4,to+=4){
    const val=this.u32(from);if(!val)break;
    const ord=val&65535,api=API[ord];if(!(val&0x80000000)||!api)this.fail('Неизвестный импорт COREDLL: '+ord);
    const stub=STUB+count*16;if(stub>=CALLBACK)this.fail('Слишком много импортов');
    this.w32(to,stub);this.stubs.set(stub,api);this.imports.push({ordinal:ord,name:api});count++;
   }
  }
  this.entry=this.base+entry;this.pc=this.entry;this.r[29]=STACK;this.r[31]=STOP;
  this.info={size:b.length,machine:'MIPS R4000 LE',subsystem:'Windows CE GUI',entry:hex(this.entry),imports:count};
  this.note('PE загружен: '+b.length+' байт, '+count+' импортов');
 }
 note(s){this.log.push(s);if(this.log.length>160)this.log.shift();this.emit('log',s);}
 event(s,v){this.emit(s,v);}
 nextHandle(obj){const id=++this.next;this.gdi.set(id,obj);return id;}
 args(){let a=Array.from(this.r.slice(4,8));for(let i=4;i<12;i++)a.push(this.u32(this.r[29]+i*4));return a;}
 ret(v){this.r[2]=v>>>0;this.pc=this.r[31];}
 queuePaint(){if(this.visible&&!this.queue.some(m=>m.msg===15))this.queue.push({msg:15,w:0,l:0});}
 post(msg,w=0,l=0){if(this.terminated)return;this.queue.push({msg,w,l});this.resume();}
 setPath(path,present,dir=true){if(present)this.opt.devicePaths[path]=dir?16:128;else delete this.opt.devicePaths[path];if(this.visible){this.queuePaint();this.resume();}}
 putMessage(pos,m){
  this.w32(pos,this.window?this.window.hwnd:0);this.w32(pos+4,m.msg);this.w32(pos+8,m.w);this.w32(pos+12,m.l);
  this.w32(pos+16,0);this.w32(pos+20,0);this.w32(pos+24,0);
 }
 model(name,a){
  this.apiCalls++;this.calls.push(name);if(this.calls.length>2000)this.calls.shift();
  let v=1;
  switch(name){
   case 'GetSystemMetrics':v=a[0]===0?this.opt.width:this.opt.height;break;
   case 'MessageBoxW':
    this.wait={kind:'dialog',text:this.str(a[1]),caption:this.str(a[2]),cancel:!!(a[3]&1)};
    this.note('MessageBox: '+this.wait.text);this.event('dialog',this.wait);return;
   case 'GetModuleHandleW':v=this.base;break;
   case 'CreateSolidBrush':v=this.nextHandle({type:'brush',color:rgb(a[0])});break;
   case 'CreateFontIndirectW':v=this.nextHandle({type:'font',px:Math.min(96,Math.max(10,Math.abs(signed(this.u32(a[0]))))),weight:this.u32(a[0]+16),face:this.str(a[0]+28)});break;
   case 'RegisterClassW':this.wndproc=this.u32(a[0]+4);this.note('RegisterClassW: '+this.str(this.u32(a[0]+36)));v=this.opt.registerFail?0:1;break;
   case 'CreateWindowExW':
    if(this.opt.windowFail){v=0;break;}
    if(!this.wndproc)this.fail('Окно без WndProc');
    this.window={hwnd:0x8123,title:this.str(a[2]),x:signed(a[4]),y:signed(a[5]),w:a[6],h:a[7],clientW:this.opt.clientW,clientH:this.opt.clientH};
    this.note('CreateWindowExW: '+this.window.title+' '+a[6]+'×'+a[7]);v=this.window.hwnd;break;
   case 'GetClientRect':this.w32(a[1],0);this.w32(a[1]+4,0);this.w32(a[1]+8,this.opt.clientW);this.w32(a[1]+12,this.opt.clientH);break;
   case 'SetTimer':if(this.opt.timerFail){v=0;this.note('SetTimer: имитация ошибки');break;}this.timer={id:a[1],duration:a[2],remaining:a[2]};this.note('SetTimer: '+a[2]+' ms');this.event('timer',this.timer);v=a[1];break;
   case 'KillTimer':this.timer=null;this.event('timer',null);break;
   case 'ShowWindow':this.visible=a[1]!==0;this.event('window',this.window);break;
   case 'UpdateWindow':case 'InvalidateRect':this.queuePaint();break;
   case 'GetMessageW':
    if(this.quit){v=0;break;}
    if(!this.queue.length){this.wait={kind:'message',ptr:a[0]};return;}
    this.putMessage(a[0],this.queue.shift());v=1;break;
   case 'TranslateMessage':break;
   case 'DispatchMessageW':{
    if(this.activeCallback)this.fail('Вложенный DispatchMessageW не поддерживается');
    const p=a[0],hwnd=this.u32(p),msg=this.u32(p+4),w=this.u32(p+8),l=this.u32(p+12);
    this.activeCallback={ra:this.r[31],sp:this.r[29],s:Array.from(this.r.slice(16,24))};
    this.r[29]-=64;this.r[4]=hwnd;this.r[5]=msg;this.r[6]=w;this.r[7]=l;this.r[31]=CALLBACK;this.pc=this.wndproc;return;
   }
   case 'DefWindowProcW':v=0;break;
   case 'DestroyWindow':
    if(!this.window||a[0]!==this.window.hwnd)this.fail('Окно не принадлежит программе');
    this.visible=false;this.queue=this.queue.filter(m=>m.msg!==15);this.queue.push({msg:2,w:0,l:0});this.event('window',null);this.note('DestroyWindow: собственное окно закрыто');break;
   case 'PostQuitMessage':this.quit=true;this.queue=[];this.note('PostQuitMessage');break;
   case 'BeginPaint':this.draw=[];this.painting=true;this.dc={font:0,color:'#fff',background:1};v=0x66;break;
   case 'EndPaint':this.painting=false;this.frames=this.draw.slice();this.event('frame',this.frames);break;
   case 'FillRect':{
    const rect=[0,4,8,12].map(i=>signed(this.u32(a[1]+i)));const brush=this.gdi.get(a[2]);this.draw.push({type:'fill',rect,color:brush?.color||'#101b27'});break;
   }
   case 'SelectObject':v=this.dc.font;this.dc.font=a[1];break;
   case 'SetBkMode':v=this.dc.background;this.dc.background=a[1];break;
   case 'SetTextColor':this.dc.color=rgb(a[1]);break;
   case 'DrawTextW':{
    const rect=[0,4,8,12].map(i=>signed(this.u32(a[3]+i)));const font=this.gdi.get(this.dc.font)||{px:17,weight:400,face:'Tahoma'};
    let text=this.str(a[1]);if(a[2]!==0xffffffff)text=text.slice(0,a[2]);
    this.draw.push({type:'text',rect,text,font,color:this.dc.color,center:!!(a[4]&1),vcenter:!!(a[4]&4)});v=font.px;break;
   }
   case 'DeleteObject':v=this.gdi.delete(a[0])?1:0;break;
   case 'GetFileAttributesW':{const path=this.str(a[0]);v=Object.hasOwn(this.opt.devicePaths,path)?this.opt.devicePaths[path]:0xffffffff;this.pathReads.push({path,found:v!==0xffffffff});this.note(path+' → '+(v===0xffffffff?'не найден':'найден'));break;}
   default:this.fail('Неизвестное API '+name);
  }
  this.ret(v);
 }
 step(){
  if(this.pc===STOP){this.terminated=true;this.visible=false;this.stopReason='Программа завершилась';this.event('exit',this.stopReason);this.note(this.stopReason);return;}
  if(this.pc===CALLBACK){
   const cb=this.activeCallback;if(!cb)this.fail('Неожиданный возврат callback');
   this.r[29]=cb.sp;this.r[31]=cb.ra;for(let i=0;i<8;i++)if(this.r[16+i]!==cb.s[i])this.fail('Нарушение MIPS ABI: s'+i);
   this.pc=cb.ra;this.activeCallback=null;return;
  }
  const api=this.stubs.get(this.pc);if(api){this.model(api,this.args());return;}
  let pc=this.pc;
  if(!this.sections.some(s=>(s.flags&0x20000000)&&pc>=this.base+s.rva&&pc+4<=this.base+s.rva+s.size))this.fail('PC вне исполняемой секции: '+hex(pc));
  const ins=this.u32(pc);let op=ins>>>26,rs=ins>>>21&31,rt=ins>>>16&31,rd=ins>>>11&31,sh=ins>>>6&31,fun=ins&63,imm=ins&65535;
  let branch=null;const old=this.delay;this.delay=null;this.pc=pc+4;
  switch(op){
   case 0:
    if(ins===0)break;
    if(fun===0x21)this.r[rd]=this.r[rs]+this.r[rt];
    else if(fun===2)this.r[rd]=this.r[rt]>>>sh;
    else if(fun===8)branch=this.r[rs];
    else if(fun===9){const target=this.r[rs];this.r[rd]=pc+8;branch=target;}
    else this.fail('Неподдерживаемый SPECIAL '+hex(ins)+' @ '+hex(pc));break;
   case 9:this.r[rt]=this.r[rs]+sign16(imm);break;
   case 15:this.r[rt]=imm<<16;break;
   case 13:this.r[rt]=this.r[rs]|imm;break;
   case 12:this.r[rt]=this.r[rs]&imm;break;
   case 11:this.r[rt]=this.r[rs]<(sign16(imm)>>>0)?1:0;break;
   case 35:this.r[rt]=this.u32(unsigned(this.r[rs]+sign16(imm)));break;
   case 43:this.w32(unsigned(this.r[rs]+sign16(imm)),this.r[rt]);break;
   case 4:branch=this.r[rs]===this.r[rt]?unsigned(pc+4+(sign16(imm)<<2)):pc+8;break;
   case 5:branch=this.r[rs]!==this.r[rt]?unsigned(pc+4+(sign16(imm)<<2)):pc+8;break;
   default:this.fail('Неподдерживаемая MIPS-инструкция '+hex(ins)+' @ '+hex(pc));
  }
  this.r[0]=0;
  if(old!==null){if(branch!==null)this.fail('Ветвление в delay slot');this.pc=old;}
  else if(branch!==null)this.delay=branch;
  this.steps++;
 }
 run(limit=500000){
  if(this.terminated||this.wait)return;
  try{
   let n=0;while(!this.wait&&!this.terminated&&n<limit){this.step();n++;}
   if(n>=limit&&!this.wait&&!this.terminated)this.fail('Достигнут лимит инструкций; тест остановлен');
  }catch(e){this.terminated=true;this.visible=false;this.stopReason=e.message;this.note('ОШИБКА: '+e.message);this.event('error',e.message);}
  this.event('status',this.status());
 }
 answer(ok){if(this.wait?.kind!=='dialog')return;this.wait=null;this.ret(ok?1:2);this.event('dialog',null);this.run();}
 resume(){
  if(this.terminated)return;
  if(this.wait?.kind==='message'){
   if(!this.quit&&!this.queue.length)return;
   const p=this.wait.ptr;this.wait=null;
   if(this.quit)this.ret(0);else{this.putMessage(p,this.queue.shift());this.ret(1);}
  }
  this.run();
 }
 tap(x,y){if(this.visible&&this.window)this.post(0x202,0,((Math.trunc(y)&65535)<<16)|(Math.trunc(x)&65535));}
 close(){if(this.visible)this.post(0x10);}
 tick(ms){if(!this.timer||this.terminated)return;this.timer.remaining=Math.max(0,this.timer.remaining-ms);this.event('timer',this.timer);if(!this.timer.remaining&&!this.timer.fired){this.timer.fired=true;this.note('WM_TIMER: истекло время');this.post(0x113,this.timer.id,0);}}
 status(){return {steps:this.steps,apiCalls:this.apiCalls,wait:this.wait?.kind||null,visible:this.visible,terminated:this.terminated,stopReason:this.stopReason,pc:hex(this.pc),gdi:this.gdi.size,pathReads:this.pathReads.length};}
}
return {Bench,API};
});
