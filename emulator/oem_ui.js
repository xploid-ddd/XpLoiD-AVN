(function(){
'use strict';
const $=s=>document.getElementById(s),O=AVNOem;
let archive=null,selected=null,parsed=null,kind=null,cpu=null,job=0,running=false,loadId=0,mode=false;
const fmt=n=>n.toLocaleString('ru-RU'), mb=n=>(n/1048576).toFixed(2)+' МБ';
const set=(id,x)=>$(id).textContent=x;
function toggle(to){
 mode=to;$('customMode').hidden=to;$('oemMode').hidden=!to;$('modeCustom').setAttribute('aria-selected',String(!to));$('modeOEM').setAttribute('aria-selected',String(to));
 if(!to)pause();
}
$('modeCustom').onclick=()=>toggle(false);$('modeOEM').onclick=()=>toggle(true);
function clearScreen(){const a=document.createElement('div'),b=document.createElement('strong'),p=document.createElement('p');b.textContent='Штатное меню пока недоступно';p.textContent='Ядро исполняется, но драйвер дисплея и штатное меню пока не загружены.';p.className='oem-note';a.append(b,p);$('oemScreen').replaceChildren(a);set('oemScreenTag','Не запущен')}
function pause(){job++;running=false;update()}
function clearSelected(){
 pause();selected=null;parsed=null;kind=null;cpu=null;clearScreen();set('oemInfo','Нет выбранного файла.');set('oemImports','—');update();
}
function resetAll(){
 loadId++;archive=null;clearSelected();$('oemSelect').replaceChildren(new Option('Сначала открой архив',''));$('oemSelect').disabled=true;$('oemLoad').disabled=true;set('oemArchiveInfo','Образ не загружен');
}
function newCpu(){if(kind!=='NK.bin')return O.Probe.app(parsed);const mode=$('oemProfile').value;return O.Probe.kernel(parsed,mode==='strict'?null:O.AU13XX,{emptyBootArgs:mode==='empty'})}
function update(){
 const s=cpu?.status(),can=!!parsed&&(kind==='NK.bin'||kind==='PE EXE (MIPS/CE)');
 set('oemSteps',fmt(s?.steps||0));set('oemTLB',fmt(s?.tlbWrites||0));set('oemEx',fmt(s?.exceptions||0));set('oemUart',s?.uartText||'—');$('oemUart').scrollTop=$('oemUart').scrollHeight;set('oemPC',s?.pc||'—');set('oemRAM',fmt(s?.pages||0));set('oemKind',kind==='NK.bin'?'Ядро':kind==='PE EXE (MIPS/CE)'?'Процесс':'—');
 set('oemRunState',running?'Выполняется':s?.stopped?'Остановлен':s?.steps?'Пауза':can?'Готов к пробе':'Ожидание файла');
 set('oemBlock',s?.stopped|| (running?'Выполняется ограниченное число инструкций.':can?'Будем исполнять оригинальный код, до первого неподдерживаемого обращения.':'Выбери NK.bin или MIPS EXE.'));
 set('oemTrace',s?.trace.length?s.trace.map(t=>t.pc+'  '+t.opcode+(t.note?'  '+t.note:'')).join('\n'):'—');$('oemTrace').scrollTop=$('oemTrace').scrollHeight;
 $('oemProfile').disabled=running||kind==='PE EXE (MIPS/CE)';$('oemRun').disabled=!can||running||!!s?.stopped;$('oemStep').disabled=!can||running||!!s?.stopped;$('oemReset').disabled=!can||running;$('oemPause').disabled=!running;$('oemReport').disabled=!s;
}
async function inspect(name,bytes,token){
 if(token!==loadId)return;clearSelected();selected={name,size:bytes.length};const lower=name.toLowerCase();
 try{
  if(lower.endsWith('.bin')){
   parsed=O.parseBin(bytes);kind='NK.bin';
   set('oemInfo',name+'\n'+mb(parsed.size)+' · '+fmt(parsed.records.length)+' записей\nКонтрольные суммы всех записей: OK\nАдрес образа: '+O.h(parsed.start)+'\nТочка входа: '+O.h(parsed.entry)+'\nДиапазон: '+mb(parsed.span));
  }else if(/\.(exe|dll)$/.test(lower)){
   parsed=O.parsePE(bytes);
   kind=parsed.machine===0x166&&parsed.subsystem===9&&!(parsed.flags&0x2000)&&lower.endsWith('.exe')?'PE EXE (MIPS/CE)':'PE (только анализ)';
   const count=parsed.imports.reduce((a,x)=>a+x.items.length,0);
   set('oemInfo',name+'\n'+mb(bytes.length)+' · Machine '+O.h(parsed.machine)+' · Subsystem '+parsed.subsystem+'\nТочка входа: '+O.h(parsed.entry)+'\nРазмер образа: '+mb(parsed.imageSize)+'\n'+parsed.sections.length+' секций, '+count+' импортов, '+parsed.imports.length+' DLL');
   set('oemImports',parsed.imports.map(d=>d.dll+' ('+d.items.length+')\n'+d.items.map(i=>i.name).join('  ')).join('\n\n')||'Нет статических импортов');
  }else if(/\.(bmp|png)$/.test(lower)){
   kind='Изображение';
   if(bytes.length>8*1024*1024)throw Error('Размер изображения больше 8 МБ');
   let bin='';for(let i=0;i<bytes.length;i+=0x8000)bin+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
   const img=new Image();img.alt='Оригинальный файл из выбранного архива';img.src='data:image/'+(lower.endsWith('.bmp')?'bmp':'png')+';base64,'+btoa(bin);
   img.onerror=()=>{if(token===loadId){clearScreen();set('oemInfo',name+'\nБраузер не смог открыть изображение')}};
   $('oemScreen').replaceChildren(img);set('oemScreenTag','Исходный ресурс');
   img.onload=()=>{if(token===loadId)set('oemInfo',name+'\n'+img.naturalWidth+' × '+img.naturalHeight+' · '+fmt(bytes.length)+' байт\nПросмотр файла, не эмуляция меню.')};
   set('oemInfo',name+'\nОригинальный ресурс из архива');
  }else throw Error('Формат не поддерживается.');
 }catch(e){parsed=null;kind=null;set('oemInfo',name+'\nОшибка: '+e.message)}
 update();
}
async function chooseFile(){
 const f=$('oemFile').files[0];if(!f)return;resetAll();const token=loadId;
 set('oemArchiveInfo','Открывается '+f.name+'…');
 try{
  if(f.size>128*1024*1024)throw Error('Лимит файла 128 МБ');
  const b=new Uint8Array(await f.arrayBuffer());if(token!==loadId)return;
  if(f.name.toLowerCase().endsWith('.zip')){
   archive=new O.Archive(b);const entries=archive.entries.filter(e=>/\.(bin|exe|dll|png|bmp)$/i.test(e.name));const ranks=e=>/\/nk\.bin$/i.test('/'+e.name)?(/activesync/i.test(e.name)?1:0):/\.exe$/i.test(e.name)?2:/\.dll$/i.test(e.name)?3:/\.bin$/i.test(e.name)?4:5;
   entries.sort((a,b)=>ranks(a)-ranks(b)||a.name.localeCompare(b.name));$('oemSelect').replaceChildren(...entries.map(e=>new Option(e.name,archive.entries.indexOf(e))));
   $('oemSelect').disabled=!entries.length;$('oemLoad').disabled=!entries.length;set('oemArchiveInfo',f.name+' · '+mb(f.size)+'\n'+fmt(archive.entries.length)+' файлов; '+fmt(entries.length)+' поддерживаемых.\nОбраз читается только локально.');
   if(entries.length)await openSelected()
  }else{set('oemArchiveInfo',f.name+' · '+mb(f.size)+'\nОтдельный локальный файл');await inspect(f.name,b,token)}
 }catch(e){if(token===loadId)set('oemArchiveInfo','Ошибка: '+e.message)}
}
async function openSelected(){
 if(!archive)return;const e=archive.entries[Number($('oemSelect').value)];if(!e)return;const token=++loadId;
 clearSelected();set('oemInfo','Чтение '+e.name+'…');
 try{const b=await archive.read(e);await inspect(e.name,b,token)}catch(err){if(token===loadId)set('oemInfo','Ошибка: '+err.message)}
}
$('oemFile').onchange=chooseFile;$('oemLoad').onclick=openSelected;$('oemClear').onclick=()=>{resetAll();$('oemFile').value=''};
function ensureCpu(){if(!cpu)cpu=newCpu();}
function launch(){
 try{ensureCpu();running=true;const id=++job;let left=cpu.profile?12000000:3000000;update();
  function batch(){if(id!==job||!running)return;const before=cpu.steps;cpu.run(100000);left-=Math.max(1,cpu.steps-before);if(cpu.stopped||left<=0){running=false;update();return}update();setTimeout(batch,0)}
  setTimeout(batch,0)
 }catch(e){running=false;update();set('oemBlock','Ошибка: '+e.message)}
}
$('oemRun').onclick=launch;$('oemStep').onclick=()=>{try{ensureCpu();cpu.step();update()}catch(e){set('oemBlock','Ошибка: '+e.message)}};
$('oemProfile').onchange=()=>{pause();cpu=null;const m=$('oemProfile').value;set('oemProfileNote',m==='strict'?'Строгая проверка без аппаратной модели.':m==='hardware'?'При обращении к неизвестному BOOTARGS остановка. PRId 0x800c8000; 600 МГц, 256 МиБ — гипотеза.':'Экспериментальный Au13xx AA, 600 МГц, 32 TLB, 256 МиБ RAM. Частота и RAM не измерены. Пустой BOOTARGS — заведомо неверная подпись, не оригинальные параметры загрузчика.');update()};$('oemPause').onclick=pause;$('oemReset').onclick=()=>{pause();cpu=null;update()};
$('oemReport').onclick=()=>{
 if(!cpu)return;const s=cpu.status();const out={file:selected?.name,size:selected?.size,kind,notice:'Experimental startup probe, not full WinCE or Au1300 emulation. Includes locally captured OEM UART text; review before sharing. No original file bytes.',...s};
 const url=URL.createObjectURL(new Blob([JSON.stringify(out,null,2)],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download='XpLoiD_AVN_OEM_probe.json';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)
};
update();
})();
