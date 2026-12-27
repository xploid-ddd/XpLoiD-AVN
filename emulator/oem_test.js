'use strict';
const fs=require('fs'),path=require('path'),assert=require('assert'),zlib=require('zlib');
const O=require('./oem.js');
const write=(a,p,v)=>a.writeUInt32LE(v>>>0,p);
function bin(words,opts={}){
 const b=Buffer.alloc(15+12+words.length*4+12);b.write('B000FF\n');const start=opts.start||0x8dc00000;write(b,7,start);write(b,11,words.length*4);write(b,15,start);write(b,19,words.length*4);words.forEach((v,i)=>write(b,27+i*4,v));let sum=0;for(const x of b.subarray(27,27+words.length*4))sum+=x;write(b,23,sum);write(b,31+words.length*4,start);return b;
}
function zip(name,data,deflate=true){
 const filename=Buffer.from(name),raw=deflate?zlib.deflateRawSync(data):data,crc=O.crc32(data);
 const l=Buffer.alloc(30+filename.length),c=Buffer.alloc(46+filename.length),e=Buffer.alloc(22);
 write(l,0,0x04034b50);l.writeUInt16LE(20,4);l.writeUInt16LE(0x800,6);l.writeUInt16LE(deflate?8:0,8);write(l,14,crc);write(l,18,raw.length);write(l,22,data.length);l.writeUInt16LE(filename.length,26);filename.copy(l,30);
 write(c,0,0x02014b50);c.writeUInt16LE(20,4);c.writeUInt16LE(20,6);c.writeUInt16LE(0x800,8);c.writeUInt16LE(deflate?8:0,10);write(c,16,crc);write(c,20,raw.length);write(c,24,data.length);c.writeUInt16LE(filename.length,28);filename.copy(c,46);
 write(e,0,0x06054b50);e.writeUInt16LE(1,8);e.writeUInt16LE(1,10);write(e,12,c.length);write(e,16,l.length+raw.length);return Buffer.concat([l,raw,c,e])
}
const test=async(name,fn)=>{await fn();console.log('PASS',name)};
(async()=>{
 await test('CRC32 known vector',()=>assert.equal(O.crc32(Buffer.from('123456789')),0xcbf43926));
 const b=bin([0x24080001,0x25080002,0x10000001,0x25080004,0x25080008,0x40177800]);
 await test('BIN header, checksum, record count and entry',()=>{let x=O.parseBin(b);assert.equal(x.records.length,1);assert.equal(x.entry,0x8dc00000);assert.equal(x.sumBytes,24)});
 await test('Corrupt BIN rejected',()=>{let a=Buffer.from(b);a[27]^=1;assert.throws(()=>O.parseBin(a),/сумма/)});
 await test('Actual MIPS branch delay and unsupported CP0 stop',()=>{const p=O.Probe.kernel(O.parseBin(b));p.run(10);assert.equal(p.r[8],15);assert.equal(p.steps,5);assert.match(p.stopped,/CP0/);assert.equal(p.pc,0x8dc00014)});
 await test('Unsupported MMIO is a hard stop, not successful boot',()=>{const p=O.Probe.kernel(O.parseBin(bin([0x3c08b000,0xad000000])));p.run(10);assert.equal(p.steps,1);assert.match(p.stopped,/MMIO/)});
 await test('Step budget and repeatable reset',()=>{const p=O.Probe.kernel(O.parseBin(b));p.run(2);assert.equal(p.steps,2);assert(!p.stopped);p.run(3);assert.equal(p.steps,5);const fresh=O.Probe.kernel(O.parseBin(b));assert.equal(fresh.steps,0)});
 await test('ZIP UTF8 filenames, deflate and payload CRC',async()=>{const a=new O.Archive(zip('магнитола/NK.bin',b));assert.equal(a.entries[0].name,'магнитола/NK.bin');assert.deepEqual(Buffer.from(await a.read(a.entries[0])),b)});
 await test('ZIP stored member and invalid CRC',async()=>{const raw=zip('NK.bin',b,false);const a=new O.Archive(raw);assert.deepEqual(Buffer.from(await a.read(a.entries[0])),b);raw[30+'NK.bin'.length]^=1;const bad=new O.Archive(raw);await assert.rejects(bad.read(bad.entries[0]),/CRC32/)});
 await test('ZIP traversal rejected',()=>assert.throws(()=>new O.Archive(zip('../NK.bin',b)),/имя/));
 await test('PE imports and actual EXE entrypoint stop at API',()=>{const data=fs.readFileSync(path.join(__dirname,'../dist/XpLoiD_AVN.exe'));const pe=O.parsePE(data);assert.equal(pe.machine,0x166);assert.equal(pe.subsystem,9);assert.equal(pe.imports[0].items.length,28);const p=O.Probe.app(pe);p.run(10000);assert(p.steps>0);assert.match(p.stopped,/WinCE API/)});
 await test('Truncated PE rejected',()=>assert.throws(()=>O.parsePE(Buffer.alloc(10)),/MZ/));
 await test('Au13xx profile PRId is readable; strict mode still stops',()=>{const x=O.parseBin(bin([0x40177800]));const p=O.Probe.kernel(x,O.AU13XX);p.step();assert.equal(p.r[23],0x800c8000);assert.equal(p.steps,1);const q=O.Probe.kernel(x);q.step();assert.match(q.stopped,/CP0/)});
 await test('TLB even and odd pages, ASID, dirty and invalid permissions',()=>{const m=new O.MMU(),r=new Map([['0:0',0],['5:0',0],['10:0',0x40000007],['2:0',0x4006],['3:0',0x8002]]);m.op(2,r,0);assert.equal(m.translate(0x40000123,7),0x100123);assert.equal(m.translate(0x40001123,7),0x200123);assert.throws(()=>m.translate(0x40001123,7,true),/modified/);assert.throws(()=>m.translate(0x40000123,8),/miss/);r.set('3:0',0x8000);m.op(2,r,0);assert.throws(()=>m.translate(0x40001123,7),/invalid/);});
 await test('TLB variable 16-KiB pages and global match',()=>{const m=new O.MMU(),r=new Map([['0:0',0],['5:0',0x6000],['10:0',0x40000007],['2:0',0x4007],['3:0',0x8007]]);m.op(2,r,0);assert.equal(m.translate(0x40002345,8),0x102345);assert.equal(m.translate(0x40004345,8),0x200345);r.set('10:0',0x40004004);m.op(8,r,20);assert.equal(r.get('0:0'),0)});
 await test('TLB refill vector and ERET retry original instruction',()=>{const p=O.Probe.kernel(O.parseBin(bin([0x3c084000,0x8d090000,0])),O.AU13XX);p.map(0x80000000,Buffer.from([0x18,0,0,0x42]));p.step();p.step();assert.equal(p.pc,0x80000000);assert.equal(p.exceptions,1);assert.equal(p.cp0.get('14:0'),0x8dc00004);assert.equal(p.cp0.get('8:0'),0x40000000);p.map(0x80100000,Buffer.from([0x78,0x56,0x34,0x12]));p.cp0.set('0:0',0);p.cp0.set('2:0',0x4007);p.cp0.set('3:0',0);p.mmu.op(2,p.cp0,0);p.step();assert.equal(p.pc,0x8dc00004);p.step();assert.equal(p.r[9],0x12345678)});
 await test('Little-endian unaligned load pair',()=>{const p=O.Probe.kernel(O.parseBin(bin([0x3c088001,0x99090001,0x89090004,0])));p.map(0x80010000,Buffer.from([0x11,0x22,0x33,0x44,0x55]));p.run(3);assert.equal(p.r[9],0x55443322)});
 await test('UART scratch, divisor latch, data output and LSR',()=>{const a=new O.UART16550(),b=a.base;a.write(b+14,2,0xa5);assert.equal(a.read(b+14,2),0xa5);a.write(b+6,2,0x80);a.write(b,2,8);assert.equal(a.read(b,2),8);a.write(b+6,2,3);a.write(b,2,65);assert.equal(a.text(),'A');assert.equal(a.read(b+10,2),0x60)});
 await test('GPIC mask and clear, pin configuration, unknown GPIO input stop',()=>{const a=new O.GPIC(),b=a.base;a.write(b+0x40,4,0xff);a.write(b+0x50,4,3);assert.equal(a.read(b+0x40,4),0xfc);a.write(b+0x1000,4,0x42);assert.equal(a.read(b+0x1000,4),0x42);assert.throws(()=>a.read(b,4),/GPIC/)});
 await test('SYS crystal and counter with deterministic clock',()=>{const a=new O.SystemControl(O.AU13XX),b=0x11900000;a.write(b+0x14,4,0x900,0);a.write(b,4,32767,0);assert.equal(a.read(b+0x60,4,0),50);assert.equal(a.read(b+0x14,4,0)&0x20,0x20);assert.equal(a.read(b+0x40,4,600000000),1)});
 await test('Synthetic BOOTARGS is explicit and invalid signature, strict missing',()=>{const n=O.parseBin(bin([0]));const p=O.Probe.kernel(n,O.AU13XX,{emptyBootArgs:true});assert.equal(p.read(0xa00ffc08,4),0);assert.equal(p.status().bootArgs,'synthetic-empty-invalid-signature');const q=O.Probe.kernel(n,O.AU13XX);assert.throws(()=>q.read(0xa00ffc08,4),/Неинициализированная/)});
 console.log('20 OEM lab tests passed (synthetic + project EXE; not full WinCE).');
})().catch(e=>{console.error(e);process.exit(1)});
