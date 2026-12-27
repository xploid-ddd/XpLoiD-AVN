'use strict';
const fs=require('fs'),path=require('path'),assert=require('assert');
const {Bench}=require('./mips.js');
const bin=fs.readFileSync(path.join(__dirname,'../dist/XpLoiD_AVN.exe'));
function boot(options={}){const b=new Bench(bin,options);b.run();return b;}
function text(b){return b.frames.filter(c=>c.type==='text').map(c=>c.text)}
function expectUi(b,str){assert(text(b).includes(str),'missing '+str)}
function finish(b){assert(b.terminated,!b.stopReason?undefined:b.stopReason);assert.strictEqual(b.stopReason,'Программа завершилась');assert.strictEqual(b.gdi.size,0);assert(!b.visible)}
const results=[];
function test(name,fn){fn();results.push(name);console.log('PASS',name)}
test('PE machine, CE subsystem, and ordinal validation',()=>{let b=boot();assert.equal(b.imports.length,28);assert.equal(b.wait.kind,'dialog');const bad=Buffer.from(bin);bad[0]=0;assert.throws(()=>new Bench(bad),/MZ/);});
test('Cancel before creating a window',()=>{let b=boot();b.answer(false);finish(b);assert(!b.calls.includes('CreateWindowExW'))});
test('Normal entry and real MIPS WM_PAINT',()=>{let b=boot();b.answer(true);assert(b.visible);expectUi(b,'Независимая оболочка');assert(b.steps>1000);assert.equal(b.wait.kind,'message');});
test('USB tile, path statuses, and changing virtual storage',()=>{let b=boot();b.answer(true);b.tap(29,200);expectUi(b,'USB и точки подключения');assert.equal(text(b).filter(x=>x==='Найден').length,1);b.setPath('\\USB Disk',true);assert.equal(text(b).filter(x=>x==='Найден').length,2);b.tap(560,130);assert(b.calls.includes('InvalidateRect'));b.setPath('\\MD',false);assert.equal(text(b).filter(x=>x==='Найден').length,1)});
test('Media checks actual fixed paths and refresh',()=>{let b=boot();b.answer(true);b.tap(380,74);expectUi(b,'Мультимедиа');assert.equal(text(b).filter(x=>x==='Найден').length,1);b.setPath('\\Storage Card3\\CorePlayer\\CorePlayer.exe',true,false);assert.equal(text(b).filter(x=>x==='Найден').length,2);});
test('Project page and ignored tap outside controls',()=>{let b=boot();b.answer(true);b.tap(570,74);expectUi(b,'CarPlay / Android Auto');b.tap(723,350);expectUi(b,'Bluetooth HD');});
test('Exit button and GDI cleanup',()=>{let b=boot();b.answer(true);b.tap(625,22);finish(b)});
test('Title bar close and event loop exit',()=>{let b=boot();b.answer(true);b.close();finish(b)});
test('Auto exit after simulated 180 seconds',()=>{let b=boot();b.answer(true);b.tick(179999);assert(b.visible);b.tick(1);finish(b)});
test('Timer creation failure closes without displaying',()=>{let b=boot({timerFail:true});b.answer(true);assert(!b.visible&&b.wait.kind==='dialog');b.answer(true);finish(b)});
test('Smaller screen declines to open',()=>{let b=boot({width:640});assert(b.wait.kind==='dialog');b.answer(true);finish(b);assert(!b.calls.includes('RegisterClassW'))});
test('Window creation failure frees resources',()=>{let b=boot({windowFail:true});b.answer(true);assert(b.wait.kind==='dialog');b.answer(true);finish(b)});
test('Smaller client area frees resources',()=>{let b=boot({clientW:680,clientH:390});b.answer(true);assert(b.wait.kind==='dialog');b.answer(true);finish(b)});
console.log(results.length+' browser-engine tests passed. Real CE hardware not tested.');
