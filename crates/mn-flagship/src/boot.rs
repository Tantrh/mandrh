//! Build-time generator for `boot.js` keeping Rust and JS `FlagshipHeader` offsets single-source.

use crate::protocol::{FLAGSHIP_ABI_VERSION, FLAGSHIP_MAGIC, FlagshipHeader, HEADER_SIZE};
use core::mem::offset_of;

/// Hard byte cap for emitted `boot.js` (`8 KiB` raw).
pub const BOOT_JS_HARD_CAP: usize = 8_192;

/// Renders the minimal WebGL2 bootstrap ES module for all 4 Mandrh flagship 3D games.
pub fn render_boot_js() -> String {
    let om = offset_of!(FlagshipHeader, magic);
    let ov = offset_of!(FlagshipHeader, abi_version);
    let oc = offset_of!(FlagshipHeader, cmd_bytes);
    let oa = offset_of!(FlagshipHeader, audio_event_count);
    let oh = offset_of!(FlagshipHeader, hud_offset);
    let ol = offset_of!(FlagshipHeader, hud_bytes);

    format!(
        r#"const MG={FLAGSHIP_MAGIC},AB={FLAGSHIP_ABI_VERSION},HD={HEADER_SIZE},OM={om},OV={ov},OC={oc},OA={oa},OH={oh},OL={ol};
const D=document,W=window,$=i=>D.getElementById(i),S=D.querySelector('script[data-flagship="mandrh"]'),R=$("flagship-stage"),C=$("flagship-canvas");
if(!S||!R||!C){{}}else{{
const dec=new TextDecoder(),day=Math.floor(Date.now()/864e5),gid=+(S.dataset.gameId||"1"),a=k=>$("fs-"+k);
const tx=(e,v)=>{{if(e)e.textContent=v;}},cl=(e,f)=>e?.addEventListener("click",f),on=(e,t,f,o)=>e?.addEventListener(t,f,o);
let ex,gl,P=0,U={{}},M={{}},raf=0,lt=0,act=0,dp=255,orb=0,held=0,op=W.matchMedia?.("(prefers-reduced-motion:reduce)").matches?1:0,vis=1,cls=0,ov=0,mu=0,ac,sm="";
const mb=()=>ex.memory.buffer,dv=()=>new DataView(mb());
const au=()=>{{if(mu||ac)return;const A=W.AudioContext||W.webkitAudioContext;if(A)try{{ac=new A();}}catch{{}}}};
const cue=id=>{{if(mu||!ac)return;const o=ac.createOscillator(),g=ac.createGain(),t=ac.currentTime,fq=[0,320,580,260,520,200,740,140,880][id]||320;o.type=id===5||id===7?"sawtooth":"triangle";o.frequency.setValueAtTime(fq,t);g.gain.setValueAtTime(.05,t);g.gain.exponentialRampToValueAtTime(.001,t+.14);o.connect(g);g.connect(ac.destination);o.start(t);o.stop(t+.15);}};
const sc=b=>{{cls=b;R.classList.toggle("arcade-classic-on",!!b);if(b&&raf){{cancelAnimationFrame(raf);raf=0;}}}};
const fit=()=>{{const r=C.getBoundingClientRect(),d=Math.min(2,W.devicePixelRatio||1);C.width=Math.max(320,Math.round((r.width||960)*d));C.height=Math.max(180,Math.round((r.height||540)*d));if(ex)ex.flagship_resize(C.width,C.height);}};
const ok=()=>!cls&&ex&&gl&&vis&&!D.hidden&&!ov;
const go=()=>{{if(!raf&&ok()){{lt=performance.now();raf=requestAnimationFrame(fr);}}}};
const rst=()=>{{ov=0;held=0;op|=4;au();go();}};
const cs=(ty,sr)=>{{const sh=gl.createShader(ty);gl.shaderSource(sh,sr);gl.compileShader(sh);return sh;}};
const mp=(vs,fs)=>{{const p=gl.createProgram();gl.attachShader(p,cs(35633,vs));gl.attachShader(p,cs(35632,fs));gl.linkProgram(p);["uVP","uModel","uEye","uTime","uPulse","uColor","uMat"].forEach(k=>U[k]=gl.getUniformLocation(p,k));return p;}};
const um=(id,v,t,l)=>{{const vao=gl.createVertexArray(),vb=gl.createBuffer(),tb=gl.createBuffer(),lb=gl.createBuffer();gl.bindVertexArray(vao);gl.bindBuffer(34962,vb);gl.bufferData(34962,v,35044);gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,5126,0,24,0);gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,3,5126,0,24,12);gl.bindBuffer(34963,tb);gl.bufferData(34963,t,35044);gl.bindBuffer(34963,lb);gl.bufferData(34963,l,35044);gl.bindVertexArray(null);M[id]={{vao,tb,lb,tc:t.length,lc:l.length}};}};
const rc=(buf,s,e)=>{{const m=dv();let c=s;const gf=x=>m.getFloat32(x,1),gu=x=>m.getUint16(x,1),g8=x=>m.getUint8(x),f3=(x,y)=>new Float32Array(buf.slice(x,y)),u4=(l,x)=>gl.uniform4f(l,gf(x),gf(x+4),gf(x+8),gf(x+12));while(c<e){{const k=g8(c++);if(k===1){{gl.enable(2929);gl.viewport(0,0,C.width,C.height);gl.clearColor(gf(c),gf(c+4),gf(c+8),1);gl.clear(16640);c+=12;}}else if(k===2){{if(P){{gl.useProgram(P);gl.uniformMatrix4fv(U.uVP,0,f3(c,c+64));gl.uniform3f(U.uEye,gf(c+64),gf(c+68),gf(c+72));gl.uniform1f(U.uTime,gf(c+76));gl.uniform1f(U.uPulse,gf(c+80));}}c+=84;}}else if(k===3){{const id=g8(c++),md=g8(c++),o=M[id];if(P&&o){{const ln=md&1;gl.uniformMatrix4fv(U.uModel,0,f3(c,c+64));u4(U.uColor,c+64);u4(U.uMat,c+80);gl.bindVertexArray(o.vao);gl.bindBuffer(34963,ln?o.lb:o.tb);gl.drawElements(ln?1:4,ln?o.lc:o.tc,5123,0);}}c+=96;}}else if(k===4){{const vl=m.getUint32(c,1),fl=m.getUint32(c+4,1);c+=8;P=mp(dec.decode(new Uint8Array(buf,c,vl)),dec.decode(new Uint8Array(buf,c+vl,fl)));c+=vl+fl;}}else if(k===5){{const id=g8(c++),vc=gu(c),tc=gu(c+2),l2=gu(c+4);c+=6;const v=f3(c,c+vc*24);c+=vc*24;const t=new Uint16Array(buf.slice(c,c+tc*2));c+=tc*2;const l=new Uint16Array(buf.slice(c,c+l2*2));c+=l2*2;um(id,v,t,l);}}else break;}}}};
const fr=n=>{{if(cls||!ex||!gl||D.hidden||!vis){{raf=0;return;}}const dt=Math.min(5e4,Math.max(1e3,Math.round((n-lt)*1e3)||16667));lt=n;new Uint8Array(mb(),ex.flagship_input_ptr(),5).set([act,dp,orb,op,held]);act=0;dp=255;orb=0;op&=~4;ex.flagship_tick(dt);ex.flagship_render();const p=ex.flagship_cmd_ptr(),m=dv(),g=x=>m.getUint32(x,1);if(g(p+OM)!==MG||g(p+OV)!==AB){{sc(1);return;}}const na=g(p+OA),cl2=g(p+OC);for(let i=0;i<na;i++)cue(m.getUint8(p+HD+i));rc(mb(),p+HD+na,p+HD+na+cl2);const ho=g(p+OH),hl=g(p+OL);if(hl>0)try{{const h=JSON.parse(dec.decode(new Uint8Array(mb(),p+ho,hl)));sm=h.summary||"";["m0","m1","m2","m3","m4","m5","m6","grade"].forEach(k=>tx(a(k),h[k]));tx(a("status"),h.caption);ov=!!(h.over||h.won);}}catch{{}}raf=ov?0:requestAnimationFrame(fr);}};
const hm={{arrowleft:1,a:1,arrowright:2,d:2," ":4,arrowup:8,w:8,arrowdown:16,s:16}};
on(W,"keydown",e=>{{if(cls||!ex||!vis)return;const ae=D.activeElement;if(ae&&ae!==D.body&&!R.contains(ae))return;const k=e.key.toLowerCase(),km={{arrowleft:1,a:1,arrowright:2,d:2,"1":4,"2":8,"3":16,u:32," ":64,x:128}};if(hm[k]){{held|=hm[k];if(k.startsWith("arrow")||k===" ")e.preventDefault();}}if(k==="q"){{orb=1;go();return;}}if(k==="e"){{orb=2;go();return;}}if(k==="m"){{mu=!mu;return;}}if(k==="r"){{rst();return;}}if(km[k]){{act|=km[k];au();go();}}}});
on(W,"keyup",e=>{{const b=hm[e.key.toLowerCase()];if(b)held&=~b;}});
on(W,"blur",()=>{{held=0;}});
cl(C,e=>{{const b=C.getBoundingClientRect();dp=Math.min(11,Math.max(0,Math.floor(((e.clientX-b.left)/b.width)*12)));au();go();}});
D.querySelectorAll("[data-fs]").forEach(b=>cl(b,()=>{{act|=+b.dataset.fs;au();go();}}));
cl(a("orbit-l"),()=>{{orb=1;go();}});cl(a("orbit-r"),()=>{{orb=2;go();}});cl(a("mute"),e=>{{mu=!mu;e.currentTarget.textContent=mu?"Unmute":"Mute";}});cl(a("restart"),rst);cl(a("classic"),()=>sc(!cls));
cl(a("copy"),e=>{{const b=e.currentTarget;if(sm&&navigator.clipboard)navigator.clipboard.writeText(sm).then(()=>{{b.textContent="Copied";setTimeout(()=>b.textContent="Copy Summary",1500);}}).catch(()=>{{}});}});
if(W.IntersectionObserver)new IntersectionObserver(es=>{{vis=es.some(e=>e.isIntersecting);if(!vis&&raf){{cancelAnimationFrame(raf);raf=0;}}else if(ok())go();}},{{threshold:.01}}).observe(R);
(async()=>{{gl=C.getContext("webgl2",{{antialias:1,alpha:0}});if(!gl)return sc(1);const{{wasmUrl:wu,wasmIntegrity:wi}}=S.dataset;if(!wu||!wi)return sc(1);const r=await fetch(wu,{{integrity:wi,credentials:"same-origin"}});if(!r.ok)return sc(1);const mod=await WebAssembly.instantiate(await r.arrayBuffer(),{{}});ex=mod.instance.exports;fit();if(ex.flagship_init(gid,day,C.width,C.height,op)!==0)return sc(1);on(W,"resize",fit);on(C,"webglcontextlost",e=>{{e.preventDefault();sc(1);}});on(C,"webglcontextrestored",()=>{{fit();ex.flagship_resize(C.width,C.height);sc(0);go();}});on(D,"visibilitychange",()=>{{if(ok())go();}});if(vis&&!D.hidden)go();}})().catch(()=>sc(1));
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_js_fails_closed_without_sri_and_fits_cap() {
        let js = render_boot_js();
        assert!(js.contains("if(!wu||!wi)return sc(1);"));
        assert!(js.contains(r#"fetch(wu,{integrity:wi,credentials:"same-origin"})"#));
        assert!(js.contains(r#"script[data-flagship="mandrh"]"#));
        assert!(js.contains("ex.flagship_init(gid,day,C.width,C.height,op)"));
        assert!(js.len() < BOOT_JS_HARD_CAP);
    }
}
