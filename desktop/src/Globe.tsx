import {useEffect,useRef} from 'react';
import landMask from './land-mask.png';

// Project the Natural Earth land mask onto a lit sphere, then rotate the sphere.
// The texture is local and no remote assets are loaded by the application.
export function Globe(){
 const ref=useRef<HTMLCanvasElement>(null);
 useEffect(()=>{
  const canvas=ref.current;if(!canvas)return;
  const ctx=canvas.getContext('2d');if(!ctx)return;
  const size=144,c=size/2,r=57,tilt=-.22;
  canvas.width=size;canvas.height=size;
  const texture=new Image();texture.src=landMask;
  const motion=window.matchMedia('(prefers-reduced-motion: reduce)');
  let frame=0,stopped=false,last=0;
  let map:ImageData|null=null;
  const pixels=ctx.createImageData(size,size);
  const coords:{i:number;lon:number;lat:number;light:number}[]=[];
  for(let y=0;y<size;y++)for(let x=0;x<size;x++){
   const sx=(x+.5-c)/r,sy=-(y+.5-c)/r,rr=sx*sx+sy*sy;if(rr>1)continue;
   const z=Math.sqrt(1-rr),ox=sx*Math.cos(tilt)+sy*Math.sin(tilt),oy=-sx*Math.sin(tilt)+sy*Math.cos(tilt);
   const light=Math.max(0,Math.min(1,.2+.8*(.22*sx+.42*sy+.9*z)));
   coords.push({i:(y*size+x)*4,lon:Math.atan2(z,ox),lat:Math.asin(Math.max(-1,Math.min(1,oy))),light});
  }
  function render(time:number){
   if(stopped)return;
   if(!motion.matches&&time-last<28){frame=requestAnimationFrame(render);return;}last=time;
   const yaw=motion.matches ? 0.8 : 0.8+time/6500;
   const w=map?.width||720,h=map?.height||360;
   for(const q of coords){
    const longitude=((q.lon-yaw)/(2*Math.PI)+.5)%1;
    const tx=Math.floor((longitude<0?longitude+1:longitude)*w)%w;
    const ty=Math.max(0,Math.min(h-1,Math.floor((.5-q.lat/Math.PI)*h)));
    const land=map?map.data[(ty*w+tx)*4]>127:false;
    const shade=Math.round(land?142+103*q.light:9+27*q.light);
    pixels.data[q.i]=shade;pixels.data[q.i+1]=shade;pixels.data[q.i+2]=shade;pixels.data[q.i+3]=255;
   }
   if(!ctx)return;
   ctx.clearRect(0,0,size,size);ctx.putImageData(pixels,0,0);
   ctx.strokeStyle='#e2e2e2';ctx.lineWidth=1.7;ctx.beginPath();ctx.arc(c,c,r+.2,0,Math.PI*2);ctx.stroke();
   ctx.strokeStyle='rgba(255,0,0,.98)';ctx.lineWidth=2.5;ctx.beginPath();ctx.arc(c,c,r+4,Math.PI*.08,Math.PI*.82);ctx.stroke();
   if(!motion.matches)frame=requestAnimationFrame(render);
  }
  function restart(){cancelAnimationFrame(frame);last=0;render(performance.now());}
  texture.onload=()=>{
   if(stopped)return;
   const scratch=document.createElement('canvas');scratch.width=texture.width;scratch.height=texture.height;
   const g=scratch.getContext('2d');if(g){g.drawImage(texture,0,0);map=g.getImageData(0,0,scratch.width,scratch.height);}
   restart();
  };
  if(texture.complete&&texture.naturalWidth)texture.onload?.(new Event('load'));
  restart();motion.addEventListener('change',restart);
  return()=>{stopped=true;cancelAnimationFrame(frame);motion.removeEventListener('change',restart)};
 },[]);
 return <span className="brand-globe" aria-hidden="true"><canvas ref={ref}/></span>
}
