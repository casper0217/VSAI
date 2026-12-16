// A decorative, deterministic wireframe. Coordinates never encode measurements.
(() => {
  const canvas = document.querySelector('#terrain');
  if (!canvas?.getContext) return;
  const g = canvas.getContext('2d');
  const W=840, H=620;
  canvas.width=2*W;
  canvas.height=2*H;
  g.scale(2,2);
  let seed = 431;
  const random = () => (seed=seed*16807%2147483647)/2147483647;
  const bell = n => Math.exp(-n*n);
  const color = (alpha) => 'rgba(84,242,204,'+alpha+')';
  function point(u,v) {
    const hills = (x,y,w,d,h) => h*bell((u-x)/w)*bell((v-y)/d);
    const z = hills(.61,.41,.131,.245,214)+hills(.307,.58,.14,.20,134)
      +hills(.846,.626,.13,.17,114)+hills(.44,.27,.19,.13,76)
      +hills(.505,.75,.11,.124,37)+hills(.73,.13,.128,.142,72)
      + (12*Math.cos(19*u+5*v)+11*Math.sin(13*v+4*u)+8*Math.sin(29*u-10*v))*bell((u-.55)/.54);
    return [420+744*(u-.5)-302*(v-.5),363+113*(u-.5)+265*(v-.5)-z,z];
  }
  for (let i=0;i<1600;i++) {
    const x=random()*W,y=50+random()*500;
    g.fillStyle=color(random()*.5);
    g.fillRect(x,y,1.25,1.25);
  }
  g.lineWidth=.7;
  for (let x=60;x<W;x+=90) for (let y=54;y<H;y+=90) {
    g.fillStyle=color(.26);
    g.fillRect(x-3,y,7,1);g.fillRect(x,y-3,1,7);
  }
  const N=126, M=92;
  for (let j=0;j<M;j++){
    const row=Array.from({length:N+1},(_,i)=>point(i/N,j/M));
    const next=Array.from({length:N+1},(_,i)=>point(i/N,(j+1)/M));
    g.beginPath();
    row.concat(next.slice().reverse()).forEach(([x,y])=>g.lineTo(x,y));
    g.closePath();g.fillStyle='#071514';g.fill();
    for(let i=0;i<N;i++){
      const [x,y,z]=row[i], [nx,ny]=row[i+1], [bx,by]=next[i];
      const light=Math.min(1, .19+z/320+(ny-y)*.046+.22*Math.sin(10*i/N-4*j/M));
      g.strokeStyle=color(.20+light*.72);
      g.lineWidth=j%5===0?1.1:.68;
      g.beginPath();g.moveTo(x,y);g.lineTo(nx,ny);g.stroke();
      g.strokeStyle=color(.12+light*.56);g.lineWidth=.65;
      g.beginPath();g.moveTo(x,y);g.lineTo(bx,by);g.stroke();
      if((i+j)%3===0){
        g.fillStyle='rgba(167,255,229,'+(.36+light*.6)+')';
        g.beginPath();g.arc(x,y, .65+random()*.64,0,Math.PI*2);g.fill();
      }
    }
  }
  g.save();
  g.translate(435,305);
  g.scale(1,.74);
  const mask = g.createRadialGradient(0,0,235,0,0,435);
  mask.addColorStop(0,'#000');
  mask.addColorStop(1,'transparent');
  g.globalCompositeOperation='destination-in';
  g.fillStyle=mask;
  g.fillRect(-500,-500,1000,1000);
  g.restore();
  for(const [u,v,h,txt] of [[.306,.55,79,'HTTP'],[.605,.405,53,'SPA'],[.836,.597,160,'SQLITE']]){
    const [x,y]=point(u,v);
    const halo=g.createRadialGradient(x,y,0,x,y,40);
    halo.addColorStop(0,color(.54));halo.addColorStop(1,color(0));
    g.fillStyle=halo;g.fillRect(x-40,y-40,80,80);
    g.strokeStyle=color(.96);g.lineWidth=1;
    g.beginPath();g.moveTo(x,y);g.lineTo(x,y-h);g.lineTo(x+16,y-h-16);g.lineTo(x+29,y-h-16);g.stroke();
    g.fillStyle='#cefff1';g.beginPath();g.arc(x,y,4,0,Math.PI*2);g.fill();
    g.beginPath();g.arc(x,y,10,0,Math.PI*2);g.stroke();
    g.fillStyle='#aaffea';g.font='bold 18px monospace';g.letterSpacing='1.7px';g.fillText(txt,x+37,y-h-10);
  }
})();
