// Local, decorative WebGL2 enhancement. Server-rendered SVG remains the fallback.
import {WebGLRenderer, Scene, OrthographicCamera, SphereGeometry, Mesh, ShaderMaterial} from "./three.js";

const vertexShader = `
varying vec3 surface;
void main() {
    surface = normal;
    gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.);
}`;

// Each ribbon bends around the glass and has its own caustic and fine edge.
const fragmentShader = `
uniform float seconds, side, pulse;
varying vec3 surface;
float bell(float x) {return exp(-x*x);}
vec3 veil(float d, float w, vec3 tint, float phase) {
    float gauze = bell((d + w*.48)/w);
    float threads = pow(.5+.5*cos(96.*d+phase), 5.);
    return tint * ((.23+.095*threads)*gauze + .31*bell(d/.068)
                + .42*bell(d/.018) + .23*bell((d+w*.31)/.012));
}
void main(){
    vec3 n = normalize(surface);
    n.x *= 1.-2.*side;
    float t = seconds*.58+side*1.35;
    float x = n.x, y = n.y, z = max(n.z,0.);
    vec3 polar = mix(vec3(.01,.90,.57),vec3(.65,.35,1.),side);
    vec3 marine = mix(vec3(.01,.25,.47),vec3(.19,.19,.84),side);
    vec3 flare = mix(vec3(.57,1.,.79),vec3(1.,.54,.86),side);
    vec3 sky = mix(vec3(.09,.63,.95),vec3(.24,.74,1.),side);
    vec3 ink = mix(vec3(.006,.06,.095),vec3(.088,.027,.31),side);
    float bend = .19*sin(2.7*x+t)+.13*cos(4.*y-.7*t);
    float a = y-.4*sin(3.15*x-.64+t*.69+z*.77)-.15*x+.08*cos(t);
    float b = y+.33*sin(3.7*x+.75-t*.75)+.22*x+.18*z-.12*bend;
    float c = x-.40*sin(3.*y+t*.95-.9)+.15*z+.2*bend;
    float d = y+.22*cos(5.*x+1.1*t)-.44*x-.2*z;
    vec3 col = ink + marine*(.31+.19*cos(5.8*x+3.*y+t));
    col += polar*(.38+.29*sin(5.*y-2.6*x+1.8*z+t));
    col *= .47+.40*z;
    col += .48*veil(c,.39,sky,2.*t);
    col += .72*veil(d,.29,flare,t);
    col += veil(a,.32,mix(polar,flare,.65+.35*x),-t);
    col += veil(b,.40,mix(sky,polar,.46-.44*x),2.*t);
    // Reflections on the front face and a second rim under the curved edge.
    vec3 reflected = reflect(vec3(0.,0.,-1.),n);
    float glint = max(0.,dot(reflected,normalize(vec3(-.56,.78,.29))));
    float rim = pow(1.-z,2.);
    col += vec3(.74,.97,1.)*(.85*pow(glint,24.)+.31*pow(glint,4.));
    col *= .87+.10*y+.07*z;
    col += (.36*sky+.26*flare)*bell((z-.32)/.1)*(.65+.35*sin(5.*y+t));
    col += (vec3(.6)+.45*flare)*rim;
    col += pulse*(.32*sky+.55*bell((z-pulse)/.12)*flare);
    // Roll off the highlights to preserve the folds near a crossing.
    vec3 excess = max(col-.80,0.);
    col = min(col,vec3(.80))+.2*(1.-exp(-excess*5.));
    gl_FragColor = vec4(col,1.);
}`;

const motion = matchMedia("(prefers-reduced-motion: reduce)");
const camera = new OrthographicCamera(-1.01,1.01,1.01,-1.01,.1,5);
camera.position.z=2;
const geometry = new SphereGeometry(1,72,48);
let models=[], visible=false, frame=0, previous=0, seconds=0, roomId;
const observer=new IntersectionObserver(entries=>{
    visible=entries.some(e=>e.isIntersecting && e.target.isConnected);
    schedule();
});

function create(side) {
    const canvas=document.createElement("canvas");
    const gl=canvas.getContext("webgl2",{alpha:true,antialias:true,powerPreference:"low-power"});
    if(!gl)throw Error("No WebGL2");
    const renderer=new WebGLRenderer({canvas,context:gl,alpha:true,antialias:true});
    renderer.setSize(256,256,false);
    canvas.hidden=true;
    canvas.setAttribute("aria-hidden","true");
    const uniforms={side:{value:side},seconds:{value:0},pulse:{value:0}};
    const material=new ShaderMaterial({uniforms,vertexShader,fragmentShader});
    const scene=new Scene();
    scene.add(new Mesh(geometry,material));
    const model={canvas,renderer,scene,material,uniforms,signal:0,flash:0};
    renderer.debug.onShaderError=()=>{model.failed=true;};
    canvas.addEventListener("webglcontextlost",()=>{canvas.hidden=true;});
    canvas.addEventListener("webglcontextrestored",schedule);
    return model;
}
function draw(now) {
    frame=0;
    if(!visible||document.hidden||!models.length)return;
    const active=models.some(m=>m.flash>now);
    if(!motion.matches && now-previous<(active?31:48)){
        frame=requestAnimationFrame(draw);
        return;
    }
    if(!motion.matches)seconds+=Math.min(.1,(now-previous)/1000)*(active?2.6:1);
    previous=now;
    let animate=false;
    for(const m of models){
        if(m.failed||m.renderer.getContext().isContextLost())continue;
        m.uniforms.seconds.value=seconds;
        m.uniforms.pulse.value=motion.matches?0:Math.max(0,(m.flash-now)/1200);
        m.renderer.render(m.scene,camera);
        m.canvas.hidden=!!m.failed;
        if(!m.failed)animate=true;
    }
    if(animate&&!motion.matches&&!document.querySelector("[data-command=resume]"))
        frame=requestAnimationFrame(draw);
}
function schedule(){
    if(!frame)frame=requestAnimationFrame(draw);
}
function release(){
    cancelAnimationFrame(frame); frame=0;
    observer.disconnect(); visible=false;
    for(const m of models){
        m.canvas.remove();
        m.material.dispose();m.renderer.dispose();m.renderer.forceContextLoss();
    }
    geometry.dispose();models=[];
}
document.addEventListener("visibilitychange",schedule);
motion.addEventListener("change",schedule);
export function mount(room) {
    observer.disconnect();
    const flow=document.querySelector(".flow");
    if(!flow){release();return;}
    const people=flow.querySelectorAll(".person");
    try{
        if(!models.length)for(let i=0;i<2;i++)models.push(create(i));
        models.forEach((m,i)=>{
            const person=people[i];
            const signal=Number(person.dataset.signal||0);
            if(roomId!==room)m.flash=0;
            else if(signal>m.signal)m.flash=performance.now()+1200;
            m.signal=signal;
            person.prepend(m.canvas);
        });
        roomId=room;
        observer.observe(flow);
        schedule();
    }catch{release();}
}
