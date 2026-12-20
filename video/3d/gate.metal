// A moving data capsule enters the first arch, then meets a live barrier at the second.
constant V ember=V(1.,.077,.019);
constant V amber=V(1.,.23,.028);
constant V aqua=V(.07,.55,1.);
constant float impactTime=4.5;
struct Shot {
    float t,hit,stop,flash;
    V packet;
};
Shot stage(float t) {
    Shot a;
    a.t=t; a.hit=max(0.,t-impactTime);
    a.stop=smoothstep(4.05,4.53,t);
    a.flash=bell(t,4.53,.093);
    float travel=min(t/impactTime,1.);
    a.packet=V(mix(-5.55,2.095,travel)-.36*(1.-exp(-a.hit*6.))+.055*sin(11.*a.hit)*exp(-a.hit*2.),
              1.28+.047*sin(4.*t),0.);
    return a;
}
float gateArch(V p,float radius,float width,float depth,float fillet) {
    P r=P(p.z,max(p.y-1.46,0.));
    P q=abs(P(length(r)-radius,p.x))-P(width,depth)+fillet;
    return length(max(q,0.))+min(max(q.x,q.y),0.)-fillet;
}
float packetShape(V v,Shot a){
    v.xy=turn(v.xy,.15*cos(a.t*2.1));
    v.yz=turn(v.yz,a.t*.72);
    return box(v,V(.374,.318,.318),.061);
}
P world(V p,Shot a){
    P h=P(p.y,1.);
    V g=V(abs(p.x)-2.50,p.y,p.z);
    // Satin metal housing, recessed glass band, luminous inner border.
    h=nearer(h,gateArch(g,1.50,.203,.278,.074),2.);
    h=nearer(h,gateArch(g,1.47,.184,.296,.043),3.);
    h=nearer(h,gateArch(g,1.40,.029,.30,.012),4.);
    h=nearer(h,gateArch(g,1.291,.03,.11,.014),4.);
    h=nearer(h,gateArch(g,1.618,.009,.305,.006),5.);
    h=nearer(h,box(V(g.x,g.y-.079,abs(g.z)-1.50),V(.48,.152,.31),.054),2.);
    h=nearer(h,box(V(g.x,g.y-.093,abs(g.z)-1.50),V(.493,.023,.32),.018),4.);
    h=nearer(h,packetShape(p-a.packet,a),6.);
    return h;
}
V beamColor(V p,Shot a){
    return p.x<0.?aqua:mix(ice,ember,a.stop);
}
V lit(V p,V ray,int mat,Shot a){
    float e=.0012;
    V n=normalize(V(world(p+V(e,0.,0.),a).x-world(p-V(e,0.,0.),a).x,
                    world(p+V(0.,e,0.),a).x-world(p-V(0.,e,0.),a).x,
                    world(p+V(0.,0.,e),a).x-world(p-V(0.,0.,e),a).x));
    V r=reflect(ray,n);
    float fres=pow(1.-saturate(dot(-ray,n)),2.);
    float side=saturate(dot(n,normalize(V(.6,.58,-.57))));
    float key=saturate(dot(n,keyDir));
    V light=(V(.055,.108,.177)+V(.66,.76,.9)*key+V(.19,.47,.89)*side);
    V glow=beamColor(p,a);
    V shine=studio(r,.08)*.62+V(.09,.22,.41)*fres;
    float distance=length(p-a.packet);
    V reflection=mix(amber,ember,a.stop)*(.46/(.4+distance*distance))*(.3+.7*saturate(dot(n,normalize(a.packet-p))));
    if(mat==1){
        P tile=abs(fract(p.xz/P(1.25,1.25)+.5)-.5);
        float lines=smoothstep(.495,.5,max(tile.x,tile.y));
        float depthFade=1.-smoothstep(3.,14.,length(p.xz));
        V color=V(.008,.017,.035)+.047*shine;
        color+=V(.011,.03,.049)*lines;
        float lane=abs(abs(p.z)-.86);
        float pulse=fract(.8*(p.x-min(a.packet.x,2.1))+.5);
        float strip=bell(lane,0.,.012)+.13*bell(lane,0.,.081);
        color+=glow*(.055+.52*strip)*(.7+.3*pulse);
        color+=glow*bell(abs(p.x),2.5,.31)*bell(abs(p.z),1.13,.49)*.63;
        color+=.93*reflection*bell(p.z,0.,.81);
        float d=abs(length(P(p.z,max(-p.y-1.46,0.)))-1.5);
        color+=.15*glow*bell(d,0.,.052)*bell(abs(p.x),2.5,.74);
        return mix(V(.005,.009,.021),color,depthFade);
    }
    if(mat==4) return glow*(1.27+a.flash*1.9)+.19;
    if(mat==5) return white*.39+glow*.2;
    if(mat==6){
        V local=p-a.packet;
        local.xy=turn(local.xy,.15*cos(a.t*2.1));
        local.yz=turn(local.yz,a.t*.72);
        V m=abs(local)/V(.374,.318,.318);
        float border=max(min(m.x,m.y),min(max(m.x,m.y),m.z));
        float outline=bell(border,.79,.031)+bell(border,.90,.077);
        V orange=mix(amber,ember,a.stop);
        float core=1.-smoothstep(.01,.47,length(local.yz));
        float stripe=bell(local.x,.02,.024)+bell(local.x,-.088,.016);
        return orange*(.47+.35*core+.18*side+fres*.4)+shine*.38+
          (orange+.49)*(.89*outline+.68*stripe)+.29*a.flash;
    }
    float rim=length(P(p.z,max(p.y-1.46,0.)));
    if(mat==3) return light*.074+shine*.18+.21*reflection+glow*.39*bell(rim,1.40,.085);
    return .64*light+.53*shine+.41*reflection+.25*glow*bell(rim,1.28,.17);
}
// Volumetric pulses and sparks, integrated along the visible camera ray.
V motion(V o,V rd,float limit,Shot a){
    V hot=mix(amber,ember,a.stop);
    V c=V(0.);
    V q=a.packet-o;
    float t=dot(q,rd);
    float d=length(q-rd*t);
    if(t<limit+.66) c+=hot*.22*exp(-1.96*d*d);
    for(int j=0;j<3;j++){
        float k=float(j);
        V b=q+V(-2.29,(k-1.)*.158,.09*sin(k*2.6));
        V dir=normalize(q-b);
        V n=cross(rd,dir);
        V v=cross(b,dir);
        float tr=dot(v,n)/max(dot(n,n),.0001);
        float span=dot(tr*rd-b,dir)/length(q-b);
        float radius=length(rd*tr-b-dir*span*length(q-b));
        float beam=(.5*bell(radius,0.,.009)+.16*bell(radius,0.,.032));
        if(tr>0.&&tr<limit&&span<1.) c+=beam*hot*smoothstep(0.,.8,span)*(1.-a.stop);
    }
    if(a.hit>0.){
        for(int j=0;j<46;j++){
            float f=float(j)+2.;
            float angle=hash(P(f,24.))*6.283;
            float speed=.9+hash(P(f,2.))*2.54;
            float dt=a.hit*(1.+.09*sin(f));
            V velocity=V(-.29-hash(P(f,7.))*.81,cos(angle),sin(angle))*speed;
            V pos=V(2.477,1.28,0.)+velocity*dt+V(0.,-1.8*dt*dt,0.)-o;
            if(pos.y+o.y<0.)continue;
            float z=dot(pos,rd);
            V dp=pos-rd*z;
            V dv=velocity-rd*dot(velocity,rd);
            float dist=length(dp-dv*clamp(dot(dv,dp)/max(dot(dv,dv),.001),-.021,.021));
            if(z<limit) c+=(amber+.18)*(.7*bell(dist,0.,.008)+.2*bell(dist,0.,.029))*exp(-dt*1.5);
        }
    }
    return c;
}
V shield(V o,V r,V behind,float maxDist,Shot a){
    float t=(2.5-o.x)/r.x;
    if(t>maxDist || t<0.)return behind;
    V p=o+r*t;
    if(length(P(p.z,max(p.y-1.46,0.)))>1.303)return behind;
    P q=p.zy-P(0.,1.28);
    float rad=length(q);
    P grid=abs(fract(q*4.5+.5)-.5);
    float line=smoothstep(.465,.5,max(grid.x,grid.y));
    float scan=smoothstep(.01,.1,(a.t-3.89)*4.-p.y);
    float wave=bell(rad,2.7*a.hit,.07)*exp(-1.6*a.hit);
    float pulse=bell(rad,1.45*a.hit,.23)*exp(-1.65*a.hit);
    float edge=bell(length(P(p.z,max(p.y-1.46,0.))),1.28,.23);
    float scanline=bell(p.y,(a.t-3.89)*4.,.044);
    float opacity=scan*(.074+.23*edge+.17*line+.08*bell(rad,0.,.64));
    return behind*(1.-opacity)+ember*(opacity+.78*wave+.31*pulse+.57*scanline);
}
kernel void shoot(device uchar4 *dst [[buffer(0)]],constant Q &cfg [[buffer(1)]],uint2 id [[thread_position_in_grid]]){
    P uv=(P(id)+.5-cfg.xy*.5)/cfg.y;uv.y=-uv.y;
    Shot a=stage(cfg.z);
    float u=smoothstep(0.,5.42,a.t);
    float orbit=-.97+.31*u-.33*smoothstep(4.0,7.,a.t);
    V target=a.packet+V(.67+.18*sin(a.t*.6),.083,0.);
    float dolly=4.3+2.21*bell(a.t,2.38,1.58)-1.4*bell(a.t,4.51,.91)+.53*smoothstep(4.62,7.,a.t);
    V ro=target+V(sin(orbit),.098+.27*bell(a.t,2.4,1.24)+.13*smoothstep(4.64,6.94,a.t),cos(orbit))*dolly;
    V front=normalize(target-ro);
    V right=normalize(cross(front,V(0.,1.,0.)));
    V up=cross(right,front);
    V rd=normalize(front*1.41+uv.x*right+uv.y*up);
    V c=V(.003,.007,.018)+V(.019,.053,.123)*bell(rd.y,.065,.241);
    float t=.024;
    for(int i=0;i<112;i++){
        V p=ro+t*rd;
        P h=world(p,a);
        if(h.x<.00093){ c=lit(p,rd,int(h.y),a);break; }
        t+=h.x*.92;
        if(t>22.)break;
    }
    c=shield(ro,rd,c,t,a)+motion(ro,rd,t,a);
    c+=a.flash*V(.91,.41,.14)*exp(-4.1*dot(uv,uv));
    c*=1.-.39*dot(uv,uv);
    dst[id.y*uint(cfg.x)+id.x]=packPixel(c,P(id));
}
