// A ceramic CPU package on a routed board. The heat spreader seats on the die
// as the narration moves from the Go code to the native inference library.
float lid(float t){return .77*(1.-smoothstep(.32,3.14,t))+.015*bell(t,3.23,.10);}
P package(V p,float t){
    P h=P(p.y,0.);
    h=nearer(h,box(p-V(0.,.105,0.),V(1.59,.112,1.59),.055),1.);
    h=nearer(h,box(p-V(0.,.252,0.),V(1.418,.091,1.418),.047),2.);
    h=nearer(h,box(p-V(0.,.366,0.),V(1.301,.038,1.301),.031),3.);
    h=nearer(h,box(p-V(0.,.47,0.),V(1.29,.079,1.29),.042),1.);
    V q=p-V(0.,.678+lid(t),0.);
    h=nearer(h,box(q,V(1.187,.139,1.187),.085),4.);
    h=nearer(h,box(q-V(0.,.129,0.),V(1.071,.022,1.071),.017),5.);
    // Mirror one bank of gold contacts onto the four edges.
    V b=abs(p);
    if(b.z>b.x)b.xz=b.zx;
    V pin=b-V(1.556,.106,.0);
    pin.z-=.118*min(10.,round(pin.z/.118));
    h=nearer(h,box(pin,V(.168,.072,.035),.019),6.);
    V rail=b-V(1.479,.218,.0);
    rail.z-=.131*min(9.,round(rail.z/.131));
    h=nearer(h,box(rail,V(.048,.047,.038),.012),6.);
    V cap=b-V(2.164,.114,0.);
    cap.z-=.281*min(5.,round(cap.z/.281));
    h=nearer(h,box(cap,V(.182,.102,.084),.027),1.);
    h=nearer(h,box(V(abs(cap.x)-.139,cap.yz),V(.053,.117,.091),.024),2.);
    return h;
}
V traces(V p,float t){
    P x=abs(p.xz);
    if(x.y>x.x)x=x.yx;
    float dist=x.x-1.63;
    float leg=clamp(dist-.47,.0,.803);
    float track=(x.y-leg)/.118;
    float line=round(track);
    float lane=abs(track-line);
    float delay=hash(P(line,sign(p.z)*7.+sign(p.x)));
    float phase=fract(dist*.155+t*.55+delay);
    float width=bell(lane,0.,.129);
    float bus=step(-.1,line)*step(line,10.);
    float via=length(P(dist-.684-1.5*delay,lane*.118));
    float glow=bell(phase,.4,.034);
    V light=mix(ice,V(.56,.193,1.),smoothstep(2.68,3.39,t));
    V board=V(.005,.012,.022)+V(.01,.02,.036)*hash(floor(p.xz*207.));
    board+=bus*(width*(V(.058,.114,.146)+glow*1.5*light)+light*.09*bell(lane,0.,.39)*glow);
    board+=bus*V(.21,.32,.35)*bell(via,.035,.009);
    return board*(.12+.88*smoothstep(.0,.37,dist))+.045*light*bell(dist,.0,.34);
}
V shade(V p,V ray,int m,float t){
    if(m==0)return traces(p,t);
    const float e=.002;
    V n=normalize(V(package(p+V(e,0.,0.),t).x-package(p-V(e,0.,0.),t).x,
                    package(p+V(0.,e,0.),t).x-package(p-V(0.,e,0.),t).x,
                    package(p+V(0.,0.,e),t).x-package(p-V(0.,0.,e),t).x));
    V r=reflect(ray,n);
    V light=mix(ice,V(.56,.193,1.),smoothstep(2.68,3.39,t));
    V shine=studio(r,.026)+white*bell(r.x,.51,.12)*bell(r.z,-.55,.31);
    float edge=pow(1.-saturate(dot(-ray,n)),3.);
    V tint=V(.055,.09,.145);
    if(m==2||m==4)tint=V(.408,.498,.621);
    if(m==6)tint=V(.85,.432,.089);
    if(m==3)return light*(1.2+.35*sin(t*5.));
    float stripe=bell(p.x+p.z,t*.976-3.57,.28);
    if(m==5){
        float d=emblem(P(p.x,-p.z)/2.616);
        float rim=max(abs(p.x),abs(p.z));
        V metal=tint*(.613+.38*hash(floor(p.xz*281.)))+shine*.08;
        metal+=light*(.076*stripe+.242*bell(rim,.983,.009));
        return metal+light*.34*exp(-abs(d)*33.)+(white+.4*light)*(1.-smoothstep(-.002,.002,d));
    }
    V col=tint*(.17+.72*saturate(dot(n,keyDir))+.133*stripe)+.46*shine;
    col+=light*(.49*edge+.31*bell(p.y,.373,.106));
    return col*(.44+.56*smoothstep(.0,.2,p.y));
}
kernel void shoot(device uchar4 *dst [[buffer(0)]],constant Q &cfg [[buffer(1)]],uint2 id [[thread_position_in_grid]]){
    P uv=(P(id)+.5-cfg.xy*.5)/cfg.y;
    uv.y=-uv.y;
    float t=cfg.z;
    float move=smoothstep(-1.,8.,t);
    float az=mix(.798,-.287,move),el=.623+.278*move;
    V target=V(0.,.345+lid(t)*.52,0.);
    V eye=V(0.,0.,mix(7.36,6.47,move));
    eye.yz=turn(eye.yz,-el);eye.xz=turn(eye.xz,az);
    V ro=target+eye;
    P offset=uv-P(.377,.0);
    V ray=normalize(V(offset,-1.813));
    ray.yz=turn(ray.yz,-el);ray.xz=turn(ray.xz,az);
    V slate=V(.002,.005,.011)+V(.006,.019,.027)*bell(uv.y,.164,.611);
    V c=slate;
    if(uv.x>-.22){
        float z=(2.16-ro.y)/ray.y;
        for(int i=0;i<92;i++){
            V p=ro+ray*z;
            P h=package(p,t);
            if(h.x<.001){
                c=shade(p,ray,int(h.y),t);
                c+=ice*.27*bell(t,3.14,.117)*bell(length(p.xz),1.5,.38);
                break;
            }
            z+=h.x*.82;
        }
        c=mix(slate,c,smoothstep(-.22,.089,uv.x));
    }
    dst[id.y*uint(cfg.x)+id.x]=packPixel(c,P(id));
}
