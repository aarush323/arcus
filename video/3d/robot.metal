struct Pose {
    V center;
    float yaw,pitch,tilt,roll,look,power,blink;
};
Pose pose(float t){
    bool close=t>=6.;
    float u=close?t-6.:t;
    float on=close?1.:smoothstep(.20,1.14,u);
    float turnToTitle=close?1.-smoothstep(.45,2.1,u):smoothstep(2.06,3.26,u)*(1.-smoothstep(4.04,5.74,u));
    float nod=close?bell(u,2.45,.29)-.27*bell(u,2.91,.31):bell(u,1.6,.24);
    float blink=close?bell(u,2.4,.072):bell(u,1.53,.067)+bell(u,4.28,.07);
    float roll=.14*sin(u*1.46+.3)-.038;
    float z=close?.22-.29*smoothstep(.0,4.9,u):-.48+.53*smoothstep(.0,5.,u);
    Pose a;
    a.center=V(1.44+.045*sin(u*1.3),.386+.038*sin(u*2.1)+.07*on-.035*nod,z);
    a.yaw=-.27-.42*turnToTitle+.06*cos(u*1.48)-.11*(1.-on);
    a.pitch=-.055+.33*(1.-on)-.12*bell(u,1.,.31)+.206*nod;
    a.tilt=roll-.09*turnToTitle;
    a.roll=.05*cos(u*1.33);
    a.look=turnToTitle;
    a.power=close?1.:smoothstep(.17,.56,u);
    a.blink=blink;
    return a;
}
V localHead(V p,Pose a){
    p.xz=turn(p.xz,a.yaw);
    p.yz=turn(p.yz,-a.pitch);
    p.xy=turn(p.xy,-a.tilt);
    return p;
}
V localBody(V p,Pose a){
    p.xz=turn(p.xz,-.35+a.roll);
    p.xy=turn(p.xy,a.roll);
    return p;
}
float screen(V p,P dims, float z, float rad) {
    P corner = abs(p.xy)-dims+rad;
    float face = length(max(corner,0.))+min(max(corner.x,corner.y),0.)-rad;
    P d=P(face,p.z-z)+.068;
    return length(max(d,0.))+min(max(d.x,d.y),0.)-.068;
}
P scene(V p,Pose a){
    V q=localHead(p,a);
    P h=P(20.,0.);
    if(q.y> -1.12){
        V v=q;
        v.z+=.11*q.x*q.x+.185*q.y*q.y;
        h=P(box(q,V(1.176,.908,.799),.53),1.);
        h=nearer(h,max(screen(v,P(1.025,.745),.926,.485),.4-q.z),2.);
        h=nearer(h,max(screen(v,P(.993,.713),.947,.453),.44-q.z),3.);
        // Circular ear hubs, luminous spacer, inset face and service ring.
        V e=V(abs(q.x)-1.116,q.y+.027,q.z+.035);
        P ear=P(length(e.yz),e.x);
        h=nearer(h,disc(ear,.41,.096,.031),2.);
        h=nearer(h,disc(ear-P(0.,.088),.364,.059,.02),4.);
        h=nearer(h,disc(ear-P(0.,.146),.382,.105,.067),1.);
        h=nearer(h,disc(ear-P(0.,.245),.236,.01,.008),5.);
        h=nearer(h,disc(ear-P(0.,.251),.223,.014,.012),7.);
    }
    if(p.y<-.28){
        V b=localBody(p,a);
        h=nearer(h,disc(P(length(b.xz),b.y+.97),.37,.39,.054),2.);
        h=nearer(h,disc(P(length(b.xz),b.y+1.016),.386,.025,.01),4.);
        h=nearer(h,disc(P(length(b.xz),b.y+1.144),.474,.092,.043),5.);
        V c=b+V(0.,1.925,0.);
        c.x*=1.-.105*c.y;
        h=nearer(h,box(c,V(.857,.758,.57),.47),6.);
        V f=V(abs(b.x)-1.01,b.y+1.87,b.z+.07);
        f.xy=turn(f.xy,-.28-a.roll*1.25);
        h=nearer(h,disc(P(length(f.yz),f.x+.13),.335,.242,.055),2.);
        h=nearer(h,disc(P(length(f.yz),f.x+.082),.342,.024,.013),4.);
        h=nearer(h,box(f-V(.114,-.29,0.),V(.266,.73,.364),.244),1.);
        h.x*=.9;
    }
    return h;
}
float logo(P p) {
    p.x=abs(p.x);
    float s=min(length(P(p.x-.15,max(0.,-p.y-.16)+max(0.,p.y))),
                length(P(p.x-.068,max(0.,-p.y-.16)+max(0.,p.y))));
    if (p.y>0.) s=min(abs(length(p)-.15),abs(length(p)-.068));
    return min(s,length(P(max(0.,p.x-.195),p.y+.16)))-.018;
}
V figure(V p,V ray,int mat,Pose a){
    const float eps=.0013;
    V n=normalize(V(scene(p+V(eps,0.,0.),a).x-scene(p-V(eps,0.,0.),a).x,
        scene(p+V(0.,eps,0.),a).x-scene(p-V(0.,eps,0.),a).x,
        scene(p+V(0.,0.,eps),a).x-scene(p-V(0.,0.,eps),a).x));
    V r=reflect(ray,n);
    float fres=pow(1.-saturate(dot(-ray,n)),3.);
    float ao=saturate(scene(p+n*.154,a).x/.154)*.54+.46;
    float fill=saturate(dot(n,normalize(V(1.,.77,-.51))));
    float rim=pow(fill,5.);
    float diff=saturate(dot(keyDir,n));
    V light=(V(.126,.17,.244)+V(.791,.808,.824)*diff+V(.27,.52,.93)*rim)*ao;
    V spec=studio(r,.13)*.32+V(.16,.43,.92)*fres*.54;
    if(mat==3){
        V q=localHead(p,a);
        V color=V(.0013,.0034,.008)+V(.009,.021,.043)*sq(max(0.,n.y));
        color+=studio(r,.018)*(.063+.15*fres)+fres*V(.10,.23,.41);
        float ribbon = r.y-.34+.05*r.x;
        color+=V(.043,.07,.103)*bell(ribbon,.0,.083)*bell(r.x,-.39,.36)*smoothstep(-.024,.003,ribbon);
        P e=q.xy+P(.065*a.look,-.03);
        e.x=abs(e.x)-.338;
        float open=(1.-a.blink)*a.power;
        P l=P(e.x, e.y+.036);
        float d=abs(length(P(l.x,max(l.y,0.)))-.123);
        if(l.y<0.) d=length(P(abs(l.x)-.123,min(0.,l.y+.111)));
        d=mix(length(P(max(0.,abs(l.x)-.115),l.y)),d,open)-mix(.018,.047,open);
        float smile=length(P(max(0.,abs(q.x+.05*a.look)-.102),q.y+.289-1.95*sq(q.x+.05*a.look)))-.0125;
        d=min(d,smile+(1.-a.power)*.4);
        float glow=smoothstep(.61,.69,q.z)*a.power;
        color+=glow*(V(.49,1.,1.18)*(1.-smoothstep(-.002,.002,d))+ice*(.51*exp(-abs(d)*27.)+.085*exp(-abs(d)*8.)));
        return color;
    }
    if(mat==7) {
        V b=localHead(p,a);
        float d=logo(P(b.z+.035,b.y+.019)*1.36);
        return mix(.24*light+.2*spec,.79*light+spec*.65,smoothstep(-.003,.003,d));
    }
    if(mat==4) return ice*(.12+1.16*a.power);
    if(mat==2) return V(.015,.026,.042)*light+spec*.38;
    if(mat==5) return V(.14,.18,.22)*light+spec;
    if(mat==6){
        V b=localBody(p,a);
        float shade=1.-smoothstep(-1.72,-1.15,b.y);
        light*=.53+.47*shade;
        if(b.z>.0){
            float pin=length(b.xy-P(.343,-1.843));
            if(pin<.023)return pin<.014?ice*(.3+a.power):V(.03);
            float seam=abs(b.y+1.972-.074*b.x*b.x);
            if(seam<.004) return .23*light;
            float d=logo(b.xy+P(0.,1.656));
            return mix(V(.008,.019,.044)+.065*spec,.875*light+.56*spec,smoothstep(-.002,.002,d));
        }
    }
    return .875*light+spec*.56;
}
kernel void shoot(device uchar4 *dst [[buffer(0)]],constant Q &cfg [[buffer(1)]], uint2 id [[thread_position_in_grid]]){
    P uv=(P(id)+.5-cfg.xy*.5)/cfg.y; uv.y=-uv.y;
    Pose a=pose(cfg.z);
    V ro=V(0.,0.,6.8)-a.center;
    V rd=normalize(V(uv,-1.685));
    float glow=exp(-4.8*dot(uv-P(.50,.045),uv-P(.50,.045)));
    V c=V(.0021,.0033,.0066)+V(.015,.062,.143)*glow;
    if(uv.x>-.095){
        float t=4.86;
        for(int i=0;i<72;i++){
            V p=ro+t*rd;
            P hit=scene(p,a);
            if(hit.x<.00082){ c=figure(p,rd,int(hit.y),a); break; }
            t+=hit.x*.86;
            if(t>9.) break;
        }
    }
    dst[id.y*uint(cfg.x)+id.x]=packPixel(c, P(id));
}
