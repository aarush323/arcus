// Screen personalities. Test with ARCUS_FACE=pip, echo or mochi.
#ifndef ARCUS_FACE
#define ARCUS_FACE 1
#endif
constant bool echo = ARCUS_FACE == 2;
constant bool mochi = ARCUS_FACE == 3;
constant V amber = V(1.,.405,.068);
constant V peach = V(1.,.255,.145);
constant V mint = V(.16,1.,.78);
struct Pose {
    V center;
    float yaw,pitch,tilt,roll,look,blink;
    float smile,brow,speak,curious,bounce,wave,waveAngle;
};
float beat(float t,float begin,float end,float ramp){
    return smoothstep(begin,begin+ramp,t)*(1.-smoothstep(end-ramp,end,t));
}
Pose pose(float t){
    bool close=t>=6.;
    float u=close?t-6.:t;
    // Eyes lead the head toward the headline, then reconnect with the viewer.
    float delay=echo?.23:mochi?-.135:0.;
    float glance=close?1.-smoothstep(.18,.87,u-delay):beat(u-delay,1.67,3.39,.34);
    float turn=close?1.-smoothstep(.32,1.28,u-delay):beat(u-delay,1.83,3.67,.70);
    float ask=close?0.:beat(u-delay,3.14,5.87,.68);
    float accent=close?bell(u,1.43,.22)+bell(u,3.33,.21):bell(u,.74,.24)+bell(u,2.24,.19)+bell(u,4.24,.24);
    float nod=close?bell(u,4.25,.25)-.26*bell(u,4.56,.28):bell(u,1.34,.23)-.29*bell(u,1.62,.26);
    float settle=bell(u,.44,.30)-.43*bell(u,.77,.25);
    float bt=u-delay;
    float blink=close?bell(bt,.86,.074)+bell(bt,3.59,.08):
        bell(bt,1.49,.077)+bell(bt,3.16,.068)+bell(bt,5.1,.082);
    float lift=echo?.06:mochi?.184:.26;
    Pose a;
    a.bounce=.052*sin(u*2.45)+.055*accent+.08*settle-.042*nod;
    // Keep the antenna and waving paw clear of the title and the portrait crop.
    float anchor=mochi?1.608:echo?1.445:1.541;
    a.center=V(anchor-.063*turn+.023*sin(u*2.),lift+a.bounce+(echo?.125*sin(u*2.-.4):0.),-.43+.32*smoothstep(0.,5.,u));
    // Echo glides and holds its gaze. Mochi bobs before waving.
    if(echo) a.center.x+=.115*sin(u*1.93+.4);
    if(mochi) a.center.y+=.054*sin(6.*u)*beat(u,.1,1.72,.32);
    a.yaw=-.21-.385*turn+.046*sin(2.*u)-.18*settle;
    a.pitch=.02+(echo?.115:.22)*nod-.077*accent+.03*sin(u*2.4)-.075*ask;
    a.tilt=(mochi?1.35:echo?.68:1.)*(.055*cos(u*1.76)-.16*turn+.197*ask-.079*settle);
    a.roll=.037*cos(u*1.33)+.029*turn;
    a.look=glance-.23*ask;
    a.wave=close?beat(u,2.32,5.34,.78):beat(u,.1,1.73,.52);
    a.waveAngle=.15+.31*sin(11.*u)*a.wave;
    a.blink=saturate(1.23*blink);
    a.smile=close?.28+.69*smoothstep(3.45,4.23,bt):.29+.46*bell(bt,.36,.40)+.67*smoothstep(4.68,5.48,bt);
    a.curious=ask;
    a.brow=accent+.31*ask;
    // Vowel accents in the six-second question and five-second sign-off.
    a.speak=close?
        bell(u,.73,.12)+.58*bell(u,1.04,.10)+.69*bell(u,1.42,.15)+bell(u,1.76,.11)+.5*bell(u,2.04,.1)+
        bell(u,2.34,.14)+.7*bell(u,2.85,.15)+.6*bell(u,3.19,.14)+bell(u,3.72,.14)+.43*bell(u,4.03,.09):
        .83*bell(u,.56,.084)+.57*bell(u,.73,.089)+.77*bell(u,.92,.091)+bell(u,1.19,.123)+.65*bell(u,1.47,.122)+
        .78*bell(u,1.78,.115)+.62*bell(u,2.11,.113)+.96*bell(u,2.29,.084)+.73*bell(u,2.47,.098)+.53*bell(u,2.73,.114)+
        .84*bell(u,3.41,.091)+.65*bell(u,3.56,.072)+.58*bell(u,3.8,.067)+.95*bell(u,4.01,.114)+.73*bell(u,4.3,.107)+.46*bell(u,4.57,.082);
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
    if(q.y> -1.28){
        V v=q;
        v.z+=.122*q.x*q.x+.18*q.y*q.y;
        if(echo){
            // Hovering capsule with a ceramic band, illuminated rim and pivoting fins.
            h=P(box(q,V(1.14,.823,.805),.768),1.);
            h=nearer(h,max(screen(v,P(1.067,.749),.893,.667),.32-q.z),4.);
            h=nearer(h,max(screen(v,P(1.043,.724),.916,.641),.415-q.z),2.);
            h=nearer(h,max(screen(v,P(1.015,.696),.935,.61),.436-q.z),3.);
            V f=V(abs(q.x)-1.174,q.y+.004,q.z+.02);
            f.xy=turn(f.xy,-.035-.091*a.curious+.095*a.smile);
            h=nearer(h,disc(P(length(f.yz),f.x+.077),.235,.165,.037),2.);
            h=nearer(h,box(f,V(.112,.39,.315),.105),1.);
            h=nearer(h,box(f-V(.1,.0,.0),V(.022,.26,.122),.021),4.);
            P down=P(length(q.xz),q.y+.784);
            h=nearer(h,disc(down,.396,.093,.052),2.);
            h=nearer(h,disc(down-P(0.,-.088),.319,.036,.026),4.);
        } else if(mochi){
            // Soft, round bear hood with warm inner ear cups.
            h=P(box(q,V(1.181,.974,.842),.825),1.);
            h=nearer(h,max(screen(v,P(1.024,.784),.934,.695),.42-q.z),8.);
            h=nearer(h,max(screen(v,P(.975,.74),.952,.66),.44-q.z),3.);
            V ear=V(abs(q.x)-.813,q.y-.786-.047*a.brow*sign(q.x),q.z+.035);
            ear.yz=turn(ear.yz,-.128);
            h=nearer(h,disc(P(length(ear.xy),ear.z),.358,.177,.155),1.);
            h=nearer(h,disc(P(length(ear.xy),ear.z-.174),.227,.059,.049),8.);
            h=nearer(h,disc(P(length(ear.xy),ear.z-.218),.155,.029,.028),9.);
        } else {
            // Antenna leans against the head tilt.
            V base=V(.42,.829,-.068);
            V tip=V(.567-.157*a.tilt+.31*a.bounce,1.285+.28*a.bounce,-.084);
            h=P(box(q,V(1.175,.913,.827),.643),1.);
            h=nearer(h,max(screen(v,P(1.011,.743),.928,.553),.399-q.z),2.);
            h=nearer(h,max(screen(v,P(.986,.718),.951,.53),.44-q.z),3.);
            h=nearer(h,cap(q,base,tip,.033),5.);
            h=nearer(h,length(q-base)-.142,5.);
            h=nearer(h,length(q-tip)-.126,8.);
            V e=V(abs(q.x)-1.116,q.y+.027,q.z+.035);
            P ear=P(length(e.yz),e.x);
            h=nearer(h,disc(ear,.42,.099,.031),2.);
            h=nearer(h,disc(ear-P(0.,.088),.394,.059,.02),4.);
            h=nearer(h,disc(ear-P(0.,.154),.386,.105,.067),8.);
            h=nearer(h,disc(ear-P(0.,.245),.251,.028,.021),7.);
        }
    }
    if(mochi){
        V b=localBody(p,a);
        V c=b+V(0.,1.86,0.);
        c.x*=1.-.11*c.y;
        h=nearer(h,box(c,V(.768,.928,.664),.622),6.);
        h=nearer(h,disc(P(length(b.xz),b.y+1.063),.544,.092,.082),8.);
        h=nearer(h,cap(b,V(.556,-1.457,0.),V(.918,-1.91,.354),.259),1.);
        // The left paw rises in an arc, then rotates around its wrist.
        V shoulder=V(-.548,-1.479,.085);
        float angle=mix(-.955,.76,a.wave)+.094*a.waveAngle;
        V wrist=shoulder+V(-.706*cos(angle),.706*sin(angle),.23+.424*a.wave);
        h=nearer(h,cap(b,shoulder,wrist,.225),1.);
        V paw=b-wrist;
        paw.xy=turn(paw.xy,-a.waveAngle);
        paw.yz=turn(paw.yz,-1.58*(1.-a.wave));
        V end=V(-.05,.169,.09)*a.wave;
        h=nearer(h,cap(paw,V(0.),end,.29),1.);
        paw-=end;
        h=nearer(h,length(paw-V(0.,-.102,.237))-.122,8.);
        h=nearer(h,length(V(abs(paw.x)-.127,paw.y-.081,paw.z-.239))-.061,9.);
        h=nearer(h,length(paw-V(0.,.153,.242))-.061,9.);
        h.x*=.90;
    } else if(!echo && p.y<-.28){
        V b=localBody(p,a);
        h=nearer(h,disc(P(length(b.xz),b.y+.97),.37,.39,.054),2.);
        h=nearer(h,disc(P(length(b.xz),b.y+1.016),.386,.025,.01),4.);
        h=nearer(h,disc(P(length(b.xz),b.y+1.144),.474,.092,.043),5.);
        V c=b+V(0.,1.925,0.);
        c.x*=1.-.105*c.y;
        h=nearer(h,box(c,V(.857,.758,.57),.47),6.);
        V f=V(abs(b.x)-1.01,b.y+1.87,b.z+.07);
        f.xy=turn(f.xy,-.227-a.roll*1.25-.075*a.look);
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
// Draw in the convex visor's own coordinates so the features turn with the shell.
float ink(float d){return 1.-smoothstep(-.004,.004,d);}
float stroke(P p,float w,float slope,float curve,float r){
    float x=clamp(p.x,-w,w);
    return length(p-P(x,slope*x+curve*x*x))-r;
}
V expression(P p,Pose a,V glass,V light) {
    float side=p.x<0.?-1.:1.;
    float lift=.036*a.brow+.019*a.curious*side;
    P e=p-P(side*(mochi?.345:.36)-.097*a.look,.026+lift);
    float blink=a.blink;
    if(echo){
        // A quiet, mouthless optic. The two lights independently flex on a question.
        float h=(.095+.041*a.brow+side*.056*a.curious)*(1.-blink);
        float d=length(P(e.x,max(0.,abs(e.y)-h)))-.075;
        float arc=stroke(e,.119,0.,-4.2,.036);
        d=mix(d,arc,smoothstep(.69,.92,a.smile));
        d=mix(d,stroke(e,.098,.08*side,0.,.018),blink);
        V led=mix(V(.18,.68,1.),mint,.38+.5*a.smile);
        // Five small bars echo the voice, then dim when the presenter pauses.
        float slot=clamp(round(p.x/.065),-2.,2.);
        float peak=a.speak*(.083-.026*abs(slot));
        float pulse=length(P(p.x-.065*slot,max(0.,abs(p.y+.308)-peak)))-.016;
        return glass+led*(ink(d)+.23*exp(-18.*abs(d))+.03*exp(-6.*abs(d))+(.12+.72*a.speak)*ink(pulse));
    }
    V base=mochi?V(1.,.882,.68)*(.64+.36*light):glass;
    V dark=V(.02,.019,.042);
    V line=mochi?dark:V(.52,.949,1.);
    float w=mochi?.101:.12;
    float h=(mochi?.147:.172)+.021*a.brow+.023*side*a.curious;
    float happy=mochi?smoothstep(.80,.944,a.smile):0.;
    float fold=max(blink,happy);
    if(!mochi) fold=max(fold,.16*smoothstep(.68,.95,a.smile));
    float open=max(.001,1.-fold);
    e.y+=fold*(2.6*sq(e.x)-.015);
    P uv=e/P(w,h*open);
    float eye=(length(uv)-1.)*min(w,h*open);
    float curve=stroke(e,w,0.,-.47,.021);
    V pupil=mochi?dark+V(.11,.045,.017)*saturate(-uv.y):mix(V(.13,.52,.97),V(.32,1.,.98),saturate(.5+.6*uv.y));
    float glint=max(ink(length((uv-P(-.29,.41))*.12)-.031),ink(length((uv-P(.28,-.36))*.12)-.012));
    pupil=mix(pupil,V(1.),glint);
    base=mix(base,pupil,ink(eye)*(1.-smoothstep(.67,.96,fold)));
    base=mix(base,line,ink(curve)*smoothstep(.58,.9,fold));
    // Small independent eyebrows, flushed cheeks and a soft articulated mouth.
    P brow=e-P(0.,fold*(2.6*sq(e.x)-.015)+h+.109+.05*a.brow+side*.047*a.curious);
    float arch=stroke(brow,.105,side*(.14-.31*a.curious),-1.5,.016);
    base=mix(base,line,ink(arch)*(mochi?.75:.92));
    P cheek=P(abs(p.x),p.y)-P(.549,-.19);
    float blush=length(cheek/P(.125,.061));
    base=mix(base,mochi?V(1.,.29,.20):V(1.,.355,.22),(.25+.21*a.smile)*exp(-blush*blush));
    float x=p.x+.052*a.look;
    P mouth=P(x,p.y+.237);
    float width=.103+.038*a.smile-.039*a.speak;
    float y=mouth.y-(.78+2.09*a.smile)*sq(clamp(x,-width,width));
    float edge=length(P(x/width,y/(.013+.059*a.speak)));
    float lip=stroke(mouth,width,0.,.78+2.09*a.smile,.014);
    base=mix(base,line,max(ink(lip),1.-smoothstep(.94,1.06,edge)));
    if(!mochi) base+=V(.04,.15,.171)*exp(-20.*abs(eye))*(1.-fold);
    return base;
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
        return expression(q.xy,a,.64*color,light);
    }
    if(mat==8) return (mochi?peach:amber)*(.34+.85*light)+.38*spec;
    if(mat==9) return V(.994,.547,.308)*(.51+.64*light)+.21*spec;
    if(mat==1 && echo) return V(.08,.149,.255)*light+.94*spec;
    if(mat==1 && mochi) return V(.982,.633,.316)*(.23+.84*light)+.30*spec;
    if(mat==7) {
        V b=localHead(p,a);
        float d=logo(P(b.z+.035,b.y+.019)*1.36);
        return mix(.038*light+.045*spec,.855*light+spec*.51,smoothstep(-.003,.003,d));
    }
    if(mat==4) return echo?mix(ice,mint,.58)*(.55+.32*a.speak):mochi?peach:ice;
    if(mat==2) return V(.015,.026,.042)*light+spec*.38;
    if(mat==5) return V(.14,.18,.22)*light+spec;
    if(mat==6){
        V b=localBody(p,a);
        if(mochi){
            float mark=logo((b.xy+P(0.,1.514))*1.11);
            V ivory=V(.964,.848,.634)*(.34+.63*light)+.19*spec;
            return mix(ivory,V(.36,.091,.044)*light,ink(mark));
        }
        float shade=1.-smoothstep(-1.72,-1.15,b.y);
        light*=.53+.47*shade;
        if(b.z>.0){
            float pin=length(b.xy-P(.343,-1.843));
            if(pin<.023)return pin<.014?ice*1.3:V(.03);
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
    V c=V(.0021,.0033,.0066)+(mochi?V(.145,.068,.099):echo?V(.008,.114,.152):V(.015,.062,.143))*glow;
    if(uv.x>-.095){
        float t=4.82;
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
