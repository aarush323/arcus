// Concatenated after studio.metal. GUARD selects a complete armor and optics package.
float bevel(V p,V halfExtents,float chamfer){
    V d=abs(p)-halfExtents;
    float edge=max(max(d.x+d.y,d.x+d.z),d.y+d.z);
    return max(vmax(d),max((edge+chamfer)*.707107,(d.x+d.y+d.z+2.*chamfer)*.57735));
}

P visorHead(V p,float engage,float t);
P crestHead(V p,float engage,float t);

constant V hues[6]={V(.065,.57,1.), V(1.,.304,.025), V(.025,.32,1.),
                    V(1.,.023,.006), V(.021,1.,.61), V(.62,.24,1.)};
constant V coats[6]={V(.098,.143,.209), V(.264,.203,.141), V(.76,.83,.934),
                     V(.118,.013,.014), V(.037,.117,.119), V(.57,.291,.06)};
constant V marks[6]={V(.028,.211,.428), V(.935,.363,.033), V(.035,.132,.435),
                     V(.42,.039,.024), V(.156,.246,.268), V(.142,.063,.221)};
constant V tone=hues[GUARD];

struct Movement {
    float time,lock,impact,yaw,pitch,lean,shoulders;
    V head;
#ifdef MOTORS
    float deploy;
#endif
};
Movement movement(float t){
    Movement a;
    a.time=t;
    a.lock=smoothstep(.98,1.55,t)*(1.-smoothstep(3.48,4.02,t));
    a.impact=bell(t,1.625,.046)+.18*bell(t,1.73,.12);
    float detect=smoothstep(.38,1.28,t)*(1.-smoothstep(2.32,3.65,t));
    float armor=a.lock-.077*bell(t,1.63,.089);
    float kick=.034*sin(33.*(t-1.59))*bell(t,1.71,.215);
    a.yaw=-.175-.37*detect+.055*sin(t*2.+float(GUARD))+.12*armor;
    a.pitch=.048+.105*armor-.061*detect+kick;
    a.lean=-.045*detect+.019*sin(t*2.1);
    a.head=V(-.077*detect+kick,-.074*armor+.023*sin(t*2.64)-kick,.115*armor);
    a.shoulders=armor;
    return a;
}
V skull(V p,Movement a){
    p-=a.head;
    p.xz=turn(p.xz,a.yaw);
    p.yz=turn(p.yz,-a.pitch);
    p.xy=turn(p.xy,a.lean);
    return p;
}
V frameLocal(V p,Movement a){
    p.xz=turn(p.xz,-.136-.049*a.lock);
    p.y+=.016*sin(2.2*a.time);
    return p;
}
#ifdef MOTORS
V badgeLocal(V p,Movement a){
    // Keep the door inside the chest until the camera and canopy clear it.
    float latch=smoothstep(.69,.941,a.deploy);
    V b=p-V(0.,-1.406,.852-.715*(1.-latch));
    b.yz=turn(b.yz,-.103);
    return b;
}
#endif
float ringZ(V p,float radius,float w,float h){
    return max(abs(length(p.xy)-radius)-w,abs(p.z)-h);
}
P opticHead(V p,Movement a){
    float k=a.lock;
    V f=V(abs(p.x),p.y,p.z);
    P d=P(bevel(p,V(.615,.587,.492),.222),2.);
    d=nearer(d,bevel(p-V(0.,.065,-.053),V(.639,.589,.417),.221),1.);
    V jaw=f-V(.327,-.472,.176);
    jaw.xy=turn(jaw.xy,-.57);
    d=nearer(d,bevel(jaw,V(.318,.107,.296),.062),11.);
    // Nested focus carriage and floating eight-segment gimbal.
    V l=p-V(0.,.019,.381+.067*k);
    float r=length(l.xy), angle=atan2(l.y,l.x);
    d=nearer(d,disc(P(r,l.z),.564,.125,.038),11.);
    d=nearer(d,disc(P(r,l.z-.123),.515,.074,.012),2.);
    d=nearer(d,ringZ(l-V(0.,0.,.202),.477,.015,.022),5.);
    d=nearer(d,ringZ(l-V(0.,0.,.245),.427,.032,.064),3.);
    d=nearer(d,disc(P(r,l.z-.22),.393,.038,.021),7.);
    d=nearer(d,ringZ(l-V(0.,0.,.261),.333,.009,.008),10.);
    float lockRadius=.194-.062*k;
    d=nearer(d,ringZ(l-V(0.,0.,.269),lockRadius,.027,.013),5.);
    d=nearer(d,ringZ(l-V(0.,0.,.268),lockRadius+.061,.008,.011),10.);
    d=nearer(d,length(l-V(0.,0.,.226))-.080,8.);
    float teeth=abs(cos(18.*angle+1.8*a.time+2.1*k));
    d=nearer(d,max(ringZ(l-V(0.,0.,.317),.42,.017,.01),.02*(teeth-.27)),4.);
    V g=l;
    float arc=.785398;
    g.xy=turn(g.xy,-arc*round((angle+.25*k)/arc)+.25*k);
    d=nearer(d,bevel(g-V(.605,.0,-.051),V(.08,.213,.187),.048),1.);
    d=nearer(d,bevel(g-V(.617,0.,.125),V(.041,.116,.021),.011),3.);
    d=nearer(d,bevel(g-V(.617,0.,.147),V(.014,.08,.009),.005),5.);
    V pod=f-V(.704,.015,-.074);
    d=nearer(d,bevel(pod,V(.109,.344,.247),.079),2.);
    d=nearer(d,bevel(pod-V(0.,.072,.243),V(.07,.134,.02),.018),9.);
    return d;
}

P arcusHead(V p,Movement a){
    float k=a.lock;
    V q=V(abs(p.x),p.y,p.z);
    P d=P(bevel(p,V(.546,.696,.476),.238),2.);
    V crown=p-V(0.,.352,-.04);
    crown.y+=.29*abs(crown.x);
    d=nearer(d,bevel(crown,V(.599,.439,.561),.183),1.);
    // A split lock mask slides to narrow the T-shaped eye slit.
    V v=q;
    v.z+=.416*v.x;
    d=nearer(d,bevel(v-V(0.,-.067,.50),V(.572,.406,.135),.076),7.);
    V plate=v-V(.312,-.324+.054*k,.481);
    plate.y-=.372*plate.x;
    plate.z-=.154*plate.y;
    d=nearer(d,bevel(plate,V(.257,.35,.225),.079),1.);
    d=nearer(d,bevel(plate-V(.151,-.028,.225),V(.043,.199,.025),.023),3.);
    d=nearer(d,bevel(plate-V(-.082,-.046,.225),V(.058,.141,.007),.007),9.);
    V eye=v-V(0.,.086,.64);
    eye.y-=.372*eye.x;
    d=nearer(d,bevel(eye,V(.465,.046-.016*k,.024),.02),5.);
    d=nearer(d,bevel(v-V(0.,-.125,.647),V(.03,.234,.02),.017),5.);
    V brow=eye-V(.28,.113-.021*k,.018);
    d=nearer(d,bevel(brow,V(.333,.052,.083),.032),3.);
    V ridge=v-V(0.,.449,.558);
    ridge.z+=.38*ridge.y;
    d=nearer(d,bevel(ridge,V(.089,.333,.105),.053),3.);
    V side=q-V(.554,-.211,-.067);
    side.xy=turn(side.xy,-.241);
    d=nearer(d,bevel(side,V(.095,.485,.323),.056),6.);
    // Crown vanes fan out to frame the eyes.
    for(int i=0;i<3;i++){
        float j=float(i);
        V wing=q-V(.588+.058*j,.448-.126*j,-.073-.148*j);
        wing.xy=turn(wing.xy,.387+.231*j+.123*k);
        wing.x*=1.+.97*wing.y;
        d=nearer(d,bevel(wing,V(.058,.559-.058*j,.137),.045),3.);
        d=nearer(d,bevel(wing-V(.0,.0,.134),V(.017,.38-.053*j,.009),.006),10.);
    }
    return d;
}

// Chest and articulated pauldrons. Space in front of the central plate is reserved
// for the Arcus inlay. Left and right shoulder joints carry different loads.
P armor(V p,Movement a) {
    V b=frameLocal(p,a);
    float side=sign(b.x);
    b.x=abs(b.x);
    float k=a.shoulders;
    P h=P(disc(P(length(b.xz),b.y+.701),.332,.344,.032),9.);
    h=nearer(h,disc(P(length(b.xz),b.y+.753),.377,.052,.02),11.);
    h=nearer(h,disc(P(length(b.xz),b.y+.788),.384,.015,.005),10.);
    h=nearer(h,bevel(b-V(0.,-1.67,-.039),V(1.145,.733,.546),.234),2.);
    V lower=b-V(.0,-1.963,.515);
    lower.y-=.194*b.x;
    lower.z+=.106*b.x;
    h=nearer(h,bevel(lower,V(.986,.198,.157),.11),11.);
    h=nearer(h,bevel(lower-V(.578,.0,.157),V(.227,.044,.018),.017),2.);
    h=nearer(h,bevel(lower-V(.578,.0,.169),V(.177,.012,.014),.011),10.);
    V v=b;
    v.z+=.196*v.x;
    v.y-=.292*v.x;
    h=nearer(h,bevel(v-V(.612,-1.462,.481),V(.588,.404,.25),.159),1.);
    v.z+=.107*abs(v.y+1.6);
    h=nearer(h,bevel(v-V(.84,-1.432,.738),V(.367,.162,.052),.038),11.);
    h=nearer(h,bevel(v-V(.84,-1.45,.791),V(.304,.067,.016),.016),9.);
    h=nearer(h,bevel(v-V(.839,-1.321,.799),V(.299,.015,.008),.007),10.);
    h=nearer(h,bevel(v-V(.802,-1.786,.674),V(.422,.113,.137),.081),2.);
    h=nearer(h,bevel(v-V(.813,-1.726,.81),V(.359,.017,.011),.011),6.);
    // Hexagonal shield with nested bezels.
    V plate=b-V(0.,-1.406,.762);
    plate.yz=turn(plate.yz,-.103);
    h=nearer(h,bevel(plate,V(.525,.511,.132),.168),3.);
    h=nearer(h,bevel(plate-V(0.,0.,.06),V(.491,.473,.105),.141),2.);
    h=nearer(h,bevel(plate-V(0.,0.,.114),V(.442,.424,.072),.123),10.);
    h=nearer(h,bevel(plate-V(0.,0.,.161),V(.427,.409,.045),.107),12.);
    V rivet=plate-V(.318,.0,.213);
    rivet.y=abs(rivet.y)-.238;
    h=nearer(h,disc(P(length(rivet.xy),rivet.z),.026,.012,.005),11.);
    h=nearer(h,disc(P(length(rivet.xy),rivet.z-.012),.012,.006,.004),4.);
    // Raised collar flanking the neck
    V collar=b-V(.659,-.875,.041);
    collar.xy=turn(collar.xy,-.252);
    h=nearer(h,bevel(collar,V(.245,.193,.437),.071),11.);
    h=nearer(h,bevel(collar-V(.003,.113,.011),V(.269,.09,.453),.063),1.);
    h=nearer(h,bevel(collar-V(.041,.116,.456),V(.136,.016,.014),.009),5.);
    V arm=b-V(1.379,-1.225+.178*k,-.058);
    arm.xy=turn(arm.xy,.254+(side<0.?.223:.051)*k);
    h=nearer(h,disc(P(length(arm.xy),arm.z),.57,.467,.047),2.);
    h=nearer(h,bevel(arm+V(0.,.534,.0),V(.423,.61,.401),.121),11.);
#if GUARD == 0 || GUARD == 1
    float slab=GUARD==1?.157:0.;
    V pauldron=arm-V(.024,.125+slab*.4,0.);
    h=nearer(h,bevel(pauldron,V(.57,.432+slab,.592),.145),1.);
    h=nearer(h,bevel(pauldron-V(.018,.15+slab,.01),V(.593,.293,.614),.163),11.);
    h=nearer(h,bevel(pauldron-V(.01,.172+slab,.596),V(.441,.119,.054),.038),6.);
    h=nearer(h,bevel(pauldron-V(.01,.172+slab,.646),V(.361,.047,.021),.017),4.);
    h=nearer(h,bevel(pauldron-V(.011,.172+slab,.665),V(.281,.014,.009),.007),5.);
    h=nearer(h,bevel(pauldron-V(.015,-.183,.596),V(.392,.139,.023),.022),9.);
    if(GUARD==0){
        V fin=b-V(1.153,-.711,-.427);
        fin.xy=turn(fin.xy,-.29);
        h=nearer(h,bevel(fin,V(.079,.723,.146),.053),2.);
        h=nearer(h,bevel(fin-V(.0,.655,.126),V(.054,.061,.036),.026),5.);
    }
#elif GUARD == 4
    P joint=P(length(arm.xy),arm.z);
    h=nearer(h,disc(joint,.582,.56,.081),1.);
    h=nearer(h,disc(joint-P(0.,.553),.439,.053,.025),3.);
    h=nearer(h,disc(joint-P(0.,.585),.397,.075,.034),2.);
    h=nearer(h,disc(joint-P(0.,.656),.29,.021,.013),5.);
    h=nearer(h,disc(joint-P(0.,.682),.245,.031,.016),9.);
    V pylon=b-V(1.108,-.248,-.44);
    pylon.xy=turn(pylon.xy,-.144-.08*k);
    h=nearer(h,bevel(pylon,V(.126,.938,.132),.076),11.);
    h=nearer(h,bevel(pylon-V(0.,.19,.134),V(.025,.605,.017),.014),5.);
#else
    for(int j=0;j<3;j++){
        float f=float(j);
        V lamella=arm-V(.094*f,.386-.246*f,.024*f);
        lamella.xy=turn(lamella.xy,GUARD==2?-.418:GUARD==3?-.28:.063);
        lamella.z+=.155*abs(lamella.x);
        h=nearer(h,bevel(lamella,V(.583,.165,.663),.093),j==1?11.:1.);
        h=nearer(h,bevel(lamella-V(0.,-.079,.647),V(.491,.024,.041),.022),GUARD==2?6.:3.);
        h=nearer(h,bevel(lamella-V(0.,.063,.658),V(.236,.014,.012),.009),j==0?5.:4.);
    }
    if(GUARD==2){
        V wing=b-V(1.323,-.553,-.468);
        wing.xy=turn(wing.xy,-.423);
        wing.x+=.095*wing.y;
        h=nearer(h,bevel(wing,V(.165,1.142,.202),.111),1.);
        h=nearer(h,bevel(wing-V(0.,.15,.195),V(.066,.742,.025),.024),6.);
    }
#endif
    return h;
}
#ifdef MOTORS
P mapGuard(V p,Movement a);
#else
P mapGuard(V p,Movement a){
    P h=P(9.,0.);
    if(p.y>-.99 && abs(p.x)<1.45) {
        V q=skull(p,a);
#if GUARD < 2
        h=visorHead(q,a.lock,a.time);
#elif GUARD < 4
        h=crestHead(q,a.lock,a.time);
#elif GUARD == 4
        h=opticHead(q,a);
#else
        h=arcusHead(q,a);
#endif
    } else h.x=min(h.x,max(-.84-p.y,abs(p.x)-1.138));
    if(p.y<.97){
        P body=armor(p,a);
        if(body.x<h.x) h=body;
    } else h.x=min(h.x,p.y-.751);
    return h;
}
#endif
V finish(V p,V rd,int m,Movement a){
    float e=.0021;
    V n=normalize(V(mapGuard(p+V(e,0.,0.),a).x-mapGuard(p-V(e,0.,0.),a).x,
                    mapGuard(p+V(0.,e,0.),a).x-mapGuard(p-V(0.,e,0.),a).x,
                    mapGuard(p+V(0.,0.,e),a).x-mapGuard(p-V(0.,0.,e),a).x));
    V r=reflect(rd,n);
    float ndotv=saturate(dot(n,-rd));
    float fres=pow(1.-ndotv,3.);
    float ao=.27+.4*saturate(mapGuard(p+n*.071,a).x/.071)+.33*saturate(mapGuard(p+n*.226,a).x/.226);
    float diffuse=saturate(dot(n,normalize(V(-.752,.985,.642))));
    float edge=saturate(dot(n,normalize(V(.69,.51,-.782))));
    V spec=studio(r,.088)+V(.62,.76,.99)*bell(r.x,-.69,.15)*bell(r.y,.21,.68);
    spec+=V(.81,.94,1.)*bell(r.y,.91,.061)+tone*bell(r.y,-.70,.071)*.50;
    V hot=V(1.,.077,.014)*a.impact*saturate(-n.x+.1);
    V lighting=V(.058,.078,.116)+V(.776,.85,.929)*diffuse+tone*(.06+.77*edge)+hot;
    // Cool strip lights on bevels, a warmer key on the mask, self-shadowed plates.
    V key=normalize(V(-.82,1.046,.661));
    float shadow=1.;
    for(int i=0;i<4;i++){
        float span=.054*exp2(1.28*float(i));
        float dist=mapGuard(p+n*.014+span*key,a).x;
        shadow=min(shadow,smoothstep(.002,.28,dist/span));
    }
    V local=p.y<-.735?frameLocal(p,a):skull(p,a);
    float detail=hash(floor(local.xy*372.)+floor(local.z*289.));
    float grain=.5+.5*sin(784.*local.y+12.*detail);
    float glint=bell(r.y,.541,.031)*bell(r.x,-.34,.61);
    spec+=V(.82,.926,1.)*glint+tone*.37*bell(r.x,.731,.047);
    spec*=.54+.46*saturate(.61*r.y+.5);
    lighting*=.245+.755*shadow;
    V base=coats[GUARD];
    float metal=.41;
#ifdef MOTORS
    // The windshield reflects the moving ceiling strips as the cabin rotates.
    if(m==7) {
        float stripe=bell(r.y,.49,.037)+.55*bell(r.y,.61,.025);
        return V(.007,.014,.024)+tone*(.029+.19*fres)+
            V(.41,.67,.88)*stripe*(.13+.66*fres)+spec*.105;
    }
    if(m==1) spec+=V(.93,.94,1.)*bell(r.y,.74,.074)*(.2+.6*fres);
#endif
    if(m==2){base=V(.018,.027,.041);metal=.19;}
    if(m==3){base=GUARD==3||GUARD==5?V(.856,.468,.144):V(.375,.462,.581);metal=.67;}
    if(m==4){base=V(.008,.012,.018);metal=.038;}
    if(m==5)return tone*(1.32+.51*a.lock)+V(.13,.13,.12);
    if(m==6){base=marks[GUARD];metal=.24;}
    if(m==7){base=V(.003,.006,.014);metal=.105;}
    if(m==8)return V(1.45);
    if(m==9){base=V(.069,.078,.101)*smoothstep(.06,.81,sin(134.*p.y));metal=.026;}
    if(m==10)return tone*(.35+.59*a.lock);
    if(m==11){base=V(.085,.101,.14);metal=.44;}
    if(m==12){
#ifdef MOTORS
        p.y+=1.39*(1.-smoothstep(.073,.57,a.deploy));
        V b=badgeLocal(frameLocal(p,a),a);
#else
        V b=frameLocal(p,a)-V(0.,-1.406,.762);
        b.yz=turn(b.yz,-.103);
#endif
        float d=emblem(b.xy);
        base=V(.008,.014,.027);metal=.06;
#ifdef MOTORS
        // The mark illuminates from the base of the arch as the latch seats.
        float start=.902+.118*b.y;
        float power=smoothstep(start,start+.045,a.deploy);
        if(d<.001) return (.94+tone*.33)*power+V(.026);
        base+=power*tone*exp(-abs(d)*32.)*(.18+.2*a.lock);
#else
        if(d<.001) return V(.94,1.,1.)+tone*.33;
        base+=tone*exp(-abs(d)*32.)*(.18+.2*a.lock);
#endif
    }
#ifdef MOTORS
    if (m==3 || m==11) spec+=.38*V(.94,.84,.68)*bell(r.x,-.223,.05);
    if (m==1 || m==6) {
        float stripe=bell(r.y,.939,.052)+.67*bell(r.x,-.755,.031);
        spec+=V(.46,.58,.71)*stripe;
    }
    if (m==4) base*=.47;
#endif
    V c=(base*lighting+metal*spec*(.61+.39*diffuse))*(.84+.14*detail+.092*grain)*ao*ao;
    c+=fres*(V(.11,.165,.25)+tone*.38)*(.59+.41*n.y);
    c+=tone*pow(edge,4.)*.92+hot*.46;
    c+=V(.711,.849,1.)*pow(saturate(dot(n,normalize(V(-.44,.881,-.359)))),9.);
    c*=.44+.56*smoothstep(-2.11,-1.27,p.y);
    return c;
}
V hangar(P uv,Movement a){
    float rim=exp(-6.*dot(uv-P(.16,.195),uv-P(.16,.195)));
    V bg=V(.003,.006,.014)+(.008+tone*.079)*rim;
    P b=uv-P(.024,.027);
    float dist=length(b);
    float arc=bell(dist,.419,.0028)*.042+bell(dist,.455,.006)*.027;
    arc*=.16+.84*smoothstep(-.2,.8,cos(atan2(b.y,b.x)*7.+a.time*.11));
    bg+=tone*arc;
    bg+=tone*bell(abs(uv.x),.415,.008)*.069;
    return bg;
}
// A curved shield is projected ahead of the near shoulder. Incoming fragments
// reflect back into the left half-space after contact at 1.60 s.
float cellEdge(P p){
    P scale=P(1.,1.73205);
    P a=(fract(p/scale+.5)-.5)*scale;
    P b=(fract(p/scale)-.5)*scale;
    P g=abs(dot(a,a)<dot(b,b)?a:b);
    return .5-max(dot(g,P(.5,.866025)),g.x);
}
float streak(P p,P start,P end){
    P delta=end-start;
    return length(p-start-delta*saturate(dot(p-start,delta)/max(.000001,dot(delta,delta))));
}
V defend(V c,P uv,Movement a){
    float t=a.time, age=t-1.6;
    if(uv.x>-.048 || t<.58 || t>3.5) return c;
    V behind=c;
    float open=smoothstep(.665,1.407,t)*(1.-smoothstep(2.58,3.36,t));
    float strike=bell(age,0.,.043);
    P p=uv-P(-.237,-.064);
    V red=V(1.,.041,.007);
    V shield=mix(tone,V(.52,.92,1.),.30);
    float radius=length(p*P(2.65,1.));
    float w=p.x-.46*sq(p.y);
    float shape=max(abs(w)-.043,abs(p.y)+.93*abs(w)-.37*open);
    float scan=bell(p.y,.39*open,.018)+bell(p.y,-.39*open,.016);
    if(shape<0.){
        float cells=1.-smoothstep(.0,.052,cellEdge(P(w*2.08,p.y)/.044));
        float ripples=age<0.?0.:bell(radius,age*.93,.026)*exp(-age*3.);
        c*=V(.27,.32,.375);
        c+=shield*(.062+.19*cells+.45*scan+.77*ripples+.47*strike);
        c+=shield*.222*exp(-abs(w+.037)*100.);
    }
    c+=shield*open*exp(-abs(shape)*246.)*1.28;
    c+=shield*open*exp(-abs(shape)*72.)*.219;
    // Two polarized ribs reinforce the edges.
    c+=shield*open*bell(abs(w),.052,.0015)*(1.-smoothstep(.236,.31,abs(p.y)/max(.01,open)))*.84;
    P impact=P(-.043,0.);
    if(age<.06){
        float x=-.102+min(0.,age)*.301;
        P v=p-P(x,0.);
        float wake=exp(min(.0,v.x*8.))*(1.-smoothstep(-.012,.008,v.x));
        c+=red*(bell(v.y,0.,.018)*.56+bell(v.y,.026,.0013)+bell(v.y,-.026,.0013))*wake;
        c+=red*.26*exp(-length(v)*14.);
        // A sealed envelope, seen edge-on as it approaches the curved barrier.
        v=turn(v,.23-.29*smoothstep(-.91,.0,age));
        v.x-=.17*v.y;
        float rim=max(abs(v.x)-.053,abs(v.y)-.034);
        if(rim<.003) {
            float flap=streak(P(abs(v.x),v.y),P(.0,-.005),P(.051,.032));
            c=red*(.48+.18*v.y/.034)+V(1.,.78,.67)*max(1.-smoothstep(.001,.003,abs(rim)),1.-smoothstep(.001,.003,flap));
        }
    }
    P delta=p-impact;
    if(age>=.0 && age<1.12 && delta.x<0.){
        for(int n=0;n<26;n++){
            float key=float(n+1);
            float angle=hash(P(key,3.0))*2.97-1.485;
            P velocity=P(-cos(angle),sin(angle))*(.136+.41*hash(P(key,4.73)));
            P pos=velocity*age+P(0.,-.25*age*age);
            float tail=streak(delta,pos,pos-velocity*.046);
            float ttl=(1.-smoothstep(.044,.28+.78*hash(P(key,77.)),age));
            c+=ttl*(V(1.,.428,.104)*bell(tail,0.,.0022)+red*.422*bell(tail,0.,.006));
        }
        c+=red*bell(length(delta),age*.47,.0046)*exp(-age*5.);
    }
    c+=(V(1.,.621,.297)+shield*.47)*strike*(2.9*exp(-length(delta)*14.)+bell(delta.y,0.,.004));
    return mix(c,behind,smoothstep(-.157,-.051,uv.x));
}
#ifndef MOTORS
kernel void shoot(device uchar4 *dst [[buffer(0)]],constant Q &cfg [[buffer(1)]],uint2 id [[thread_position_in_grid]]){
    P uv=(P(id)+.5-cfg.xy*.5)/cfg.y; uv.y=-uv.y;
    // The audition uses a four-second loop. For the demo, leave the left half
    // clear for the existing title and time the intercept to the opening line.
#ifdef ARCUS_FILM
    uv.x-=.384;
    uv*=1.156;
    Movement a=movement(cfg.z<6.?cfg.z-2.12:cfg.z+1.);
#else
    Movement a=movement(cfg.z);
#endif
    float z=7.13-.148*a.lock;
    V ro=V(.0,-.461,z);
    P aim=uv-P(.098*a.lock,0.);
    V ray=normalize(V(aim,-1.867));
    V c=hangar(uv,a);
#ifdef ARCUS_FILM
    if(uv.x<-.49){
        dst[id.y*uint(cfg.x)+id.x]=packPixel(mix(V(.0021,.0033,.0066),c,smoothstep(-.71,-.49,uv.x)),P(id));
        return;
    }
#endif
    float d=z-1.403;
    for(int i=0;i<87;i++){
        V p=ro+d*ray;
        P h=mapGuard(p,a);
        if(h.x<.00106){c=finish(p,ray,int(h.y),a);break;}
        d+=h.x*.625;
        if(d>z+1.81)break;
    }
    c=defend(c,uv,a);
#ifdef ARCUS_FILM
    c=mix(hangar(uv,a),c,smoothstep(-.49,-.36,uv.x));
#endif
    dst[id.y*uint(cfg.x)+id.x]=packPixel(c,P(id));
}
#endif
