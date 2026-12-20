// A low three-quarter camera tracks the chassis, then rises with the carrier.
// The comparison clips end after five seconds. The film holds the opening for
// six seconds, then renders a separate five-second sign-off from the same rig.
P groundRig(V p,float k,float t);
P airRig(V p,float k,float t);
P liftRig(V p,float k,float t);

Movement motorPose(float t){
    Movement a=movement(t-1.8);
    a.deploy=smoothstep(.64,2.24,t);
    float raise=smoothstep(.96,2.08,t);
    float settle=bell(t,2.15,.097);
    a.head+=V(0.,-2.96*(1.-raise)+.072*settle,-.39*(1.-raise));
    a.pitch+=.75*(1.-raise)-.105*settle;
    a.yaw+=.16*bell(t,2.02,.37);
#ifdef ARCUS_FILM
    if(t>=6.){
        // Turn toward the viewer on "Arcus" and nod with the last two lines.
        float u=t-6.;
        float focus=smoothstep(.12,1.24,u);
        float nod=.103*bell(u,2.16,.253)+.126*bell(u,3.81,.293);
        a.lock=.28+.43*focus+.22*bell(u,3.94,.54);
        a.shoulders=a.lock;
        a.yaw=mix(-.689,-.105,focus)+.054*sin(2.17*u);
        a.pitch=.019+.159*(1.-focus)+nod;
        a.lean=.036*sin(2.62*u)-.032;
        a.head.y-=.35*nod;
    }
#endif
    return a;
}

// Hydraulic spine, steel collar, articulated arms and the Arcus vault door.
P carrier(V p,Movement a){
    float k=a.deploy;
    float tuck=1.-smoothstep(.09,.87,k);
    V b=frameLocal(p,a);
    b.x=abs(b.x);
    V center=b+V(0.,1.524,.025);
    center.yz=turn(center.yz,-1.54*tuck);
    P d=P(bevel(center,V(.671,.741,.44),.151),2.);
    V neck=b-V(0.,-.782-.54*tuck,.0);
    P rod=P(length(neck.xz),neck.y);
    d=nearer(d,disc(rod,.323,.456-.286*tuck,.035),9.);
    d=nearer(d,disc(rod,.399,.068,.021),3.);
    d=nearer(d,disc(rod-P(0.,.074),.378,.022,.012),10.);
    V lock=b-V(.538,-.989-.832*tuck,.302);
    lock.xy=turn(lock.xy,-.469);
    d=nearer(d,bevel(lock,V(.135,.364,.145),.054),2.);
    d=nearer(d,bevel(lock-V(0.,.162,.121),V(.101,.124,.043),.038),11.);
    d=nearer(d,bevel(lock-V(0.,.177,.164),V(.053,.063,.014),.009),10.);
    V strut=b-V(.397,-.765-.65*tuck,.171);
    strut.xy=turn(strut.xy,-.27);
    d=nearer(d,disc(P(length(strut.xz),strut.y),.085,.304,.013),11.);
    d=nearer(d,disc(P(length(strut.xz),strut.y+.093),.107,.141,.017),1.);

    V arm=b-V(1.46-.884*tuck,-1.847+.512*tuck,-.07);
#if GUARD == 4
    // Recess the upper arm behind the rotor at both limits of the tilt.
    arm.z+=.517*(1.-tuck);
    arm.y+=.081*(1.-tuck);
#endif
    arm.xy=turn(arm.xy,.145+.204*a.shoulders);
    d=nearer(d,cap(arm,V(0.,.64,0.),V(0.,-.443,0.),.319),2.);
    d=nearer(d,bevel(arm,V(.373,.331,.358),.097),1.);
    d=nearer(d,bevel(arm-V(0.,0.,.362),V(.239,.139,.032),.026),9.);
    d=nearer(d,bevel(arm-V(0.,.227,.345),V(.287,.021,.024),.018),3.);
    V rail=b-V(.811,-1.53,-.009);
    rail.x+=.364*tuck;
    rail.xy=turn(rail.xy,-.256);
    d=nearer(d,bevel(rail,V(.459,.387,.343),.098),11.);
    d=nearer(d,bevel(rail-V(.02,-.12,.36),V(.381,.163,.102),.037),9.);
    d=nearer(d,bevel(rail-V(.02,-.214,.46),V(.326,.024,.019),.019),3.);
    d=nearer(d,bevel(rail-V(.02,-.038,.46),V(.312,.019,.016),.015),10.);

    V lower=b-V(.0,-1.964,.448);
    lower.y-=.162*b.x;
    lower.z+=.177*b.x;
    d=nearer(d,bevel(lower,V(.857,.217,.183),.093),11.);
    d=nearer(d,bevel(lower-V(.52,.0,.19),V(.26,.105,.016),.016),2.);
    d=nearer(d,bevel(lower-V(.52,.0,.206),V(.202,.016,.014),.011),5.);

    // The reinforced engine cradle and sliding lower torsion plates.
    V abdomen=b+V(0.,2.384,.0);
    abdomen.z+=.209*abdomen.x;
    d=nearer(d,bevel(abdomen,V(.734,.644,.478),.173),9.);
    V rib=abdomen-V(.443,.045,.491);
    rib.y-=.313*rib.x;
    d=nearer(d,bevel(rib,V(.433,.182,.193),.074),1.);
    d=nearer(d,bevel(rib-V(0.,.04,.185),V(.303,.024,.021),.014),11.);
    d=nearer(d,bevel(rib-V(0.,-.045,.185),V(.257,.018,.015),.013),6.);
    V vambrace=arm+V(.0,.58,.0);
    d=nearer(d,disc(P(length(vambrace.xz),vambrace.y),.333,.455,.064),11.);
    d=nearer(d,bevel(vambrace,V(.389,.232,.391),.122),2.);
    d=nearer(d,bevel(vambrace-V(0.,0.,.371),V(.242,.095,.032),.03),6.);
#ifdef ARCUS_FILM
    // The wider film shot also sees below the cradle. Carry the overlapping
    // ribs and forearm plating past the frame as the shoulder joints turn.
    V waist=abdomen+V(0.,.854,0.);
    d=nearer(d,bevel(waist,V(.757,.614,.392),.084),2.);
    V panel=rib+V(.021,.397,0.);
    d=nearer(d,bevel(panel,V(.424,.177,.167),.071),11.);
    d=nearer(d,bevel(panel-V(.0,.072,.161),V(.274,.027,.026),.017),3.);
    V cuff=arm+V(0.,1.321,0.);
    d=nearer(d,bevel(cuff,V(.363,.505,.35),.117),11.);
    d=nearer(d,bevel(cuff-V(0.,.154,.314),V(.289,.126,.067),.043),1.);
#endif
    // The badge translates straight out along the rails. Its UVs stay fixed.
    V plate=badgeLocal(b,a);
    d=nearer(d,bevel(plate,V(.535,.497,.137),.151),3.);
    d=nearer(d,bevel(plate-V(0.,0.,.06),V(.499,.466,.106),.123),2.);
    d=nearer(d,bevel(plate-V(0.,0.,.114),V(.457,.418,.073),.1),10.);
    d=nearer(d,bevel(plate-V(0.,0.,.161),V(.437,.4,.044),.095),12.);
    V rivet=plate-V(.338,0.,.208);
    rivet.y=abs(rivet.y)-.271;
    d=nearer(d,disc(P(length(rivet.xy),rivet.z),.032,.016,.006),3.);
    d=nearer(d,disc(P(length(rivet.xy),rivet.z-.016),.015,.009,.003),4.);
    return d;
}

P mapGuard(V p,Movement a){
    float t=a.time+1.8;
    float k=a.deploy;
#if GUARD < 2
    P d=groundRig(p,k,t);
#elif GUARD < 4
    P d=airRig(p,k,t);
#else
    P d=liftRig(p,k,t);
#endif
    // Reciprocating lifts inside the fuselage, behind the closing fairings.
    V core=p;
    float up=smoothstep(.073,.57,k);
    core.y+=1.39*(1.-up);
    if(k>.075) {
        P body=carrier(core,a);
        if(body.x<d.x) d=body;
    }
    if(k>.127){
        V q=skull(p,a);
        P h;
#if GUARD < 2
        h=visorHead(q,a.lock,a.time);
#elif GUARD < 4
        h=crestHead(q,a.lock,a.time);
#elif GUARD == 4
        h=opticHead(q,a);
#else
        h=arcusHead(q,a);
#endif
        if(h.x<d.x)d=h;
    }
    return d;
}

V bay(V ray,V ro,P uv,Movement a){
    float t=a.time+1.8;
    V cyan=V(.18,.45,.76);
    V light=mix(cyan,tone,.657);
    float fog=bell(uv.x,.04,.43)*bell(uv.y,.12,.24);
    V bg=V(.0015,.0022,.006)+light*(.009+.117*fog);
    float x=uv.x+.021*cos(t*1.44);
    float l=abs(x)+uv.y*.023;
    float tube=bell(l,.414,.0041)+.48*bell(l,.435,.0025);
    bg+=light*tube*bell(uv.y,.17,.193)*.592;
    bg+=light*(.164*bell(l,.422,.031)+.041*bell(l,.422,.106))*bell(uv.y,.105,.347);
    bg+=V(.405,.538,.732)*bell(uv.y,.356+.31*abs(x),.008)*.17;
    if(ray.y<-.0001){
        float travel=(-1.983-1.77*a.deploy-ro.y)/ray.y;
        V p=ro+ray*travel;
        float fade=1.-smoothstep(3.,9.,length(p.xz));
        float halo=length(p.xz);
        float line=bell(halo,2.841,.021)+.29*bell(halo,2.955,.013);
        V floorColor=V(.014,.021,.031)+light*(.18*line+.036*bell(halo,2.841,.172));
        float panel=abs(fract(p.x/1.5+.5)-.5);
        floorColor+=V(.044,.055,.081)*bell(panel,.486,.005);
        floorColor+=light*.15*bell(abs(p.x),2.45,.37)*(.48+.52*hash(floor(p.xz*99.)));
        floorColor*=.14+.86*smoothstep(.42,1.67,length(p.xz*P(1.,.628)));
        bg=mix(bg,floorColor,fade);
    }
    return bg;
}

kernel void shoot(device uchar4 *dst [[buffer(0)]],constant Q &cfg [[buffer(1)]],uint2 id [[thread_position_in_grid]]){
    P uv=(P(id)+.5-cfg.xy*.5)/cfg.y; uv.y=-uv.y;
    float t=cfg.z;
#ifdef ARCUS_FILM
    // Reserve the left side of the widescreen frame for the brand and copy.
    uv.x-=.38;
    float reveal=smoothstep(-.592,-.367,uv.x);
    V slate=V(.0016,.0031,.0062)+V(.004,.011,.018)*bell(uv.y,.15,.61)*bell(uv.x,-.61,.52);
    if(reveal==0.){
        dst[id.y*uint(cfg.x)+id.x]=packPixel(slate,P(id));
        return;
    }
#endif
    Movement a=motorPose(t);
    float k=a.deploy;
    float push=smoothstep(.82,2.69,t);
    float sweep=smoothstep(-.263,2.91,t);
    float yaw=mix(.747,.074,sweep)+.107*sin(t*1.341+.157);
    float elev=mix(GUARD<2?.328:.482,-.033,push);
    float wide=GUARD<2?10.24:GUARD==3?13.54:GUARD==2?11.41:GUARD==4?9.32:10.51;
    float dist=mix(wide,GUARD>=4?7.96:7.60,push)-.101*a.lock;
    float recoil=bell(t,2.207,.18)*sin(47.*t)*.022+bell(t,3.465,.109)*sin(46.*t)*.032;
    P aim=uv-P(.067*a.lock,recoil*.32);
    V target=V(.0,mix(GUARD<2?-1.146:-1.071,-.538,k),.03);
#ifdef ARCUS_FILM
    if(t<6.){
        // Keep both intakes in view as the shield and the body move apart.
        dist+=1.33*push+.24*a.lock;
        aim.x+=.055*a.lock;
        target.y-=.114*push;
    } else {
        float dolly=smoothstep(-.41,5.14,t-6.);
        yaw=mix(-.24,.055,dolly);
        elev=mix(-.094,.024,dolly);
        dist=mix(9.48,7.48,dolly);
        aim=uv-P(.011,0.);
        target.y=-.538;
    }
#endif
    V offset=V(0.,0.,dist);
    offset.yz=turn(offset.yz,-elev);
    offset.xz=turn(offset.xz,yaw);
    V ro=offset+target;
    V rd=normalize(V(aim,-1.77));
    rd.yz=turn(rd.yz,-elev);
    rd.xz=turn(rd.xz,yaw);
    V c=bay(rd,ro,uv,a);
    float z=dist-3.38;
    for(int i=0;i<105;i++){
        V p=ro+rd*z;
        if(p.y< -1.989-1.77*smoothstep(.37,.847,k))break;
        P hit=mapGuard(p,a);
        if(hit.x<.00145) {
            c=finish(p,rd,int(hit.y),a);
            c+=tone*.3*bell(p.y,-1.136+1.97*fract(1.8*k),.041)*bell(k,.6,.217);
            break;
        }
        z+=hit.x*.588;
        if(z>dist+3.28)break;
    }
#ifdef ARCUS_FILM
    // Route the envelope below the question on the title card.
    c=defend(c,uv+P(.025,.057),a);
#else
    c=defend(c,uv,a);
#endif
    c*=1.-.38*smoothstep(.3,.71,length(uv));
#ifdef ARCUS_FILM
    c=mix(slate,c,reveal);
#endif
    dst[id.y*uint(cfg.x)+id.x]=packPixel(c,P(id));
}
