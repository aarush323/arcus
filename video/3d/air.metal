// A half-airframe in the symmetry plane. Wing vertices run anticlockwise in xz.
float airEdge(P p, P a, P b) {
    P axis=b-a;
    return dot(p-a,normalize(P(axis.y,-axis.x)));
}
P airFoil(V p,P a,P b,P c,P d,float thick,float coat) {
    float front=airEdge(p.xz,c,d);
    float back=airEdge(p.xz,a,b);
    float edge=max(max(front,back),max(airEdge(p.xz,b,c),airEdge(p.xz,d,a)));
    float top=abs(p.y)-thick;
    float skin=max(max(edge,top),.707107*(edge+top+thick*.86));
    float stripe=front>-.042?3.:front>-.148?6.:back>-.057?11.:coat;
    if(abs(front+.179)<.009 || abs(back+.099)<.009) stripe=2.;
    return P(skin,stripe);
}

P airRig(V p,float k,float t) {
    p.x=abs(p.x);
    p.y+=1.096-.041*cos(t*3.12)*(1.-k);
    float open=smoothstep(.0,.69,k);
    float swing=smoothstep(.09,.87,k);
    float fold=smoothstep(.16,.91,k);
    float seat=smoothstep(.46,1.,k);

    // The spars first clear the fuselage, then rotate up as a single wing box.
    V w=p-mix(V(.283,0.,-.44),V(.708,.039,-.458),open);
    w.yz=turn(w.yz,-.158*swing);
#if GUARD == 2
    w.xy=turn(w.xy,-1.073*swing);
    P h=airFoil(w,P(0.,-.52),P(2.054,-1.167),P(1.968,-.767),P(.0,1.265),.071,1.);
    h=nearer(h,airFoil(w-V(0.,.023,0.),P(.215,-.454),P(1.56,-.899),P(1.46,-.382),P(.215,.866),.062,1.).x,1.);
    V spar=w-V(1.977,.004,-.954);
    h=nearer(h,bevel(spar,V(.054,.085,.365),.042),6.);
    h=nearer(h,bevel(spar-V(0.,0.,.36),V(.041,.052,.039),.024),5.);
#else
    w.xy=turn(w.xy,-.929*swing);
    P h=airFoil(w,P(.0,-1.227),P(1.913,-1.358),P(2.115,-.781),P(0.,1.793),.113,1.);
    V tip=w-V(1.575,.0,-.541);
    tip.xy=turn(tip.xy,-.4-.446*swing);
    P blade=airFoil(tip,P(-.347,-.49),P(.799,-1.189),P(.361,.162),P(-.29,.78),.072,2.);
    if(blade.x<h.x) h=blade;
    V wing=w;
    wing.xz=turn(wing.xz,.872);
    h=nearer(h,bevel(wing-V(.0,.109,1.024),V(1.062,.024,.04),.016),3.);
#endif
    // Each nose half swings up behind the shoulder into a recessed dorsal rail.
    V nose=p-mix(V(0.,0.,.765),V(.933,.145,-.315),swing);
    nose.xy=turn(nose.xy,.289*fold);
    nose.yz=turn(nose.yz,1.516*fold);
    float width=nose.x+.231*nose.z-.421;
    float depth=abs(nose.y+.046*nose.z)+.113*nose.z-.222;
    float hull=max(-.003-nose.x,max(max(width,depth),.7071*(width+depth+.075)));
    hull=max(hull,max(nose.z-1.73,-.018-nose.z));
    float paint=nose.z>1.28?11.:width>-.063?6.:nose.x<.026?3.:1.;
    h=nearer(h,.92*hull,paint);
    V light=nose-V(.153,.118,.606);
    light.y+=.159*light.z;
    light.x+=.169*light.z;
    h=nearer(h,bevel(light,V(.027,.024,.323),.018),5.);

    // Split the glass canopy along its spine. Both sides become breast plates.
    V cab=p-mix(V(0.,0.,-.014),V(.539,-.323,.395),fold);
    cab.xy=turn(cab.xy,.306*seat);
    cab.yz=turn(cab.yz,-1.465*fold);
    h=nearer(h,bevel(cab,V(.418,.231,.791),.094),1.);
    V glass=cab-V(0.,.202,.007);
    glass.y+=.279*abs(glass.z);
    glass.x+=.197*max(0.,glass.z);
    h=nearer(h,.81*bevel(glass,V(.335,.288,.686),.126),7.);
    h=nearer(h,.81*bevel(glass,V(.024,.298,.683),.022),3.);
    h=nearer(h,.81*bevel(glass-V(0.,0.,-.167),V(.342,.303,.029),.026),11.);
    h=nearer(h,bevel(cab-V(.391,.17,.0),V(.041,.085,.664),.036),6.);
    h=nearer(h,bevel(cab-V(.398,.25,-.01),V(.019,.017,.422),.012),10.);

    // Fan housings pull apart along the load beams. The transverse shafts stay
    // connected while the intake lips turn to cover the arm pivots.
    V pod=p-mix(V(.694,-.021,.005),V(1.383,-.025,-.064),open);
    pod.y-=.241*sin(open*3.14159265);
    pod.xy=turn(pod.xy,-.365*seat);
    pod.xz=turn(pod.xz,.275*seat);
    h=nearer(h,bevel(pod,V(.378,.33,.749),.128),1.);
    h=nearer(h,bevel(pod-V(0.,.307,-.014),V(.197,.083,.535),.062),6.);
    h=nearer(h,bevel(pod-V(0.,.379,.006),V(.142,.019,.368),.018),9.);
    V intake=pod-V(.0,.0,.636);
#if GUARD == 2
    P radius=P(length(intake.xy),intake.z);
    h=nearer(h,disc(radius,.391,.201,.067),1.);
    h=nearer(h,ringZ(intake-V(.0,.0,.205),.32,.031,.039),3.);
    h=nearer(h,ringZ(intake-V(.0,.0,.216),.267,.016,.023),5.);
    h=nearer(h,disc(radius-P(0.,.217),.249,.027,.013),2.);
    float vane=abs(sin(8.*atan2(intake.y,intake.x)+radius.x*7.+t*7.));
    h=nearer(h,max(disc(radius-P(0.,.244),.222,.021,.011),.014*(vane-.36)),11.);
    h=nearer(h,disc(radius-P(0.,.249),.098,.052,.026),3.);
    h=nearer(h,disc(radius-P(0.,.301),.053,.006,.004),10.);
#else
    intake.x-=.41*intake.y;
    intake.z+=.327*intake.x;
    h=nearer(h,.75*bevel(intake,V(.422,.277,.255),.058),1.);
    h=nearer(h,.75*bevel(intake-V(0.,0.,.254),V(.329,.204,.025),.021),3.);
    h=nearer(h,.75*bevel(intake-V(0.,0.,.276),V(.309,.181,.027),.024),9.);
    V vane=intake-V(0.,0.,.299);
    vane.y=abs(vane.y)-.093;
    h=nearer(h,.75*bevel(vane,V(.294,.018,.017),.012),5.);
#endif
    // Exhaust sections roll down into outer biceps. Tail fins ride the rear hinge.
    V rear=p-mix(V(.65,.003,-.719),V(1.382,-.104,-.284),swing);
    rear.xy=turn(rear.xy,-.143*seat);
    rear.yz=turn(rear.yz,1.426*fold);
    V thruster=rear+V(0.,0.,.603);
    h=nearer(h,bevel(thruster,V(.363,.326,.658),.1),11.);
    h=nearer(h,bevel(thruster-V(.05,.073,.034),V(.351,.277,.429),.112),1.);
    h=nearer(h,disc(P(length(thruster.xy),thruster.z+.689),.313,.161,.027),2.);
    h=nearer(h,ringZ(thruster+V(0.,0.,.855),.218,.023,.02),5.);
    h=nearer(h,bevel(thruster-V(.403,.069,.024),V(.019,.061,.25),.014),6.);
    V fin=p-mix(V(.724,.188,-1.565),V(1.17,.188,-.421),open);
    fin.xy=turn(fin.xy,.313+.568*seat);
    fin.z+=.618*fin.y;
    fin.z+=.211*abs(fin.y);
    h=nearer(h,.69*bevel(fin,V(.046,.676,.322),.044),1.);
    h=nearer(h,.69*bevel(fin-V(.002,.558,.0),V(.056,.056,.29),.029),6.);
    return h;
}
