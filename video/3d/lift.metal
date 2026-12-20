// The two lift platforms share a bearing axis. Folding p.x mirrors the
// outboard rotors, so a single shaft phase drives counter-rotating fans.
P liftRotor(V p, float t) {
    float r=length(p.xy);
    P h=P(disc(P(r,p.z),.148,.122,.036),11.);
    h=nearer(h,disc(P(r,p.z-.119),.093,.025,.013),3.);
    h=nearer(h,disc(P(r,p.z-.144),.058,.009,.005),5.);
    float phase=atan2(p.y,p.x)-t;
    float stepAngle=.57119866; // Eleven blades
    V blade=p;
    blade.xy=turn(p.xy,-t-stepAngle*round(phase/stepAngle));
    blade.y+=.125*(blade.x-.25);
    blade.yz=turn(blade.yz,-.47);
    h=nearer(h,bevel(blade-V(.314,0.,0.),V(.185,.061,.021),.017),11.);
    return nearer(h,bevel(blade-V(.467,.0,.017),V(.016,.046,.009),.008),3.);
}

#if GUARD == 4
P liftRig(V p, float k, float t) {
    V b=V(abs(p.x),p.y,p.z);
    float sweep=smoothstep(.02,.79,k);
    float fold=smoothstep(.24,.96,k);
    float seat=smoothstep(.62,1.,k);

    // The ducts pitch forward on a pair of telescoping trunnions.
    V axis=mix(V(1.416,-1.033,.038),V(1.432,-.997,.133),sweep);
    axis.y+=.284*sin(3.141593*sweep);
    V hub=b-axis;
    hub.yz=turn(hub.yz,1.343*(1.-sweep)+.129*seat);
    P h=P(bevel(b-axis+V(.689,.0,.135),V(.371,.118,.203),.08),11.);
    h=nearer(h,bevel(b-axis+V(.678,-.055,.083),V(.324,.096,.228),.052),6.);
    float r=length(hub.xy);
    h=nearer(h,max(disc(P(r,hub.z),.721,.173,.053),.506-r),1.);
    h=nearer(h,ringZ(hub-V(0.,0.,.165),.557,.032,.021),3.);
    h=nearer(h,ringZ(hub-V(0.,0.,.192),.566,.014,.012),5.);
    h=nearer(h,ringZ(hub,.711,.019,.048),10.);
    // Cast mounting shoes and lug bolts spaced around the rim.
    V lug=hub;
    lug.xy=turn(lug.xy,-.78539816*round(atan2(lug.y,lug.x)/.78539816));
    lug-=V(.65,.0,.0);
    h=nearer(h,bevel(lug,V(.109,.088,.204),.035),2.);
    h=nearer(h,disc(P(length(lug.xy),lug.z-.203),.044,.015,.008),3.);
    h=nearer(h,disc(P(length(lug.xy),lug.z-.215),.023,.009,.004),4.);
    P fan=liftRotor(hub,t*4.9+2.17*sweep);
    if(fan.x<h.x) h=fan;

    // The camera pod retracts beneath the forward decks, well behind the badge.
    V lens=p-mix(V(0.,-1.107,1.353),V(0.,-1.535,-.06),fold);
    lens.yz=turn(lens.yz,.18*(1.-fold)+.83*fold);
    r=length(lens.xy);
    h=nearer(h,disc(P(r,lens.z),.366,.262,.064),2.);
    h=nearer(h,disc(P(r,lens.z-.251),.304,.066,.02),3.);
    h=nearer(h,disc(P(r,lens.z-.304),.256,.046,.021),7.);
    h=nearer(h,ringZ(lens-V(0.,0.,.349),.208,.017,.014),5.);
    h=nearer(h,disc(P(r,lens.z-.35),.111,.013,.009),10.);
    h=nearer(h,length(lens-V(.079*sin(3.92*t),.0,.367))-.029,8.);

    // The nose splits and rolls down, exposing the black service panels.
    V shell=b-mix(V(.317,-1.075,.374),V(.774,-1.461,.322),sweep);
    shell.yz=turn(shell.yz,-1.36*fold);
    shell.xy=turn(shell.xy,.135*seat);
    h=nearer(h,bevel(shell,V(.315,.274,.926),.147),1.);
    h=nearer(h,bevel(shell-V(.064,.255,-.01),V(.191,.078,.63),.051),11.);
    h=nearer(h,bevel(shell-V(.06,.333,-.14),V(.133,.012,.384),.011),9.);
    h=nearer(h,bevel(shell-V(.053,.333,.396),V(.121,.015,.035),.013),5.);
    h=nearer(h,bevel(shell-V(.155,.051,.886),V(.113,.054,.064),.025),10.);
    V spine=b-mix(V(.221,-1.076,-1.018),V(.832,-.04,-.625),fold);
    spine.yz=turn(spine.yz,-1.255*fold);
    spine.xy=turn(spine.xy,.112*fold);
    h=nearer(h,bevel(spine,V(.214,.189,.843),.104),2.);
    h=nearer(h,bevel(spine-V(.0,.176,-.105),V(.146,.059,.731),.049),6.);
    h=nearer(h,bevel(spine-V(.0,.236,-.281),V(.022,.01,.429),.009),5.);
    return h;
}
#else
P liftRig(V p, float k, float t) {
    V b=V(abs(p.x),p.y,p.z);
    float spread=smoothstep(.0,.58,k);
    float pitch=smoothstep(.145,.892,k);
    float lock=smoothstep(.55,.993,k);
    // The outer shrouds pivot around the roots of the wing spars.
    V pivot=mix(V(1.535,-1.123,-.197),V(1.481,-1.073,-.071),spread);
    pivot.y+=.27*sin(3.141593*spread);
    V pod=b-pivot;
    pod.xy=turn(pod.xy,-.122-.418*pitch);
    pod.yz=turn(pod.yz,.214-.671*pitch);
    V casing=pod;
    casing.xy=turn(casing.xy,-.78539816*pitch);
    P h=P(bevel(casing,V(.55,.55,.867),.303),2.);
    V collar=casing;
    collar.z=abs(collar.z)-.532;
    h=nearer(h,bevel(collar,V(.589,.589,.111),.216),3.);
    V strip=V(abs(casing.x),abs(casing.y),casing.z);
    h=nearer(h,bevel(strip-V(.0,.544,.0),V(.262,.068,.736),.057),1.);
    h=nearer(h,bevel(strip-V(.558,.0,.0),V(.074,.262,.761),.061),6.);
    h=nearer(h,bevel(strip-V(.633,.102,.0),V(.009,.021,.47),.008),10.);
    V intake=pod-V(.0,.0,.956);
    float r=length(intake.xy);
    h=nearer(h,max(bevel(casing-V(.0,.0,.918),V(.573,.573,.184),.33),.505-r),1.);
    h=nearer(h,ringZ(intake-V(.0,.0,.156),.523,.018,.017),5.);
    P fan=liftRotor(intake,t*3.24+pitch*1.334);
    if(fan.x<h.x) h=fan;

    // Twin tail planes swing up behind the head and lock as a tall mantle.
    V tail=b-mix(V(.954,-.548,-1.294),V(1.176,-.035,-.84),pitch);
    tail.yz=turn(tail.yz,-.584-.62*pitch);
    tail.xy=turn(tail.xy,.327+.209*lock);
    h=nearer(h,bevel(tail,V(.091,.413,.841),.088),1.);
    h=nearer(h,bevel(tail-V(.023,.388,-.027),V(.085,.073,.678),.054),6.);
    h=nearer(h,bevel(tail-V(.024,.461,-.167),V(.034,.009,.412),.008),5.);
    V spar=b-mix(V(.876,-1.014,-.627),V(.949,-.96,-.413),pitch);
    spar.xy=turn(spar.xy,-.486*pitch);
    h=nearer(h,bevel(spar,V(.613,.18,.907),.159),11.);
    h=nearer(h,bevel(spar-V(.047,.155,.069),V(.526,.076,.653),.063),1.);

    // The canopy divides down its center seam. Each half hinges into a breastplate.
    V hull=b-mix(V(.34,-1.153,.092),V(.807,-1.466,-.056),spread);
    hull.yz=turn(hull.yz,-1.491*pitch);
    hull.xy=turn(hull.xy,.235*lock);
    V bridge=hull;
    bridge.y+=.215*bridge.z;
    h=nearer(h,bevel(hull,V(.337,.417,1.398),.174),1.);
    h=nearer(h,bevel(bridge-V(.0,.381,.012),V(.326,.207,.808),.14),6.);
    h=nearer(h,bevel(bridge-V(.0,.546,.245),V(.285,.103,.541),.085),7.);
    h=nearer(h,bevel(bridge-V(-.275,.574,.136),V(.032,.094,.652),.032),3.);
    h=nearer(h,bevel(bridge-V(.026,.648,.624),V(.221,.009,.014),.007),10.);
    V bow=hull-V(-.024,.0,1.359-.361*lock);
    bow.yz=turn(bow.yz,-.148);
    h=nearer(h,bevel(bow,V(.301,.29,.645),.172),11.);
    h=nearer(h,bevel(bow-V(.0,.181,.035),V(.286,.139,.607),.112),1.);
    h=nearer(h,bevel(bow-V(.035,.029,.638),V(.171,.024,.018),.016),5.);
    h=nearer(h,bevel(bow-V(.048,-.122,.59),V(.117,.083,.028),.022),9.);
    return h;
}
#endif
