// Split chassis. All transforms below are inverse rigid motions about local hubs.
P groundAxle(P h,V q,float r,float spin){
    float rad=length(q.yz);
    float angle=atan2(q.z,q.y)+spin;
    float tread=smoothstep(.43,.98,cos(angle*32.+abs(q.x)*16.));
    P rim=P(rad,q.x);
    h=nearer(h,disc(rim,r-.015*tread,.187,.052),4.);
    h=nearer(h,disc(rim-P(0.,.17),.742*r,.039,.016),11.);
    h=nearer(h,disc(rim-P(0.,.202),.645*r,.018,.012),2.);
    h=nearer(h,disc(rim-P(0.,.219),.501*r,.009,.007),10.);
    h=nearer(h,disc(rim-P(0.,.228),.452*r,.012,.009),7.);
    P spoke=turn(q.yz,spin-.785398*round(angle/.785398));
    h=nearer(h,bevel(V(spoke,q.x)-V(.364*r,0.,.232),V(.288*r,.026,.018),.012),3.);
    h=nearer(h,disc(rim-P(0.,.241),.23*r,.033,.012),11.);
    return nearer(h,disc(rim-P(0.,.269),.123*r,.01,.006),6.);
}

P groundRig(V p,float k,float t){
    p.x=abs(p.x);
    const bool truck=GUARD==1;
    const float radius=truck?.535:.413;
    const float ride=truck?-1.097:-1.336;
    const float axle=-1.98+radius;
    const float track=1.065;
    const float arch=1.365;
    float split=smoothstep(.0,.48,k), lift=smoothstep(.096,.896,k);
    float rotate=smoothstep(.287,.956,k);
    float fold=smoothstep(.023,.80,k);
    float snap=sin(3.141593*lift);
    float spin=1.61*rotate+.12*sin(t*4.)*(1.-split);
    P h=P(9.,0.);

    // Nose halves clear the badge rails before dropping against the rib cage.
    V hood=p-V(.565+.45*split+.146*snap,mix(ride,-1.354,lift)+.083*snap,1.533-1.511*lift);
    hood.xy=turn(hood.xy,-(truck?.115:.315)*rotate);
    hood.xz=turn(hood.xz,.115*rotate);
    V f=hood;
    f.x+=.565;
    float wheelWell=length(f.yz-P(axle-ride,arch-1.533))-radius-.052;
    float cutout=max(wheelWell,.769-f.x);
    f.z+=(truck?.07:.275)*max(f.x-.511,0.);
    V deck=f;
    deck.y+=(truck?.063:.257)*deck.z;
    float cover=bevel(deck-V(.563,truck?.056:.028,-.049),V(.558,truck?.331:.245,.735),.082);
    h=nearer(h,max(cover,-cutout),1.);
    h=nearer(h,bevel(deck-V(.315,truck?.386:.275,-.124),V(.248,.048,.503),.032),11.);
    h=nearer(h,bevel(deck-V(.535,truck?.437:.325,-.164),V(.018,.005,.391),.004),6.);
    // Stamped outer arch remains with the headlamp assembly.
    V wing=hood-V(.463,axle-ride,-.168);
    float outer=length(wing.yz);
    float trim=max(max(abs(outer-radius-.068)-.058,abs(wing.x)-.223),-.051-wing.y);
    h=nearer(h,trim,truck?2.:1.);
    h=nearer(h,max(trim+.023,.183-wing.x),6.);
    V lip=f-V(.566,truck?-.306:-.224,.598);
    h=nearer(h,bevel(lip,V(.561,truck?.15:.097,.156),.056),2.);
    h=nearer(h,bevel(lip-V(.0,truck?-.094:-.069,.137),V(.564,.021,.041),.014),truck?3.:6.);
#if GUARD == 0
    // Angular low road splitter, twin blade headlamps and side intakes.
    V lamp=f-V(.796,-.008,.642);
    lamp.xy=turn(lamp.xy,-.136);
    h=nearer(h,bevel(lamp,V(.317,.105,.061),.036),7.);
    h=nearer(h,bevel(lamp-V(-.024,.038,.063),V(.263,.018,.012),.009),8.);
    h=nearer(h,bevel(lamp-V(.022,-.026,.063),V(.218,.012,.013),.008),5.);
    h=nearer(h,bevel(f-V(.25,-.081,.636),V(.238,.123,.064),.046),9.);
    h=nearer(h,bevel(f-V(.296,-.196,.732),V(.218,.015,.041),.012),5.);
    h=nearer(h,bevel(f-V(.915,-.218,.737),V(.125,.037,.026),.024),9.);
#else
    // Deep steel grille, reinforced towing bumper, rectangular running lights.
    h=nearer(h,bevel(f-V(.317,.041,.666),V(.312,.264,.061),.031),3.);
    h=nearer(h,bevel(f-V(.305,.041,.697),V(.304,.213,.052),.021),9.);
    V lamp=f-V(.852,.027,.659);
    h=nearer(h,bevel(lamp,V(.216,.202,.073),.035),6.);
    h=nearer(h,bevel(lamp-V(0.,0.,.066),V(.168,.162,.026),.02),7.);
    h=nearer(h,bevel(lamp-V(0.,.04,.092),V(.143,.073,.009),.008),8.);
    h=nearer(h,bevel(lamp-V(0.,-.092,.092),V(.141,.025,.01),.009),5.);
    h=nearer(h,bevel(f-V(.617,-.213,.727),V(.068,.281,.077),.041),11.);
#endif

    // The front hubs travel outboard on extending axles, then rotate forward.
    V hub=p-V(mix(track,1.588,split)+.185*snap,mix(axle,-.802,lift),mix(arch,.286,lift));
    hub.xz=turn(hub.xz,-1.305*rotate);
    h=groundAxle(h,hub,radius,spin);
    h=nearer(h,disc(P(length(hub.yz),hub.x+.232),radius*.672,.162,.037),2.);
    // Cabin doors, roof and rear drivetrain lift as a pair of backpack fins.
    V back=p-V(.56+.517*fold+.23*snap,mix(ride,-.809,fold),mix(-.66,-.927,fold));
    back.xy=turn(back.xy,(truck?.174:.318)*fold);
    back.yz=turn(back.yz,-1.473*fold);
    back+=V(.56,0.,-.66);
    float rearCut=max(length(back.yz-P(axle-ride,-arch))-radius-.045,.768-back.x);
    float side=bevel(back-V(.547,.0,-.682),V(.541,truck?.305:.247,1.54),.104);
    h=nearer(h,max(side,-rearCut),1.);
    V rear=back-V(track,axle-ride,-arch);
    h=groundAxle(h,rear,radius,spin);
    h=nearer(h,bevel(back-V(1.068,.019,-.028),V(.048,truck?.31:.213,.641),.041),truck?6.:1.);
    h=nearer(h,bevel(back-V(1.111,-.179,-.045),V(.032,.043,.667),.024),11.);
    h=nearer(h,bevel(back-V(1.111,.117,-.345),V(.018,.019,.114),.01),3.);
    h=nearer(h,bevel(back-V(.572,.073,-2.181),V(.461,.041,.055),.019),10.);
    // Cooling ribs and the exposed load rails on the underside of the cabin.
    V rail=back-V(.614,truck?-.321:-.265,-.564);
    h=nearer(h,bevel(rail,V(.272,.067,.99),.061),11.);
    h=nearer(h,bevel(rail-V(.0,-.06,-.287),V(.177,.055,.635),.053),9.);
    h=nearer(h,bevel(rail-V(.221,-.068,-.114),V(.018,.009,.737),.008),10.);
    h=nearer(h,bevel(rail-V(-.225,-.068,-.021),V(.018,.009,.827),.008),3.);
    // Faceted canopy with swept front and rear glazing, pillars and roof cap.
    V cab=back;
    cab.x+=cab.y*(truck?.122:.32);
    cab.z+=cab.y*(truck?.247:.731);
    float height=truck?.969:.793;
    V glass=cab-V(.456,(height+.164)*.5,-.165);
    float window=max(bevel(glass,V(.452,(height-.164)*.5,1.215),.088),(-back.z+back.y*.51-1.46)*.89);
    h=nearer(h,window,7.);
    h=nearer(h,bevel(cab-V(.432,height,-.061),V(.428,.055,truck?1.012:.836),.051),1.);
    // Roof channels become a pair of vertically ribbed shoulder vents.
    V vent=cab-V(.438,height+.056,-.508);
    h=nearer(h,bevel(vent,V(.326,.032,.326),.032),11.);
    h=nearer(h,bevel(vent-V(0.,.033,0.),V(.264,.014,.273),.014),2.);
    V fin=vent;
    fin.z-=.086*clamp(round(fin.z/.086),-2.,2.);
    h=nearer(h,bevel(fin-V(.0,.044,.0),V(.251,.019,.016),.011),3.);
    h=nearer(h,bevel(vent-V(0.,.028,.394),V(.235,.015,.021),.011),10.);
    h=nearer(h,bevel(cab-V(.884,.535,.955),V(.043,.306,.064),.027),3.);
    h=nearer(h,bevel(cab-V(.894,.537,-.079),V(.041,.334,.084),.029),2.);
    h=nearer(h,bevel(cab-V(.022,.542,1.046),V(.018,.345,.026),.016),11.);
#if GUARD == 0
    // Rear spoiler becomes the leading edge of the stabilizers.
    h=nearer(h,bevel(back-V(.801,.388,-1.915),V(.045,.244,.133),.031),11.);
    h=nearer(h,bevel(back-V(.579,.632,-1.954),V(.573,.035,.21),.022),6.);
    h=nearer(h,bevel(back-V(1.135,.654,-1.952),V(.026,.114,.244),.017),1.);
#else
    h=nearer(h,bevel(back-V(.493,.519,-1.691),V(.488,.278,.421),.081),6.);
    h=nearer(h,bevel(back-V(.504,.794,-1.855),V(.361,.035,.124),.031),2.);
    h=nearer(h,bevel(back-V(.504,.826,-1.855),V(.294,.013,.037),.012),10.);
    h=nearer(h,bevel(back-V(.442,1.051,.398),V(.44,.06,.083),.031),2.);
    h=nearer(h,bevel(back-V(.469,1.056,.485),V(.386,.028,.009),.008),5.);
    h=nearer(h,disc(P(length(back.xz-P(1.041,-.979)),back.y-.782),.081,.501,.023),11.);
#endif
    h.x*=.81;
    return h;
}
