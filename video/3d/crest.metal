// Four counter-clockwise edges create a stamped plate. The sloped face and
// narrow bevel catch the key light along each edge of the overlapping armor.
inline float crestEdge(P p, P a, P b) {
    P v = b-a;
    return dot(p-a,normalize(P(v.y,-v.x)));
}
inline float crestPlate(V p, P a, P b, P c, P d, float depth, float lip) {
    float side=max(max(crestEdge(p.xy,a,b),crestEdge(p.xy,b,c)),
                   max(crestEdge(p.xy,c,d),crestEdge(p.xy,d,a)));
    float front=max(p.z,-depth-p.z);
    return .79*max(max(side,front),.707107*(side+front+lip));
}
P crestHead(V p,float engage,float t) {
    p.x=abs(p.x);
    float x=p.x, y=p.y;
    P h=P(bevel(p-V(0.,.025,-.101),V(.505,.551,.43),.198),2.);
    h=nearer(h,bevel(p-V(0.,-.371,.022),V(.358,.245,.333),.116),4.);
    V q=p;
#if GUARD == 2
    // Kestrel. A raked crown, two swept flight vanes and a wedge-shaped keel.
    V dome=p-V(0.,.321,-.085);
    dome.z+=.27*dome.y;
    h=nearer(h,.88*bevel(dome,V(.525,.317,.478),.188),1.);
    q.z=p.z-.496+.31*x;
    h=nearer(h,crestPlate(q,P(-.03,-.212),P(.526,-.014),P(.513,.244),P(-.028,.179),.32,.011),7.);
    // Slotted optics contract when the guard locks.
    q.z-=.017;
    float slit=.026*engage;
    h=nearer(h,crestPlate(q,P(.087,-.075),P(.491,.095),P(.475,.169-slit),P(.126,.002-slit),.042,.007),5.);
    q.z-=.009;
    h=nearer(h,crestPlate(q,P(.146,-.038),P(.253,.009),P(.248,.025),P(.15,-.018),.031,.003),8.);
    q.z=p.z-.58+.289*x+.225*y;
    float latch=.026*(1.-engage);
    q.y-=latch;
    h=nearer(h,crestPlate(q,P(-.03,-.013),P(.551,.183),P(.426,.492),P(-.028,.628),.251,.039),1.);
    q.z-=.012;
    h=nearer(h,crestPlate(q,P(.018,.023),P(.055,.081),P(.156,.559),P(.062,.591),.052,.012),11.);
    q.z-=.006;
    h=nearer(h,crestPlate(q,P(.348,.171),P(.531,.209),P(.514,.248),P(.328,.222),.04,.007),6.);
    // Two lower temple plates stack behind the faceted central mask.
    q=p;
    q.z-=.502-.348*x+.105*y;
    h=nearer(h,crestPlate(q,P(.126,-.592),P(.46,-.349),P(.532,.027),P(.096,-.157),.321,.027),1.);
    q.z-=.017;
    h=nearer(h,crestPlate(q,P(.157,-.526),P(.411,-.345),P(.421,-.281),P(.141,-.43),.046,.008),9.);
    q.z-=.011;
    h=nearer(h,crestPlate(q,P(.404,-.25),P(.458,-.179),P(.465,-.12),P(.409,-.192),.052,.007),10.);
    q.z=p.z-.655+.747*x-.328*min(y+.17,0.);
    h=nearer(h,crestPlate(q,P(-.025,-.647),P(.167,-.415),P(.104,-.12),P(-.017,.048),.263,.029),11.);
    q.z-=.021;
    h=nearer(h,crestPlate(q,P(-.014,-.48),P(.121,-.312),P(.072,-.095),P(-.014,.026),.044,.013),1.);
    // Recessed ear hinge.
    P wheel=P(length(p.yz-P(.062,-.119)),x);
    h=nearer(h,disc(wheel-P(0.,.527),.216,.069,.022),11.);
    h=nearer(h,disc(wheel-P(0.,.594),.165,.014,.01),4.);
    h=nearer(h,disc(wheel-P(0.,.606),.121,.013,.008),5.);
    h=nearer(h,disc(wheel-P(0.,.62),.1,.012,.006),11.);
    q=p;
    q.xy=turn(q.xy-P(.52,.127),.113*engage)+P(.52,.127);
    q.z+=.97*(q.y-.206)-.017;
    h=nearer(h,crestPlate(q,P(.455,.113),P(.617,.121),P(.924,.77),P(.769,.638),.149,.018),1.);
    q.z-=.012;
    h=nearer(h,crestPlate(q,P(.534,.17),P(.576,.178),P(.82,.598),P(.777,.556),.033,.005),6.);
    q.z+=.126;
    h=nearer(h,crestPlate(q,P(.42,.055),P(.597,.037),P(.926,.363),P(.607,.228),.131,.015),11.);
#else
    // Ronin. Segmented kabuto, rising gold crest and articulated neck lames.
    V shell=p-V(0.,.264,-.091);
    shell.x*=1.+.277*shell.y;
    h=nearer(h,.88*bevel(shell,V(.589,.396,.514),.222),1.);
    h=nearer(h,bevel(p-V(0.,.553,-.096),V(.078,.145,.458),.069),11.);
    // Outer guards flare under load. Inset gold hems follow their hinges.
    for(int j=0;j<3;j++){
        float k=float(j);
        q=p;
        q.xy-=P(.467+.06*k+.036*k*engage,.074-.192*k);
        q.z+=.238*x-.353+.055*k;
        h=nearer(h,crestPlate(q,P(-.068,-.236),P(.219,-.287),P(.131,.079),P(-.057,.127),.707,.03),1.);
        q.z-=.012;
        h=nearer(h,crestPlate(q,P(-.056,-.211),P(.192,-.252),P(.185,-.223),P(-.059,-.183),.049,.007),3.);
    }
    q=p;
    q.z-=.472-.256*x;
    h=nearer(h,crestPlate(q,P(-.016,-.216),P(.479,-.058),P(.553,.18),P(-.026,.112),.24,.011),7.);
    q.z-=.015;
    float slit=.032*engage;
    h=nearer(h,crestPlate(q,P(.043,-.064),P(.337,.018),P(.464,.118-slit),P(.083,.031-slit),.04,.007),5.);
    q.z=p.z-.581+.286*x+.164*y;
    q.y-=.034*(1.-engage);
    h=nearer(h,crestPlate(q,P(-.027,-.021),P(.675,.143),P(.562,.275),P(-.039,.291),.283,.022),1.);
    q.z-=.009;
    h=nearer(h,crestPlate(q,P(-.011,.006),P(.649,.164),P(.61,.181),P(-.014,.034),.034,.004),3.);
    q=p;
    q.z-=.562-.389*x+.082*y;
    h=nearer(h,crestPlate(q,P(.169,-.533),P(.451,-.317),P(.473,.007),P(.029,-.161),.249,.032),11.);
    q.z-=.018;
    h=nearer(h,crestPlate(q,P(.278,-.337),P(.43,-.184),P(.458,-.033),P(.168,-.181),.054,.012),1.);
    q.z=p.z-.571+.541*x-.262*min(y+.272,0.);
    h=nearer(h,crestPlate(q,P(-.021,-.64),P(.267,-.529),P(.214,-.201),P(-.024,-.076),.296,.017),1.);
    q.z-=.017;
    h=nearer(h,crestPlate(q,P(.045,-.515),P(.217,-.45),P(.195,-.269),P(.05,-.202),.052,.012),9.);
    q.z-=.016;
    h=nearer(h,crestPlate(q,P(-.023,-.42),P(.124,-.218),P(.073,-.037),P(-.013,.003),.175,.013),11.);
    // Two-plane swept blade with an incised spine.
    q=p;
    q.z-=.612-.287*x-.097*y;
    h=nearer(h,crestPlate(q,P(-.028,.164),P(.506,.334),P(.553,.583),P(-.011,.326),.143,.021),3.);
    h=nearer(h,crestPlate(q,P(.479,.322),P(.73,.592),P(.884,1.012),P(.48,.501),.143,.019),3.);
    q.z-=.012;
    h=nearer(h,crestPlate(q,P(.121,.261),P(.507,.421),P(.529,.486),P(.119,.292),.046,.005),11.);
    q.z-=.031;
    h=nearer(h,crestPlate(q,P(-.025,.103),P(.132,.235),P(.094,.384),P(-.021,.446),.118,.022),1.);
    q.z-=.018;
    h=nearer(h,crestPlate(q,P(-.016,.174),P(.038,.24),P(.031,.342),P(-.019,.374),.041,.009),5.);
#endif
    return h;
}
