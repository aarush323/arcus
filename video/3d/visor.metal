// Aegis and Rook share the neck mount, with separate visor mechanisms.
P visorHead(V p, float engage, float t) {
    float x = abs(p.x);
    V q = V(x,p.y,p.z);
#if GUARD == 0
    // Aegis. Sweep the brow, glass and photonic strip around a single ridge.
    P h = P(bevel(p-V(0.,.012,-.055),V(.488,.559,.468),.19),2.);
    V f = q;
    f.z += .235*x+.34*max(0.,x-.315);
    f.y -= .175*x;
    h = nearer(h,bevel(f-V(0.,.0,.449),V(.477,.148,.093),.067),7.);
    float aperture = .034-.014*engage;
    float slit = bevel(f-V(0.,.012,.543),V(.452,aperture,.011),.009);
    h = nearer(h,slit,5.);
    float sweep = .386*sin(3.65*t)*(1.-engage);
    h = nearer(h,box(V(p.x-sweep,f.y-.012,f.z-.554),V(.054,.014,.003),.002),8.);

    // Stepped helmet shell and hinged brow. The blade drops over the aperture.
    V c = q-V(0.,.346,-.01);
    c.z += .126*x;
    h = nearer(h,bevel(c,V(.515,.296,.51),.145),1.);
    V ridge = c-V(0.,.122,-.002);
    ridge.x -= .086*ridge.z;
    h = nearer(h,bevel(ridge,V(.183,.22,.529),.073),11.);
    V brow = f-V(0.,.224-.047*engage,.448);
    h = nearer(h,bevel(brow,V(.497,.113,.152),.048),1.);
    h = nearer(h,bevel(brow-V(0.,-.089,.066),V(.469,.033,.071),.021),3.);
    h = nearer(h,bevel(brow-V(.375,.006,.15),V(.045,.01,.006),.005),6.);

    // The lower mask folds in toward the chin. Layer side plates over the duct.
    V jaw = f;
    jaw.x -= .374*min(0.,p.y+.146);
    jaw.z -= .25*min(0.,p.y+.384);
    h = nearer(h,bevel(jaw-V(0.,-.338,.313),V(.473,.282,.195),.113),11.);
    V cheek = jaw-V(.322,-.289,.505);
    cheek.xy = turn(cheek.xy,-.19);
    h = nearer(h,bevel(cheek,V(.141,.212,.075),.056),1.);
    h = nearer(h,bevel(cheek-V(.024,-.004,.074),V(.069,.119,.008),.007),9.);
    h = nearer(h,bevel(cheek-V(-.073,-.006,.074),V(.009,.119,.009),.006),3.);
    V chin = f-V(0.,-.381,.499);
    chin.z += .48*abs(chin.y);
    chin.x -= .19*chin.y;
    h = nearer(h,bevel(chin,V(.191,.281,.136),.074),1.);
    h = nearer(h,bevel(chin-V(.116,-.04,.117),V(.042,.128,.027),.018),4.);
    h = nearer(h,bevel(chin-V(.038,-.015,.133),V(.008,.129,.006),.004),11.);
    V hub = q-V(.485,.025,-.031);
    h = nearer(h,bevel(hub,V(.113,.28,.261),.083),2.);
    P e = P(length(hub.yz),hub.x);
    h = nearer(h,disc(e-P(0.,.109),.206,.028,.014),11.);
    h = nearer(h,disc(e-P(0.,.133),.162,.013,.006),10.);
    h = nearer(h,disc(e-P(0.,.145),.14,.017,.007),2.);
#else
    // Rook. Riveted side columns and deep cooling fins flank an optical vault.
    P h = P(bevel(p-V(0.,0.,-.056),V(.61,.59,.478),.139),2.);
    V side = q-V(.604,-.012,-.063);
    h = nearer(h,bevel(side,V(.152,.49,.36),.074),11.);
    h = nearer(h,bevel(side-V(.151,.0,.014),V(.015,.304,.244),.014),9.);
    h = nearer(h,bevel(side-V(-.022,.0,.317),V(.148,.392,.074),.042),1.);
    V fastener = side;
    fastener.y = abs(fastener.y)-.288;
    h = nearer(h,disc(P(length(fastener.xy),side.z-.393),.052,.014,.006),3.);
    h = nearer(h,disc(P(length(fastener.xy),side.z-.406),.022,.007,.003),4.);

    // Independent left/right braces clamp inward while the visors stay lit.
    V column = q-V(.469-.081*engage,0.,.356);
    h = nearer(h,bevel(column,V(.106,.541,.212),.067),1.);
    h = nearer(h,bevel(column-V(0.,.0,.208),V(.062,.196,.024),.017),6.);
    h = nearer(h,bevel(column-V(0.,.0,.231),V(.024,.144,.006),.005),2.);
    V sensor = q-V(0.,.0,.427);
    h = nearer(h,bevel(sensor,V(.397,.398,.066),.05),7.);
    float rail = .135-.037*engage;
    h = nearer(h,bevel(sensor-V(rail,0.,.071),V(.042,.306,.018),.013),5.);
    h = nearer(h,bevel(sensor-V(rail,.19*sin(t*4.1)*(1.-engage),.088),V(.028,.051,.006),.004),8.);
    h = nearer(h,bevel(sensor-V(.228,.0,.068),V(.012,.239,.009),.007),10.);

    // Telescoping guillotine plates and stacked reinforcement bands.
    V plate = V(x,abs(p.y)-.439+.083*engage,p.z-.411);
    h = nearer(h,bevel(plate,V(.377,.149,.185),.058),1.);
    h = nearer(h,bevel(plate-V(0.,-.119,.112),V(.328,.039,.088),.019),3.);
    h = nearer(h,bevel(plate-V(.0,.006,.179),V(.235,.045,.013),.011),9.);
    V capPlate = V(x,abs(p.y)-.551,p.z+.035);
    h = nearer(h,bevel(capPlate,V(.628,.119,.482),.092),1.);
    h = nearer(h,bevel(capPlate-V(.353,.08,-.064),V(.087,.07,.372),.043),11.);
    h = nearer(h,bevel(capPlate-V(.412,.011,.477),V(.104,.026,.011),.009),6.);
#endif
    return h;
}
