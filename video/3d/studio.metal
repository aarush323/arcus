#include <metal_stdlib>
using namespace metal;
typedef float3 V;
typedef float2 P;
typedef float4 Q;
constant V ice = V(.19,.76,1.0);
constant V white = V(.9,.95,1.0);
constant V keyDir = V(-.53,.756,.40);
inline P turn(P p,float a) { return cos(a)*p+sin(a)*P(-p.y,p.x); }
inline float sq(float a) { return a*a; }
inline float bell(float x,float c,float w){ return exp(-sq((x-c)/w)); }
inline float vmax(V p){ return max(max(p.x,p.y),p.z); }
float box(V p,V dim,float r){
    V q=abs(p)-dim+r;
    return length(max(q,0.0))+min(vmax(q),0.0)-r;
}
float disc(P p,float radius,float h,float r){
    P q=abs(p)-P(radius,h)+r;
    return length(max(q,0.0))+min(max(q.x,q.y),0.0)-r;
}
float cap(V p,V a,V b,float r){
    p-=a;b-=a;
    return length(p-b*saturate(dot(p,b)/dot(b,b)))-r;
}
P nearer(P h,float d,float mat){ return d<h.x?P(d,mat):h; }
float hash(P p){ V h=fract(p.xyx*V(.1031,.1030,.0973)); h+=dot(h,h.yzx+33.33);return fract((h.x+h.y)*h.z); }
uchar4 packPixel(V c,P xy){
    float noise=(hash(xy)-.5)*.005;
    V rgb=pow(max(c,0.),V(.454545));
    return uchar4(Q(saturate(rgb+noise),1.)*255.+.5);
}
// Reflections of rectangular softboxes and two strip lights in a dark studio.
V studio(V r,float blur){
    float key=bell(r.y,.61,.080+blur)*bell(r.x,-.29,.50+blur);
    float left=bell(r.x,-.8,.045+blur*.45)*bell(r.y,.21,.52);
    float right=bell(r.x,.87,.025+blur*.36)*bell(r.y,.08,.43);
    return white*(key*.82+left*.46)+V(.32,.68,1.)*right*.9;
}
// Same centerlines, widths and round terminals as assets/logo-dark.svg.
float emblem(P p){
    p*=45.;
    p.x=abs(p.x);
    float outer=length(P(p.x-9.,min(0.,p.y+10.)))-1.25;
    if(p.y>1.) outer=abs(length(p-P(0.,1.))-9.)-1.25;
    float inner=length(P(p.x-4.,min(0.,p.y+10.)))-1.05;
    if(p.y> -1.) inner=abs(length(p+P(0.,1.))-4.)-1.05;
    return min(min(inner,outer),length(P(max(0.,p.x-11.),p.y+10.))-1.15)/35.5;
}
