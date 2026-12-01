/* floats packed two to a register: x86-64 SSE lanes, a float and an int in one register */
#include <stdio.h>
#include "structval_floats.h"
__attribute__((noinline)) struct v2f addf(struct v2f a, struct v2f b) { struct v2f r = { a.x + b.x, a.y * b.y }; return r; }
__attribute__((noinline)) float dotf(struct v2f a, struct v2f b) { return a.x * b.x + a.y * b.y; }
__attribute__((noinline)) struct v3f scl(struct v3f a, float k) { struct v3f r = { a.x * k, a.y * k, a.z - k }; return r; }
__attribute__((noinline)) float lenz(struct v3f a) { return a.x + a.y * 2 + a.z * 3; }
__attribute__((noinline)) struct fi mkfi(int n) { struct fi r = { n * 0.5f, n + 1 }; return r; }
__attribute__((noinline)) float usefi(struct fi p) { return p.f * p.i; }
int main(int argc, char **argv)
{
    struct v2f a = { argc, 1.5f }, b = { 2.0f, argc * 0.25f };
    struct v2f c = addf(a, b);
    struct v3f v = { argc, 2.0f, 3.5f };
    struct v3f w = scl(v, 0.5f);
    struct fi p = mkfi(argc);
    printf("%g %g %g | %g %g %g %g | %g %d %g\n", c.x, c.y, dotf(a, b), w.x, w.y, w.z, lenz(w), p.f, p.i, usefi(p));
    return 0;
}
