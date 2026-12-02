/* structs whose fields are all 8 bytes: ELFv1 passes them in GPRs as in memory, returns them through r3 */
#include <stdio.h>
#include "structval_dwords.h"
__attribute__((noinline)) struct pt add(struct pt a, struct pt b) { struct pt r = { a.x + b.x, a.y * b.y }; return r; }
__attribute__((noinline)) double norm(struct fpt p) { return p.x * p.x + p.y * p.y; }
__attribute__((noinline)) struct big make(long n) { struct big b = { n, n * 2, n * 3 }; return b; }
__attribute__((noinline)) long total(struct big b) { return b.a + b.b - b.c; }
__attribute__((noinline)) long late(long a, long b, long c, long d, long e, struct pt x, struct big y)
{ return a + b * 2 + c * 3 + d + e + x.x * 5 + x.y * 7 + y.a * 11 + y.b * 13 + y.c * 17; }
__attribute__((noinline)) struct fpt mid(struct dq a, double k) { struct fpt r = { a.d * k, a.n + k }; return r; }
int main(int argc, char **argv)
{
    struct pt r = add((struct pt){ argc, 2 }, (struct pt){ 3, argc });
    struct big b = make(argc);
    struct fpt m = mid((struct dq){ argc * 1.5, 7 }, 0.5);
    printf("%ld %ld %f %ld %ld %f %f\n", r.x, r.y, norm((struct fpt){ argc, 2.5 }), total(b),
           late(1, 2, 3, 4, 5, r, b), m.x, m.y);
    return 0;
}
