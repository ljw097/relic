/* MIPS o32: words in a0-a3, then the stack past the home area; every struct result through a0 */
#include <stdio.h>
#include "structval_o32.h"
__attribute__((noinline)) struct pair swap(struct pair p) { struct pair r = { p.b, p.a + 1 }; return r; }
__attribute__((noinline)) int tsum(struct tri t) { return t.x * 100 + t.y * 10 + t.z; }
__attribute__((noinline)) struct tri mk(int k) { return (struct tri){ k, k * 2, -k }; }
__attribute__((noinline)) int late(int a, int b, int c, struct pair p, struct tri t) { return a + b * 2 + c * 3 + p.a * 5 + p.b * 7 + t.x * 11 + t.y * 13 + t.z * 17; }
__attribute__((noinline)) struct big grow(struct big b, int k) { b.a += k; b.f *= k; b.c = b.d - b.e; return b; }
int main(int argc, char **argv) {
    struct pair r = swap((struct pair){ argc, 7 });
    struct tri t = mk(argc);
    struct big g = grow((struct big){ 1, 2, argc, 4, 5, 6 }, argc + 1);
    printf("%d %d %d %d %d %d %d | %d %d %d %d %d %d\n", r.a, r.b, tsum(t), t.x, t.y, t.z, late(1, 2, 3, r, t), g.a, g.b, g.c, g.d, g.e, g.f);
    return 0;
}
