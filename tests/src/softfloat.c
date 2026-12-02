/* soft-float ARM (arm-linux-gnueabi): doubles in core register pairs, floats in core registers,
   arithmetic and comparisons through libgcc helpers -- tests/test_softfloat.py */
#include <stdio.h>
#include "softfloat.h"
__attribute__((noinline)) double mix(double a, double b, float c) { return a * b + c; }
__attribute__((noinline)) float half(float x, int n) { return x / 2 + n; }
__attribute__((noinline)) double poly(double x) { return (x - 1.5) * x / 3.0; }
__attribute__((noinline)) int below(double a, double b) { return a < b ? 1 : a == b ? 2 : 0; }
__attribute__((noinline)) double scale(int n, double k) { return n * k; }
__attribute__((noinline)) long trunc_to(double x) { return (long)(x * 10); }
__attribute__((noinline)) double avg(const double *v, int n) { double s = 0; for (int i = 0; i < n; i++) s += v[i]; return n ? s / n : 0; }
int main(int argc, char **argv)
{
    double v[3] = { argc, 2.5, -1.25 };
    printf("%f %f %f %d %d %f %ld %f\n", mix(argc, 2.5, 0.5f), (double)half(argc * 1.5f, argc), poly(argc + 0.5),
           below(argc, 2), below(2, argc), scale(argc, 0.75), trunc_to(argc / 3.0), avg(v, 3));
    return 0;
}
