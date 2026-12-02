/* structs of 8-byte fields by value (tests/test_structval.py: big-endian PowerPC64) */
struct pt { long x; long y; };
struct fpt { double x; double y; };
struct big { long a; long b; long c; };
struct dq { double d; long n; };
struct pt add(struct pt a, struct pt b);
double norm(struct fpt p);
struct big make(long n);
long total(struct big b);
long late(long a, long b, long c, long d, long e, struct pt x, struct big y);
struct fpt mid(struct dq a, double k);
