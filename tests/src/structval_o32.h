/* structs of int fields by value on MIPS o32 (tests/test_structval.py) */
struct pair { int a; int b; };
struct tri { int x; int y; int z; };
struct big { int a; int b; int c; int d; int e; int f; };
struct pair swap(struct pair p);
int tsum(struct tri t);
struct tri mk(int k);
int late(int a, int b, int c, struct pair p, struct tri t);
struct big grow(struct big b, int k);
