/* structs of floats sharing a register (tests/test_structval.py) */
struct v2f { float x; float y; };
struct v3f { float x; float y; float z; };
struct fi { float f; int i; };
struct v2f addf(struct v2f a, struct v2f b);
float dotf(struct v2f a, struct v2f b);
struct v3f scl(struct v3f a, float k);
float lenz(struct v3f a);
struct fi mkfi(int n);
float usefi(struct fi p);
