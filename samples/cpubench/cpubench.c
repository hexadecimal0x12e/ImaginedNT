#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define REPEATS 5
#define ELEMENTS 32768
#define ITERATIONS 4000000

static uint32_t data[ELEMENTS];
static volatile uint64_t integer_result;
static volatile double floating_result;

static void integer_work(unsigned scale)
{
    uint64_t a = 0x123456789abcdefULL;
    uint64_t b = 0xfedcba987654321ULL;
    unsigned r, i;
    for (r = 0; r < scale; ++r) {
        for (i = 0; i < ITERATIONS; ++i) {
            a ^= a << 13;
            a ^= a >> 7;
            a ^= a << 17;
            b = b * 6364136223846793005ULL + a;
        }
    }
    integer_result = a ^ b;
}

static void floating_work(unsigned scale)
{
    double a = 0.25, b = 0.75, c = 0.5, d = 0.125;
    unsigned r, i;
    for (r = 0; r < scale; ++r) {
        for (i = 0; i < ITERATIONS; ++i) {
            a = a * 0.9999997 + 0.0000001;
            b = b * 0.9999995 + 0.0000002;
            c = c * 0.9999993 + 0.0000003;
            d = d * 0.9999991 + 0.0000004;
        }
    }
    floating_result = a + b + c + d;
}

static void array_work(unsigned scale)
{
    uint64_t sum = 0;
    unsigned r, i, pass;
    for (i = 0; i < ELEMENTS; ++i)
        data[i] = i + 1;
    for (r = 0; r < scale; ++r) {
        for (pass = 0; pass < 128; ++pass) {
            for (i = 0; i < ELEMENTS; ++i) {
                data[i] = data[i] * 1664525U + 1013904223U;
                sum += data[i];
            }
        }
    }
    integer_result = sum;
}

static int benchmark(const char *name, void (*work)(unsigned), unsigned scale, int floating)
{
    double times[REPEATS], total = 0;
    unsigned i, j;
    work(1);
    for (i = 0; i < REPEATS; ++i) {
        clock_t start = clock(), end;
        if (start == (clock_t)-1) {
            fprintf(stderr, "clock() failed\n");
            return 0;
        }
        work(scale);
        end = clock();
        if (end == (clock_t)-1 || end < start) {
            fprintf(stderr, "clock() failed or wrapped\n");
            return 0;
        }
        times[i] = (double)(end - start) * 1000.0 / CLOCKS_PER_SEC;
        total += times[i];
    }
    for (i = 1; i < REPEATS; ++i) {
        double t = times[i];
        for (j = i; j > 0 && times[j - 1] > t; --j)
            times[j] = times[j - 1];
        times[j] = t;
    }
    printf("%-8s min=%9.3f ms  median=%9.3f ms  mean=%9.3f ms  checksum=",
        name, times[0], times[REPEATS / 2], total / REPEATS);
    if (floating)
        printf("%.17g\n", floating_result);
    else
        printf("%016llx\n", (unsigned long long)integer_result);
    if (times[0] < 100.0)
        printf("  Short measurement; increase scale for more stable results.\n");
    return 1;
}

int main(int argc, char **argv)
{
    unsigned long scale = 16;
    if (argc > 2) {
        fprintf(stderr, "Usage: cpubench [scale: 1..1000]\n");
        return 2;
    }
    if (argc == 2) {
        char *end;
        errno = 0;
        scale = strtoul(argv[1], &end, 10);
        if (errno || end == argv[1] || *end || scale < 1 || scale > 1000) {
            fprintf(stderr, "scale must be an integer from 1 to 1000\n");
            return 2;
        }
    }
    printf("CRT CPU benchmark: scale=%lu, repeats=%d, CLOCKS_PER_SEC=%ld\n",
        scale, REPEATS, (long)CLOCKS_PER_SEC);
    printf("MSVC clock() measures elapsed wall time; lower is better.\n");
    if (!benchmark("integer", integer_work, (unsigned)scale, 0) ||
        !benchmark("floating", floating_work, (unsigned)scale, 1) ||
        !benchmark("array", array_work, (unsigned)scale, 0))
        return 1;
    return 0;
}
