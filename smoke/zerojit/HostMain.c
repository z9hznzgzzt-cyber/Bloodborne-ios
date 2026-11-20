#include "SmokeCPU.h"

#include <stdio.h>

int main(void) {
    unsigned long long answer = 0;
    unsigned long long fallbacks = 0;
    int result = smoke_run_cpu(&answer, &fallbacks);
    printf("CPU smoke: status=%d answer=%llu interpreter_steps=%llu\n",
           result, answer, fallbacks);
    return result;
}
